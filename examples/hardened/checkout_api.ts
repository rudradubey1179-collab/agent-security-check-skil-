// Hardened reference implementation: zero-trust validation, idempotency,
// atomic inventory decrement, integer minor units, and deterministic lock order.

import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

export interface AuthContext {
  readonly tenantId: string;
  readonly userId: string;
}

export interface OrderLineInput {
  readonly skuId: string;
  readonly qty: number;
}

export interface CheckoutResult {
  readonly orderId: string;
  readonly status: 'PENDING';
  readonly subtotalMinor: bigint;
  readonly discountMinor: bigint;
  readonly totalMinor: bigint;
  readonly currency: string;
}

export interface TxClient {
  query<T extends Record<string, unknown>>(
    sql: string,
    params: readonly unknown[],
  ): Promise<{ rows: T[]; rowCount: number }>;
}

export interface DbPool {
  withTransaction<T>(fn: (tx: TxClient) => Promise<T>): Promise<T>;
}

export class AppError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string) {
    super(code);
    this.statusCode = statusCode;
    this.code = code;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEM_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const COUPON_RE = /^[A-Z0-9_-]{3,32}$/;
const MAX_LINES = 25;
const MAX_QTY_PER_SKU = 20;
const ALLOWED_KEYS = new Set(['items', 'couponCode']);

export function requireEnvSecret(name: string, minBytes = 32): string {
  const value = process.env[name];
  if (!value || Buffer.byteLength(value, 'utf8') < minBytes) {
    throw new Error(`Missing or weak required secret environment variable: ${name}`);
  }
  return value;
}

export function verifyWebhookHmac(
  rawBody: Buffer,
  providedHex: string,
  timestampSec: number,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > 300) {
    return false;
  }
  if (!/^[0-9a-f]{64}$/i.test(providedHex)) {
    return false;
  }
  const expected = createHmac('sha256', secret)
    .update(`${timestampSec}.`)
    .update(rawBody)
    .digest();
  const provided = Buffer.from(providedHex, 'hex');
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}

function parseCheckoutPayload(raw: unknown): { items: Map<string, number>; couponCode: string | null } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new AppError(400, 'INVALID_PAYLOAD');
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_KEYS.has(key)) {
      throw new AppError(400, 'UNKNOWN_FIELD_REJECTED');
    }
  }
  if (!Array.isArray(record.items) || record.items.length < 1 || record.items.length > MAX_LINES) {
    throw new AppError(400, 'INVALID_ITEMS');
  }

  // Merge duplicate SKU lines so split lines cannot bypass MAX_QTY_PER_SKU.
  const merged = new Map<string, number>();
  for (const entry of record.items) {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new AppError(400, 'INVALID_ITEM_ENTRY');
    }
    const item = entry as Record<string, unknown>;
    const itemKeys = Object.keys(item);
    if (itemKeys.length !== 2 || !Object.hasOwn(item, 'skuId') || !Object.hasOwn(item, 'qty')) {
      throw new AppError(400, 'INVALID_ITEM_FIELDS');
    }
    if (typeof item.skuId !== 'string' || !UUID_RE.test(item.skuId)) {
      throw new AppError(400, 'INVALID_SKU_ID');
    }
    if (
      typeof item.qty !== 'number' ||
      !Number.isSafeInteger(item.qty) ||
      item.qty < 1 ||
      item.qty > MAX_QTY_PER_SKU
    ) {
      throw new AppError(400, 'INVALID_QUANTITY');
    }
    const nextQty = (merged.get(item.skuId) ?? 0) + item.qty;
    if (nextQty > MAX_QTY_PER_SKU) {
      throw new AppError(400, 'SKU_QTY_CAP_EXCEEDED');
    }
    merged.set(item.skuId, nextQty);
  }

  let couponCode: string | null = null;
  if (record.couponCode !== undefined && record.couponCode !== null) {
    if (typeof record.couponCode !== 'string' || !COUPON_RE.test(record.couponCode)) {
      throw new AppError(400, 'INVALID_COUPON_CODE');
    }
    couponCode = record.couponCode;
  }
  return { items: merged, couponCode };
}

function hashCanonicalRequest(items: Map<string, number>, couponCode: string | null): Buffer {
  const sorted = [...items.entries()].sort(([a], [b]) => a.localeCompare(b));
  const canonical = JSON.stringify({ items: sorted, couponCode });
  return createHash('sha256').update(canonical).digest();
}

export async function createOrder(
  db: DbPool,
  ctx: AuthContext,
  idempotencyKey: string,
  rawBody: unknown,
): Promise<CheckoutResult> {
  if (!UUID_RE.test(ctx.tenantId) || !UUID_RE.test(ctx.userId)) {
    throw new AppError(401, 'INVALID_AUTH_CONTEXT');
  }
  if (!IDEM_RE.test(idempotencyKey)) {
    throw new AppError(400, 'INVALID_IDEMPOTENCY_KEY');
  }

  const { items, couponCode } = parseCheckoutPayload(rawBody);
  const requestHash = hashCanonicalRequest(items, couponCode);
  const sortedSkuIds = [...items.keys()].sort((a, b) => a.localeCompare(b));

  return db.withTransaction(async (tx) => {
    await tx.query("SELECT set_config('app.tenant_id', $1, true)", [ctx.tenantId]);
    await tx.query("SET LOCAL lock_timeout = '2s'", []);
    await tx.query("SET LOCAL statement_timeout = '5s'", []);

    const claim = await tx.query<{ idem_key: string }>(
      `INSERT INTO idempotency_keys (tenant_id, user_id, idem_key, request_hash, state, expires_at)
       VALUES ($1, $2, $3, $4, 'IN_PROGRESS', now() + interval '24 hours')
       ON CONFLICT (tenant_id, user_id, idem_key) DO NOTHING
       RETURNING idem_key`,
      [ctx.tenantId, ctx.userId, idempotencyKey, requestHash],
    );

    if (claim.rowCount === 0) {
      const existing = await tx.query<{
        request_hash: Buffer;
        state: string;
        response_body: CheckoutResult | null;
      }>(
        `SELECT request_hash, state, response_body
         FROM idempotency_keys
         WHERE tenant_id = $1 AND user_id = $2 AND idem_key = $3`,
        [ctx.tenantId, ctx.userId, idempotencyKey],
      );
      const row = existing.rows[0];
      if (!row || row.request_hash.length !== requestHash.length || !timingSafeEqual(row.request_hash, requestHash)) {
        throw new AppError(409, 'IDEMPOTENCY_CONFLICT');
      }
      if (row.state === 'COMPLETED' && row.response_body) {
        return row.response_body;
      }
      throw new AppError(409, 'REQUEST_IN_PROGRESS');
    }

    // Lock all SKU rows in ascending UUID order to eliminate cyclic deadlocks.
    const lockedProducts = await tx.query<{
      id: string;
      stock: number;
      unit_price_minor: string;
      currency: string;
    }>(
      `SELECT id, stock, unit_price_minor, currency
       FROM products
       WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND is_active = true
       ORDER BY id ASC
       FOR UPDATE`,
      [ctx.tenantId, sortedSkuIds],
    );

    if (lockedProducts.rows.length !== sortedSkuIds.length) {
      throw new AppError(404, 'PRODUCT_NOT_FOUND');
    }

    const currency = lockedProducts.rows[0].currency;
    let subtotalMinor = 0n;

    for (const product of lockedProducts.rows) {
      if (product.currency !== currency) {
        throw new AppError(400, 'CURRENCY_MISMATCH');
      }
      const qty = items.get(product.id);
      if (!qty || product.stock < qty) {
        throw new AppError(409, 'INSUFFICIENT_STOCK');
      }
      const dec = await tx.query(
        `UPDATE products
         SET stock = stock - $1
         WHERE tenant_id = $2 AND id = $3 AND stock >= $1`,
        [qty, ctx.tenantId, product.id],
      );
      if (dec.rowCount !== 1) {
        throw new AppError(409, 'INSUFFICIENT_STOCK');
      }
      subtotalMinor += BigInt(product.unit_price_minor) * BigInt(qty);
    }

    let discountMinor = 0n;
    let appliedCouponId: string | null = null;
    if (couponCode) {
      const coupon = await tx.query<{ id: string; discount_bps: number; min_subtotal_minor: string }>(
        `UPDATE coupons
         SET used_count = used_count + 1
         WHERE tenant_id = $1
           AND code = $2
           AND used_count < max_uses
           AND expires_at > now()
           AND min_subtotal_minor <= $3
         RETURNING id, discount_bps, min_subtotal_minor`,
        [ctx.tenantId, couponCode, subtotalMinor.toString()],
      );
      if (coupon.rowCount !== 1) {
        throw new AppError(409, 'COUPON_NOT_APPLICABLE');
      }
      appliedCouponId = coupon.rows[0].id;
      discountMinor = (subtotalMinor * BigInt(coupon.rows[0].discount_bps)) / 10000n;
      await tx.query(
        `INSERT INTO coupon_redemptions (tenant_id, coupon_id, user_id)
         VALUES ($1, $2, $3)`,
        [ctx.tenantId, appliedCouponId, ctx.userId],
      );
    }

    const totalMinor = subtotalMinor - discountMinor;
    if (totalMinor < 0n) {
      throw new AppError(500, 'INVALID_TOTAL_INVARIANT');
    }

    const orderId = randomUUID();
    await tx.query(
      `INSERT INTO orders (id, tenant_id, user_id, status, subtotal_minor, discount_minor, total_minor, currency)
       VALUES ($1, $2, $3, 'PENDING', $4, $5, $6, $7)`,
      [orderId, ctx.tenantId, ctx.userId, subtotalMinor.toString(), discountMinor.toString(), totalMinor.toString(), currency],
    );

    const response: CheckoutResult = {
      orderId,
      status: 'PENDING',
      subtotalMinor,
      discountMinor,
      totalMinor,
      currency,
    };

    await tx.query(
      `INSERT INTO outbox_events (id, topic, payload)
       VALUES ($1, 'order.created', $2::jsonb)`,
      [
        randomUUID(),
        JSON.stringify({
          orderId,
          tenantId: ctx.tenantId,
          userId: ctx.userId,
          totalMinor: totalMinor.toString(),
          currency,
        }),
      ],
    );

    await tx.query(
      `UPDATE idempotency_keys
       SET state = 'COMPLETED', status_code = 201, response_body = $4::jsonb
       WHERE tenant_id = $1 AND user_id = $2 AND idem_key = $3`,
      [
        ctx.tenantId,
        ctx.userId,
        idempotencyKey,
        JSON.stringify({ ...response, subtotalMinor: subtotalMinor.toString(), discountMinor: discountMinor.toString(), totalMinor: totalMinor.toString() }),
      ],
    );

    return response;
  });
}
