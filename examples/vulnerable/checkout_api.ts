// INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT COPY OR DEPLOY.
// Used by tests/test_security_check.mjs to verify static rule detection.

import { createHash } from 'node:crypto';

const JWT_SECRET = process.env.JWT_SECRET || 'insecure-dev-fallback';

export function hashPasswordWeak(password: string): string {
  return createHash('md5').update(password).digest('hex');
}

export function generateSessionToken(): string {
  const token = Math.random().toString(36).slice(2);
  return token;
}

export function verifySigUnsafe(signature: string, expected: string): boolean {
  return signature === expected;
}

export async function checkoutUnsafe(req: any, res: any, db: any) {
  try {
    const unitPrice = parseFloat(req.body.price);
    const total = unitPrice * req.body.qty;
    console.log('Authorization:', req.headers.authorization);

    const existing = await db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);
    if (existing.rows.length === 0) {
      await db.orders.create({ data: { ...req.body, total, status: 'PAID' } });
    }

    await fetch(req.body.webhookUrl);
    return res.json({ ok: true, secretLoaded: Boolean(JWT_SECRET) });
  } catch (err: any) {
    return res.status(500).json({ error: err.message, stack: err.stack });
  }
}

export const corsConfigUnsafe = {
  origin: '*',
  credentials: true,
};
