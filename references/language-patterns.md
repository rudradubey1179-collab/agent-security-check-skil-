# Multi-Language Secure Implementation Patterns

Concise side-by-side **Vulnerable vs. Hardened** patterns for TypeScript/Node.js,
Python, Go, and PostgreSQL.

---

## 1. TypeScript / Node.js

### A. IDOR, Mass Assignment & Integer Money (Express/Fastify + Zod + pg)

```ts
// BANNED: IDOR, mass assignment, float price from client, check-then-act race
app.post('/orders', async (req, res) => {
  const { items, total, userId } = req.body;
  const order = await db.orders.create({ data: { ...req.body, userId, total } });
  return res.json(order);
});
```

```ts
// HARDENED: strict allowlist, server identity, integer minor units, atomic SQL
import { z } from 'zod';

const CreateOrderSchema = z.object({
  items: z.array(z.object({
    skuId: z.string().uuid(),
    qty: z.number().int().min(1).max(20),
  }).strict()).min(1).max(25),
}).strict();

// Merge duplicate SKU lines so total qty per SKU cannot bypass MAX_PER_ITEM
function mergeLines(items: ReadonlyArray<{ skuId: string; qty: number }>): Map<string, number> {
  const merged = new Map<string, number>();
  for (const { skuId, qty } of items) {
    const next = (merged.get(skuId) ?? 0) + qty;
    if (next > 20) throw new Error('ITEM_QTY_EXCEEDED');
    merged.set(skuId, next);
  }
  return merged;
}
```

### B. Timing-Safe Webhook HMAC Verification (Raw Body + Replay Window)

```ts
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyWebhookSignature(
  rawBody: Buffer,
  sigHex: string,
  timestampSec: number,
  secret: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > 300) {
    return false;
  }
  const expected = createHmac('sha256', secret)
    .update(`${timestampSec}.`)
    .update(rawBody)
    .digest();
  let provided: Buffer;
  try {
    if (!/^[0-9a-f]{64}$/i.test(sigHex)) return false;
    provided = Buffer.from(sigHex, 'hex');
  } catch {
    return false;
  }
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}
```

### C. Fail-Fast Secrets & Prototype-Pollution-Safe Allowlist Lookup

```ts
export function requireSecret(name: string, minBytes = 32): string {
  const val = process.env[name];
  if (!val || Buffer.byteLength(val, 'utf8') < minBytes) {
    throw new Error(`Missing or weak required secret env var: ${name}`);
  }
  return val;
}

const SORT_COLUMNS = new Map<string, string>([
  ['created_at', 'created_at'],
  ['total_minor', 'total_minor'],
]);

export function resolveSortColumn(raw: string): string {
  const safe = SORT_COLUMNS.get(raw);
  if (!safe) throw new Error('INVALID_SORT_COLUMN');
  return safe;
}
```

---

## 2. Python (FastAPI + Pydantic v2 + SQLAlchemy 2.0)

### A. Strict DTO, Server-Side Identity & Parameterized SQL

```python
# BANNED: extra keys accepted, SQL injection, shell=True
# cursor.execute(f"SELECT * FROM invoices WHERE id = '{invoice_id}'")
# subprocess.run(f"convert {filename} out.png", shell=True)
```

```python
from datetime import datetime, timezone
import hashlib
import hmac
import subprocess
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.engine import Connection

class UpdateProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    display_name: str = Field(min_length=1, max_length=80)

def get_invoice(conn: Connection, *, tenant_id: UUID, user_id: UUID, invoice_id: UUID) -> dict | None:
    row = conn.execute(
        text(
            "SELECT id, status, total_minor, currency, created_at "
            "FROM invoices "
            "WHERE id = :id AND tenant_id = :tenant_id AND user_id = :user_id"
        ),
        {"id": invoice_id, "tenant_id": tenant_id, "user_id": user_id},
    ).mappings().first()
    return dict(row) if row else None

def verify_hmac_sha256(raw_body: bytes, provided_hex: str, secret: bytes) -> bool:
    expected_hex = hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_hex, provided_hex.lower())

def run_safe_tool(args: list[str], *, timeout_s: float = 5.0) -> str:
    # No shell interpolation; caller passes explicit allowlisted binary + args
    proc = subprocess.run(
        args,
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    return proc.stdout
```

### B. Password Hashing (Argon2id) & Constant-Time Token Hashing

```python
import hashlib
import hmac
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

def hash_password(password: str) -> str:
    return ph.hash(password)

def verify_password(password_hash: str, candidate: str) -> bool:
    try:
        return ph.verify(password_hash, candidate)
    except VerifyMismatchError:
        return False

def generate_opaque_token(pepper: bytes) -> tuple[str, bytes]:
    raw = secrets.token_urlsafe(32)
    digest = hmac.new(pepper, raw.encode("utf-8"), hashlib.sha256).digest()
    return raw, digest
```

---

## 3. Go (`net/http` + `pgx/v5` + `crypto/subtle`)

```go
package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func DecodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing json payload rejected")
	}
	return nil
}

func VerifyMAC(rawBody []byte, sigHex string, secret []byte) bool {
	provided, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(rawBody)
	return subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1
}

// Always set read/write/idle timeouts on http.Server in production:
// &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
// And propagate context.WithTimeout(r.Context(), 3*time.Second) to DB queries.
var _ = context.Background
var _ = time.Second
```

---

## 4. PostgreSQL Row-Level Security (RLS) for Multi-Tenant SaaS

```sql
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;

-- Set per-transaction via: SELECT set_config('app.tenant_id', $1::text, true);
CREATE POLICY orders_tenant_isolation ON orders
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
```

Fail-closed note: `nullif(current_setting('app.tenant_id', true), '')` returns
`NULL` when unset, so `tenant_id = NULL` evaluates to `UNKNOWN` (zero rows
visible, all inserts rejected). Always run the app under a non-superuser role
without `BYPASSRLS`.
