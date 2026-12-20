# Database, Concurrency & Performance Guide

PostgreSQL-first patterns for enforcing invariants at the final trusted layer
without deadlocks, race conditions, N+1 queries, or unbounded table scans.

---

## 1. Concurrency Strategy Selection

| Problem | Preferred Mechanism | Why |
| :--- | :--- | :--- |
| Uniqueness (email, SKU, coupon use, webhook event, idempotency key) | `UNIQUE` index + catch `23505` | Immune to parallel read-before-insert races. |
| Single-row counter/stock/balance deduction | Conditional atomic `UPDATE ... WHERE col >= $amt RETURNING ...` + `CHECK (col >= 0)` | Single round trip, row lock held only for the statement, zero check-then-act window. |
| Multi-row coordinated update (order + N items + coupon + wallet) | Transaction with `SELECT ... FOR UPDATE` ordered by `(table, id ASC)` | Prevents partial updates and cyclic deadlocks. |
| Low-contention editable records (profile/CMS/draft) | Optimistic version column (`WHERE id = $1 AND version = $2`, `version = version + 1`) | Zero lock hold time across user think time. |
| Cross-row invariant (e.g. max 3 active sessions or daily spend sum) | `SERIALIZABLE` isolation (with bounded retry on `40001`/`40P01`) or `pg_advisory_xact_lock(hashtextextended(key, 0))` | Prevents write skew that `READ COMMITTED` misses. |
| External API call triggered by DB change (Stripe, email, webhook) | Transactional Outbox Pattern | Never holds DB locks or connections open across slow/failing network calls. |

---

## 2. Isolation Levels & Retry Rule

- **`READ COMMITTED` (default):** Each statement sees a new snapshot. Vulnerable
  to non-repeatable reads and write skew if you read multiple rows and compute
  a constraint in application code. Safe for single conditional `UPDATE`s and
  `FOR UPDATE` row locks.
- **`REPEATABLE READ`:** Snapshot fixed for the transaction; concurrent writes
  to the same row raise `40001` (`serialization_failure`).
- **`SERIALIZABLE`:** Prevents write skew and phantom anomalies. **Required
  whenever** you enforce invariants over aggregates (`SUM`, `COUNT`) without a
  dedicated locked parent row.
- **Retry contract:** Retry `40001` (`serialization_failure`) and `40P01`
  (`deadlock_detected`) with jittered exponential backoff (e.g., max 3–5 retries)
  using **strictly idempotent** transaction bodies (no side effects inside!).

---

## 3. Deadlock Prevention: Deterministic Lock Ordering

Two concurrent orders locking `[sku_B, sku_A]` vs `[sku_A, sku_B]` deadlock.
Always deduplicate and sort IDs ascending before locking:

```sql
-- Always lock in ascending primary-key order
SELECT id, stock, unit_price_minor, currency
FROM products
WHERE id = ANY($1::uuid[])
ORDER BY id ASC
FOR UPDATE;
```

Also set defensive session/transaction timeouts so a stuck client cannot pin
locks forever:

```sql
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
SET LOCAL idle_in_transaction_session_timeout = '10s';
```

---

## 4. Production DDL Building Blocks

### Idempotency Keys

```sql
CREATE TABLE idempotency_keys (
  tenant_id       uuid        NOT NULL,
  user_id         uuid        NOT NULL,
  idem_key        text        NOT NULL CHECK (char_length(idem_key) BETWEEN 8 AND 128),
  request_hash    bytea       NOT NULL CHECK (octet_length(request_hash) = 32),
  state           text        NOT NULL CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),
  status_code     smallint    CHECK (status_code BETWEEN 100 AND 599),
  response_body   jsonb,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, user_id, idem_key)
);
CREATE INDEX idx_idempotency_expires ON idempotency_keys (expires_at);
```

Flow:
1. `INSERT ... VALUES (..., 'IN_PROGRESS', ...) ON CONFLICT DO NOTHING RETURNING idem_key`.
2. If inserted → run business transaction and `UPDATE ... SET state = 'COMPLETED', status_code = $1, response_body = $2`.
3. If conflict → read existing row:
   - `request_hash != incomingHash` → return **`409 Conflict`**.
   - `state == 'COMPLETED'` → replay stored `status_code` + `response_body`.
   - `state == 'IN_PROGRESS'` → return **`409 Conflict`** with `Retry-After: 1` (stale leases cleaned up by expiry).

### Double-Entry Immutable Wallet Ledger

Never mutate a bare `balance` without an immutable ledger entry:

```sql
CREATE TABLE wallet_accounts (
  id             uuid        PRIMARY KEY,
  tenant_id      uuid        NOT NULL,
  user_id        uuid        NOT NULL,
  currency       char(3)     NOT NULL,
  balance_minor  bigint      NOT NULL DEFAULT 0 CHECK (balance_minor >= 0),
  UNIQUE (tenant_id, user_id, currency)
);

CREATE TABLE ledger_entries (
  id             uuid        PRIMARY KEY,
  tenant_id      uuid        NOT NULL,
  account_id     uuid        NOT NULL REFERENCES wallet_accounts (id),
  tx_group_id    uuid        NOT NULL,
  delta_minor    bigint      NOT NULL CHECK (delta_minor <> 0),
  reason         text        NOT NULL CHECK (reason IN ('TOPUP', 'ORDER_DEBIT', 'REFUND', 'FEE', 'REVERSAL')),
  ref_id         text        NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, reason, ref_id, account_id)
);
```

Reconcile periodically: `SUM(delta_minor)` per `account_id` must equal
`wallet_accounts.balance_minor`, and `SUM(delta_minor)` per `tx_group_id` must
equal `0` for balanced transfers.

### Transactional Outbox Pattern

Commit domain state change + outbox message atomically in one transaction:

```sql
CREATE TABLE outbox_events (
  id             uuid        PRIMARY KEY,
  topic          text        NOT NULL,
  payload        jsonb       NOT NULL,
  attempts       smallint    NOT NULL DEFAULT 0,
  available_at   timestamptz NOT NULL DEFAULT now(),
  processed_at   timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_outbox_pending ON outbox_events (available_at)
  WHERE processed_at IS NULL;
```

Worker claims batches safely with `FOR UPDATE SKIP LOCKED`:

```sql
SELECT id, topic, payload
FROM outbox_events
WHERE processed_at IS NULL AND available_at <= now()
ORDER BY available_at ASC
LIMIT 50
FOR UPDATE SKIP LOCKED;
```

### Refresh Token Family Rotation

```sql
CREATE TABLE refresh_tokens (
  token_hash   bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  family_id    uuid        NOT NULL,
  user_id      uuid        NOT NULL,
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz,
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_refresh_family ON refresh_tokens (family_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_refresh_user ON refresh_tokens (user_id) WHERE revoked_at IS NULL;
```

On refresh: atomically `UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING family_id, user_id`.
If 0 rows updated, check whether `token_hash` exists with `used_at IS NOT NULL` —
if so, **reuse detected**: `UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $family AND revoked_at IS NULL`.

---

## 5. Query Performance & Index Rules

1. **ESR composite index order:** **E**quality predicates first, **S**ort
   (`ORDER BY`) columns second, **R**ange (`<`, `>`, `BETWEEN`) columns last.
   Example: `WHERE tenant_id = $1 AND status = $2 AND created_at < $3 ORDER BY created_at DESC`
   → `CREATE INDEX ON orders (tenant_id, status, created_at DESC)`.
2. **Partial indexes for hot subsets:** Index only `WHERE processed_at IS NULL`,
   `WHERE revoked_at IS NULL`, or `WHERE status = 'PENDING'` to keep B-trees
   small and cache-resident.
3. **Keyset (cursor) pagination over `OFFSET`:** `OFFSET 50000` scans and
   discards 50,000 rows. Paginate on `(created_at, id) < ($cursor_ts, $cursor_id)`
   with `LIMIT LEAST($limit, 100)`.
4. **Zero N+1 queries:** Fetch children with `WHERE order_id = ANY($1::uuid[])`
   or a single `JOIN` and index in memory with a `Map` (`O(n)` instead of `n`
   DB round trips).
5. **Avoid leading-wildcard `LIKE '%foo%'`:** Use Postgres `pg_trgm` GIN index
   or full-text search (`tsvector`) with bounded query lengths.
6. **Project explicit columns:** Never `SELECT *` on wide tables or tables with
   `bytea`/`jsonb`/secret columns.
