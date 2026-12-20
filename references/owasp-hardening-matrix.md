# OWASP & CWE Security Hardening Matrix

Detailed reference for `secure-optimal-engineer`. Maps concrete banned
anti-patterns and required controls to CWE and OWASP Top 10 (Web 2021 / API
2023 / ASVS v4–v5).

---

## A. Authentication (AuthN)

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Password hashing | CWE-916 / A02 | Plaintext, MD5, SHA-1, fast unsalted SHA-256, low-cost bcrypt (`< 10`) | `Argon2id` (RFC 9106: e.g., `m=19MiB..64MiB, t=2..3, p=1..4` tuned to host budget) or `bcrypt` (cost `>= 12`) or `scrypt`. Reject passwords `> 128` chars before bcrypt (72-byte silent truncation trap) or pre-hash consistently with SHA-256 only when documented. |
| Opaque token & API key storage | CWE-256 / A02 | Storing raw refresh tokens, reset tokens, OTPs, or API keys in DB | Store `HMAC-SHA-256(pepper, token)` (or SHA-256 for `>= 128`-bit CSPRNG tokens) in DB; return raw value once on creation. |
| Secret comparison | CWE-208 / A07 | `===`, `==`, `!=` on HMACs, API keys, CSRF tokens, OTPs | `crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare` (check lengths cleanly without leaking prefix match). |
| Cookie flags | CWE-614, CWE-1004 / A05 | Session tokens in `localStorage`/`sessionStorage`; missing flags | `__Host-sid` cookie with `HttpOnly; Secure; SameSite=Lax` (or `Strict`); `Path=/`; no `Domain` attribute so subdomains cannot shadow/overwrite it. |
| JWT verification | CWE-347, CWE-327 / A07 | Trusting header `alg`, allowing `none`, accepting `jku`/`x5u`/`kid` paths, omitting `iss`/`aud`/`exp` | Pin `algorithms: ['EdDSA']` or `['HS256']` (never mix symmetric/asymmetric keys for RS256→HS256 confusion); require `iss`, `aud`, `exp`, `nbf`, `sub`; short access TTL (5–15 min). |
| Refresh token rotation | CWE-613 / A07 | Long-lived non-rotating refresh tokens | Store token family ID + parent/current token hash; rotate atomically on every refresh; if a previously rotated token is replayed, **revoke the entire family immediately** and alert. |
| Session revocation | CWE-613 / A07 | Stateless tokens with no logout/compromise kill switch | Revoke server-side sessions / token families on logout, password change, MFA reset, email change, or privilege change; maintain short access TTL + optional revocation version (`token_version`) on user row. |
| Account enumeration | CWE-204 / A07 | `"Email not found"` vs `"Wrong password"`, skipping password hash when user doesn't exist | Return uniform error message/status; perform dummy Argon2id/bcrypt hash verification when email is absent to flatten timing; use uniform responses on signup/reset (`"If an account exists..."`). |
| Step-up re-authentication | CWE-306 / A07 | Allowing email, password, payout bank, MFA, or API-key edits from an old session cookie | Require fresh re-auth (current password, passkey/WebAuthn assertion, or TOTP within last 5–10 min). |
| MFA / Passkeys | CWE-308 / A07 | SMS-only MFA for high-value admin actions; replayable TOTP codes | Prefer WebAuthn/passkeys or TOTP with replay prevention (`last_used_totp_step` stored atomically); single-use hashed recovery codes. |

---

## B. Authorization (AuthZ) & Access Control

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Default deny | CWE-862 / API5 | Opt-in auth decorators forgotten on new routes | Deny-by-default global middleware; explicitly allowlist public routes (health, login, public catalog). Check server actions, RPC handlers, GraphQL resolvers, background jobs, and internal admin endpoints individually. |
| IDOR / BOLA prevention | CWE-639 / API1 | `findUnique({ where: { id } })` followed by no or post-hoc check | Scope every read/write/delete in SQL by authenticated principal and tenant: `WHERE id = $1 AND tenant_id = $2 AND user_id = $3`. Reinforce multi-tenant apps with PostgreSQL RLS. |
| Nested & bulk endpoint AuthZ | CWE-639 / API1 | Checking ownership on parent `/orders/:id` but not child `/notes/:noteId` or `ids: [...]` batch | Join/verify ownership of **every** referenced ID inside the transaction; assert `updated_count === requested_ids.length` or roll back. |
| BFLA prevention | CWE-862 / API5 | Relying on hidden UI buttons, obscure URLs, or client `isAdmin` flags | Enforce RBAC/ABAC capability check server-side inside every privileged handler (`requireCapability('refund:issue', ctx)`). |
| Mass assignment | CWE-915 / API3 | `User.update(req.body)`, `{ ...req.body }`, `**payload.dict()` | Explicit DTO allowlists with unknown-key rejection (Zod `.strict()`, Pydantic `extra="forbid"`, Go `DisallowUnknownFields`). Never expose `role`, `isAdmin`, `tenantId`, `balance`, `status`, or `emailVerified` on user-editable DTOs. |
| Indirect reference leakage | CWE-200 / API1 | Sequential IDs revealing order volume/competitor growth | Prefer UUIDv7/UUIDv4 or opaque random slugs for external IDs (while still enforcing strict AuthZ — unguessable IDs never replace access checks!). |

---

## C. Duplication, Idempotency & Race Condition Protection

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Mutating endpoint idempotency | CWE-362, CWE-841 / API6 | Charging/creating orders without `Idempotency-Key` | Require `Idempotency-Key` (8–128 chars, scoped `UNIQUE (tenant_id, user_id, idempotency_key)`). Persist SHA-256 hash of canonical request payload: replay with same hash returns cached response; same key + different hash returns `409 Conflict`; concurrent in-flight key returns `409` or waits cleanly. |
| DB uniqueness enforcement | CWE-362 / A04 | `if (!(await exists(email))) await insert(email)` | Always pair with DB `UNIQUE` index (e.g., `UNIQUE (LOWER(email))` or citext) and map unique violation (`23505` in Postgres) cleanly to `409 Conflict`. |
| Check-then-act (TOCTOU) | CWE-362, CWE-367 / A04 | Read balance/stock → `if (balance >= amt)` → write `balance - amt` | Atomic conditional update (`UPDATE ... SET stock = stock - $1 WHERE id = $2 AND stock >= $1 RETURNING stock`) + `CHECK (stock >= 0)`, or `SELECT ... FOR UPDATE` inside a transaction with deterministic lock order (`ORDER BY id ASC`). |
| State machine transitions | CWE-841 / A04 | `UPDATE orders SET status = $2 WHERE id = $1` | Enumerate legal `(from_status -> to_status)` transitions and guard atomically: `WHERE id = $1 AND status = 'PENDING'`. Reject illegal jumps (e.g. `REFUNDED -> SHIPPED`, double cancellation, double refund). |
| Webhook deduplication | CWE-294 / API8 | Processing every webhook delivery directly | Record `UNIQUE (provider, event_id)` inside the same transaction as the state update (or inbox table); return `200` on duplicate already-processed events. |
| External I/O outside locks | CWE-400 / API4 | Holding a DB transaction open while calling Stripe/SMTP/LLM APIs | Commit intent + outbox row locally first, perform external call outside the DB transaction, then finalize state via idempotent callback/worker. |

---

## D. Login, Rate Limiting & Abuse Controls

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Distributed atomic limiting | CWE-307 / API4 | In-memory `Map` in multi-instance services; non-atomic `GET` then `INCR` | Redis (or equivalent) atomic Lua script / sliding-window counter / token bucket. |
| Dual-key auth throttling | CWE-307 / A07 | Rate limiting only by IP (fails against botnets) or only by email (trivial DoS) | Key login by **both** IP (IPv6 grouped by `/64` prefix) AND normalized identifier (`NFKC` + lowercase + trim) AND global per-account burst cap. Use exponential backoff / challenge escalation instead of permanent lockouts. |
| OTP / reset / magic links | CWE-307, CWE-640 / A07 | 4-digit OTP, unlimited retries, multi-hour TTL, reusable token | Minimum 6-digit CSPRNG OTP (or `>= 128`-bit token for links); 5–10 min TTL; max 5 verification attempts then atomically burn token; single-use `UPDATE ... SET used_at = NOW() WHERE used_at IS NULL AND expires_at > NOW()`. |
| Expensive endpoint caps | CWE-770 / API4 | Uncapped search, export, upload, SMS/email send, LLM calls | Separate tighter budgets per endpoint tier + daily spend/quota counters for SMS, email, and AI calls. |
| Trusted proxy handling | CWE-290 / A05 | Trusting raw `X-Forwarded-For[0]` unconditionally | Configure exact trusted proxy hop count / CIDR allowlist; derive client IP from the rightmost untrusted hop. |
| Failure semantics | CWE-636 / A04 | Silently disabling auth/OTP rate limits when Redis drops | **Fail closed** on auth, OTP, password-reset, and payment mutation limits (or fall back to strict local emergency cap); emit critical alert. Return `429 Too Many Requests` with `Retry-After`. |

---

## E. Business Logic & Financial Integrity

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Numeric representation | CWE-682 / A04 | IEEE-754 floats (`0.1 + 0.2`) for currency | Store money as **integer minor units** (`BIGINT` cents/paise) or exact `NUMERIC(18, 4)` + explicit ISO-4217 currency code. Define rounding policy explicitly (e.g., half-even). |
| Server-side pricing | CWE-602, CWE-472 / API6 | Accepting `price`, `total`, `tax`, `discount`, `currency` from client | Client submits only `{ skuId, qty, couponCode? }`. Server queries authoritative prices/currency/tax/shipping from DB and verifies currency match. |
| Quantity & numeric bounds | CWE-20, CWE-190 / API6 | Allowing `0`, `-1`, floats, `NaN`, `Infinity`, or unbounded ints | Strict finite positive integer checks (`1 <= qty <= MAX_PER_ITEM`), cart line cap (`<= MAX_ITEMS`), and server-side total overflow checks. |
| Purchase & drop quotas | CWE-799 / API6 | Per-user cap checked without transaction | Track per-user/day/campaign purchases atomically inside checkout transaction with `CHECK` constraints or locked quota row. |
| Coupon hardening | CWE-841 / API6 | Applying same coupon multiple times or concurrently past global limit | Check active window, min spend, SKU/user eligibility, stacking policy; enforce `UNIQUE (user_id, coupon_id)` (or per-user count) + atomic `UPDATE coupons SET used = used + 1 WHERE code = $1 AND used < max_uses`. |
| Refund integrity | CWE-840 / API6 | Blindly issuing requested refund amount | Atomically enforce `refunded_minor + $new <= captured_minor` with `status IN ('PAID', 'PARTIALLY_REFUNDED')` + idempotency key. |
| Payment confirmation | CWE-345 / API6 | Marking order `PAID` from browser return URL (`?success=true`) | Mark `PAID` strictly on verified server-to-server webhook: valid HMAC over raw body + timestamp tolerance (`<= 5 min`) + exact `amount_minor`, `currency`, and `order_id` match + event-ID dedup. |

---

## F. Injection, Input, File & Network Security

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| SQL injection | CWE-89 / A03 | String interpolation/concatenation in SQL, dynamic column names | Parameterized queries everywhere. For dynamic `ORDER BY`, direction, table, or column names, map through a strict hardcoded allowlist (`Map`/`switch`). |
| NoSQL injection | CWE-943 / A03 | Passing raw JSON objects into Mongo queries (`{ email: req.body.email }`) | Validate scalar string types strictly; reject/strip keys starting with `$` or containing `.`; never use `$where` or `$function`. |
| Command & code injection | CWE-78, CWE-94 / A03 | `exec(cmd)`, `shell=True`, `eval`, `new Function`, dynamic `vm` | Avoid spawning shells; use `execFile`/`subprocess.run([...], shell=False)` with allowlisted args and `--` before positional user values. Never evaluate user strings. |
| Template injection (SSTI) | CWE-1336 / A03 | Compiling user input as Jinja2/Handlebars/EJS template source | Render static templates with user input strictly as escaped context data; enable autoescaping (sandboxed mode never beats data separation). |
| XSS & dangerous URIs | CWE-79 / A03 | `innerHTML`, `dangerouslySetInnerHTML`, `document.write`, unchecked `href`/`src` | Use contextual auto-escaping; allowlist `https:`/`mailto:`/`/` URIs (block `javascript:`, `vbscript:`, `data:`); if HTML is required, sanitize with a vetted library (DOMPurify with strict profile) + deploy strict nonce-based CSP. |
| CSRF | CWE-352 / A01 | Cookie-auth mutations relying only on CORS or state-changing `GET` | Never mutate state on `GET`/`HEAD`; enforce `SameSite=Lax`/`Strict` **plus** CSRF token (synchronizer or double-submit bound to session) or strict `Sec-Fetch-Site` + `Origin` verification on mutations. |
| SSRF | CWE-918 / A10 | `fetch(req.body.url)` or check-then-fetch DNS TOCTOU | Allowlist hosts whenever possible; otherwise require `https:`, resolve DNS **once**, block loopback/private/link-local/CGNAT/multicast/metadata ranges (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, and IPv4-mapped `::ffff:0:0/96`), **pin connection to the validated IP** (defeating DNS rebinding), disable redirects (or re-validate each hop), set connect/read timeouts and response byte cap. |
| File uploads & archives | CWE-434, CWE-22 / A04 | Trusting filename/extension/`Content-Type`, serving SVG inline, unchecked unzip | Enforce byte cap, verify magic bytes (sniff actual header), store with random UUID outside web root, check canonical path prefix + reject symlinks (`O_NOFOLLOW`), re-encode images to strip polyglots/EXIF, serve with `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` (from separate cookie-less domain if user previews are required). For ZIP/tar: cap entry count, per-file size, total uncompressed size, compression ratio, and reject `..`/absolute/symlink entries. |
| XXE & deserialization | CWE-611, CWE-502 / A08 | XML external entities enabled, `pickle.loads`, `yaml.load`, Java `ObjectInputStream` | Disable DTD/external entities (`defusedxml` in Python); use JSON or `yaml.safe_load` with strict schema validation. |
| Prototype pollution | CWE-1321 / A08 | Unchecked deep merge / `obj[userKey] = val` in JS/TS | Use `Map` for arbitrary user keys, reject `__proto__`, `constructor`, `prototype`, and use `Object.hasOwn(obj, key)`. |
| DoS & ReDoS | CWE-400, CWE-1333 / API4 | Unbounded JSON bodies, unbounded `SELECT *`, nested-quantifier regexes `(a+)+$` | Hard request body limits, pagination caps (`limit <= 100`), query/request timeouts, linear-time regexes (or RE2), bounded concurrency queues. |

---

## G. Cryptography, Secrets, Headers & Data Hygiene

| Control | CWE / OWASP | Banned | Required |
| :--- | :--- | :--- | :--- |
| Secrets management | CWE-798 / A02 | Hardcoded keys, `process.env.JWT_SECRET \|\| 'dev'`, committed `.env` | Load strictly from env/secret manager; validate presence + min entropy (`>= 32` bytes for HMAC keys) at startup and **fail fast** if missing. |
| Randomness | CWE-338 / A02 | `Math.random()`, `random.random()`, timestamps, UUIDv1 for tokens | CSPRNG only: `crypto.randomBytes`/`randomUUID`, `secrets.token_urlsafe`, `crypto/rand`. |
| Symmetric encryption | CWE-327, CWE-329 / A02 | AES-ECB, CBC without MAC, reused GCM nonce, static IV | AEAD (`AES-256-GCM` or `XChaCha20-Poly1305`) with unique CSPRNG nonce per encryption, key-version prefix (`v1:...`) for rotation, and AAD binding ciphertext to owner/table/column. |
| TLS verification | CWE-295 / A07 | `rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true` | Enforce TLS 1.2+ with default CA validation; pin internal CAs cleanly via env/config. |
| Data exposure | CWE-200, CWE-359 / API3 | Returning raw ORM models containing `passwordHash`, `mfaSecret`, internal flags | Explicit `select` projection in DB queries and response serializers. Never rely on deleting fields after serialization. |
| Errors & logging | CWE-209, CWE-532 / A09 | Stack traces, SQL errors, paths in HTTP responses; logging headers/tokens/passwords | Return sanitized error code + request correlation ID to clients. Log structured JSON server-side with automatic denylist redaction (`authorization`, `cookie`, `set-cookie`, `password`, `token`, `secret`, `apiKey`, card numbers, PII) and sanitize CRLF against log injection. |
| CORS | CWE-942 / A05 | `origin: '*'` with `credentials: true`, reflecting `req.headers.origin`, `.includes('domain.com')` | Exact allowlist `Set` comparison on full origin (`scheme + host + port`). |
| HTTP security headers | CWE-693 / A05 | Missing baseline headers, caching authenticated PII responses | `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, strict `Content-Security-Policy`, and `Cache-Control: no-store` on authenticated/sensitive responses. |
