# API, Network, Multi-Tenant & CI/CD Hardening Checklist

Operational controls for modern API surfaces, outbound fetchers, uploads, and
delivery pipelines.

---

## 1. Webhooks (Inbound & Outbound)

### Inbound
- Capture **raw unmodified bytes** before JSON parsing to compute HMAC.
- Verify signature with constant-time compare (`timingSafeEqual` / `hmac.compare_digest`).
- Validate timestamp skew (`|now - ts| <= 300s`).
- Enforce `UNIQUE (provider, event_id)` inside the same transaction as the state transition.
- Cross-check `amount_minor`, `currency`, and `order_id` against authoritative DB rows before marking `PAID`.
- Fast-ack (`200`/`202`) and enqueue heavy side effects via outbox/queue to prevent provider retry storms.

### Outbound
- Enforce SSRF guard (see §5) before registering or delivering customer webhook URLs.
- Sign outbound payloads with per-endpoint CSPRNG secret + timestamp header.
- Set strict timeout (`<= 5s`), bounded retries with jitter, and circuit-break persistently failing endpoints.

---

## 2. Multi-Tenant SaaS Isolation

- **Database:** Tenant column on every tenant-owned table + composite `(tenant_id, id)` foreign keys + PostgreSQL RLS (`FORCE ROW LEVEL SECURITY`, non-`BYPASSRLS` app role, transaction-local `set_config(..., true)`).
- **Caching (Redis/CDN):** Prefix every cache key with `t:{tenantId}:` and never cache authenticated PII at shared CDN edges (`Cache-Control: private, no-store`).
- **Object Storage:** Partition keys under `{tenantId}/{uuid}`, enforce server-side prefix checks on presigned URLs, and never accept client-controlled storage paths.
- **Background Jobs:** Include `tenantId` inside job payloads and **re-verify** entity ownership inside the worker (do not rely on enqueue-time checks alone).
- **Search & Vector Stores:** Inject mandatory `tenant_id` filter **before** ranking/top-`k` retrieval.
- **Connection Pools:** Always reset transaction-local settings (use `SET LOCAL` / `set_config(..., true)`), never session-global `SET`, so pooled connections never bleed tenant context across requests.

---

## 3. GraphQL Security

- Disable introspection and stack traces in production (or gate behind admin auth).
- Enforce hard limits on:
  - Query depth (e.g., `<= 8`)
  - Query complexity / cost budget (per field + list multiplier)
  - Alias count (prevents alias-based DoS / credential stuffing in a single HTTP request!)
  - Batch query count (disable or cap at `<= 5`)
  - Variable payload size & list `first`/`last` argument (`<= 100`)
- Enforce AuthN/AuthZ inside **every resolver/service method**, not only at the root query or gateway.
- Batch related lookups with per-request DataLoaders scoped to `(tenantId, userId)` to prevent N+1 **and** cross-request cache leaks.

---

## 4. WebSockets & Server-Sent Events (SSE)

- Verify exact `Origin` header allowlist during the HTTP upgrade handshake (CSWSH prevention).
- Authenticate on connection **and** re-validate token/session revocation periodically and before sensitive actions.
- Never pass bearer tokens in URL query strings (leaks into access logs and `Referer`); prefer `HttpOnly` cookie on same-origin or short-lived single-use upgrade ticket.
- Enforce per-connection message size cap, per-connection & per-user message rate limit, idle heartbeat timeout, and max concurrent connections per user/IP.
- Authorize every subscribed channel/topic server-side (`canSubscribe(ctx, topic)`).

---

## 5. SSRF-Safe Outbound Fetcher Checklist

Whenever code fetches a URL influenced by a user, webhook, or AI agent:

1. **Allowlist preferred:** Match exact trusted hostname + scheme when the destination set is known (e.g., Stripe, GitHub, S3).
2. **Protocol & URL hygiene:** Allow only `https:` (or `http:` only if explicitly required and safe); reject embedded `user:pass@` credentials and non-standard ports unless allowlisted.
3. **Resolve DNS once & validate ALL returned IPs** (IPv4 and IPv6), rejecting:
   - Loopback: `127.0.0.0/8`, `::1/128`
   - Unspecified / this-network: `0.0.0.0/8`, `::/128`
   - RFC1918 private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - Link-local & cloud metadata: `169.254.0.0/16` (`169.254.169.254`), `fe80::/10`
   - CGNAT / shared space: `100.64.0.0/10`
   - Unique-local IPv6: `fc00::/7`
   - Multicast / reserved: `224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`
   - **IPv4-mapped IPv6** (`::ffff:a.b.c.d` — unwrap to IPv4 and re-check all rules above!)
   - Non-canonical encodings (decimal `2130706433`, octal `0177.0.0.1`, hex `0x7f000001`) are handled safely only when parsed strictly and checked against the resolved binary IP bytes.
4. **Pin the socket to the validated IP** (custom `lookup`/connect hook preserving TLS SNI + `Host` header) to defeat **DNS rebinding** TOCTOU.
5. **Redirects:** Set `redirect: 'manual'` (reject 3xx or re-run steps 2–4 on every hop with a cap `<= 3`).
6. **Resource limits:** Enforce connect timeout, total request timeout, and stream response body byte cap (e.g., `<= 2 MiB`).
7. **Cloud IMDS defense-in-depth:** Require IMDSv2 (session token + hop limit 1) and outbound egress firewall rules.

---

## 6. File Upload & Archive Pipeline

1. Prefer direct presigned upload to a **quarantine bucket** (separate cookie-less domain), never through memory buffers on the main API server.
2. Cap byte size server-side **and** in the presigned policy (`content-length-range`).
3. Verify magic bytes (first header bytes), not filename extension or client `Content-Type`.
4. Ignore user filename on disk: store under CSPRNG UUID key; verify canonical resolved path stays inside storage root and reject symlinks (`O_NOFOLLOW`).
5. Strip polyglots/EXIF GPS metadata by re-encoding images (e.g., `sharp`/Pillow) in a sandboxed worker with pixel-dimension caps (defeats decompression bombs).
6. Never serve user-uploaded SVG or HTML inline on the app origin (`Content-Disposition: attachment; filename="download"`, `X-Content-Type-Options: nosniff`).
7. Archive extraction (ZIP/tar): cap entry count, per-entry uncompressed size, total uncompressed size, compression ratio (e.g., `<= 100:1`), and reject `..`, absolute paths, hardlinks, symlinks, and device nodes.

---

## 7. Supply Chain, Docker & GitHub Actions CI/CD

- **GitHub Actions:**
  - Set top-level `permissions: read-all` (or `contents: read`) and grant write scopes only on the single job that needs them.
  - Pin third-party actions to **full 40-char commit SHAs** (not floating `@v4` or `@main` tags).
  - Never interpolate untrusted event fields (`github.event.issue.title`, PR branch/body) directly inside `run:` shell commands — pass via `env:` and double-quote `"$VAR"`.
  - Never combine `pull_request_target` with `actions/checkout` of PR head code.
- **Dependencies & Secrets:**
  - Commit lockfiles; install with `--frozen-lockfile` / `npm ci`.
  - Run automated vulnerability audits + secret scanning (`gitleaks`, CodeQL/SARIF) in CI.
- **Containers:**
  - Multi-stage builds, minimal/distroless base image pinned by digest, explicit non-root `USER`, read-only root filesystem, drop Linux capabilities (`CAP_DROP: ALL`), zero secrets baked into `ENV`/`ARG`/image layers.
