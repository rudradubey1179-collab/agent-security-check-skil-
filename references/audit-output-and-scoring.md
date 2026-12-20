# Audit Output Contract, Severity Scoring & Suppression Policy

Consistent reporting structure for both **Audit / Review Mode** and
**Build / Harden Mode**.

---

## 1. Severity Rubric

| Severity | Criteria | Typical Examples | SLA / Gate |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | Unauthenticated or trivial exploit with severe impact: RCE, auth bypass, cross-tenant data dump, arbitrary money/balance theft, secret exposure | SQLi/command injection on untrusted input, hardcoded prod signing secret, missing auth on admin/refund route, `alg: none` JWT bypass, confused-deputy destructive agent tool | Block merge/deploy immediately |
| **HIGH** | Exploitable vulnerability with significant impact (often authenticated or timing-dependent) | IDOR/BOLA, mass assignment to `role`/`balance`, race condition double-spend, SSRF, stored XSS, weak password hashing, missing webhook signature check, prompt injection to unauthorized write | Block merge until remediated |
| **MEDIUM** | Requires chained conditions, user interaction, or yields bounded impact/abuse | Missing rate limit on expensive route, missing CSRF on low-value action, non-constant-time token check, overly broad CORS, unbounded pagination / N+1 DoS, verbose error disclosure | Remediate in current cycle |
| **LOW** | Defense-in-depth weakness or minor hygiene/optimality defect | Missing secondary security header (`Permissions-Policy`), non-CSPRNG ID for non-secret UI key, redundant `O(n²)` loop on small bounded list | Fix opportunistically or schedule |
| **INFO** | Architectural hardening suggestion, audit observation, or verified invariant note | Consider adding Postgres RLS, rotate signing keys quarterly | Track as backlog |

When uncertain between two tiers, score conservatively by **realistic attacker
capability × blast radius** — never inflate noise or downplay exploitable flaws.

---

## 2. Finding Record Format (Audit / Review Mode)

Sort findings highest severity first (`CRITICAL` → `INFO`):

```markdown
### [HIGH] (CWE-639 / API1:2023) `src/orders.ts:42` — Missing ownership check on order lookup

- **Attack scenario:** Authenticated User A sends `GET /orders/<user-b-uuid>` and reads User B's PII and shipping address.
- **Root cause:** Query filters only by `id` without scoping to `session.tenantId` and `session.userId`.
- **Fix:** Scope query to `{ id, tenantId: session.tenantId, userId: session.userId }`; return `404` when absent (do not reveal existence).
- **Verification:** Add integration test asserting User A receives `404` for User B's order ID.
```

End every Audit report with:
1. **Scan Coverage & Blind Spots:** What was checked (static scan + manual trace) and what could not be verified (e.g., runtime IAM/DB grants, external WAF).
2. **Merge Verdict:** `BLOCK` (any unresolved `CRITICAL`/`HIGH`), `FIX_BEFORE_PROD` (`MEDIUM`), or `PASS_WITH_NOTES`.

---

## 3. Build / Harden Mode Output Format

1. **Vulnerabilities & Bottlenecks Found (if modifying existing code):**
   Concise bullet list: `[SEVERITY] (CWE) Issue -> Exact Fix Applied`.
2. **Production Code:** Complete, self-contained, runnable, hardened code with
   zero placeholders, zero omitted validation, and flat guard-clause flow.
3. **Required Schema / Config / Env Notes:** Exact DB `UNIQUE`/`CHECK`/index
   DDL, RLS policies, and required env vars (with minimum entropy requirements).
4. **Verification Evidence:** Commands/tests actually executed (and explicit note
   for any check that could not be run in the current environment).

---

## 4. Inline Suppression Policy (Static Scanner)

Suppressions are allowed **only** for verified false positives or documented
compensating controls — never to silence real risks to turn CI green.

Supported syntax (must include `-- <reason>`):

```ts
// sec-ignore: SEC-CRYPTO-002 -- non-security UI animation jitter only
const offset = Math.random();
```

```python
# sec-ignore: SEC-EXEC-001 -- hardcoded internal binary, zero user input
subprocess.run(["/usr/bin/true"], shell=False, check=True)
```

Every suppression requires:
- Exact rule ID (never wildcard/blanket suppressions)
- Specific, auditable reason after `--`
- Reviewer sign-off in PR review
