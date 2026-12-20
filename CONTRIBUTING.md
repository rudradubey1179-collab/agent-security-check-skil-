# Contributing to `secure-optimal-engineer`

Contributions that sharpen real-world security accuracy, reduce false positives,
or expand AI-agent/backend hardening guidance are welcome.

## Ground Rules

1. **High signal over noise:** Every rule or checklist item must map to a real
   exploit class (`CWE` + `OWASP`), explain the concrete attack path, and give a
   minimal, actionable fix.
2. **Keep `SKILL.md` lean:** Put deep tables, DDL, and language snippets in
   `references/` to preserve progressive disclosure (budget: `<= 350` lines in
   `SKILL.md`).
3. **Zero external runtime dependencies:** Scripts in `scripts/` must remain
   dependency-free Node.js ES modules so they run reliably in sandboxed agent
   environments.
4. **No catastrophic backtracking:** Keep every rule regex linear-time (avoid
   nested quantifiers).
5. **Defensive fixtures only:** Never commit real secrets, active credentials,
   or weaponized exploit payloads. Build synthetic test fixtures dynamically
   where needed.

## Adding or Updating a Rule

1. Add the rule definition to `RULES` in `scripts/security-check.mjs` with a
   unique `SEC-<DOMAIN>-<NNN>` ID, accurate severity, `cwe`, `owasp`, `title`,
   `remediation`, and `languages`.
2. Add both a **true-positive** test case and a **clean/hardened** check in
   `tests/test_security_check.mjs`.
3. Update the matching section under `references/` if the pattern introduces new
   remediation guidance.
4. Run all verification commands locally:

```bash
node scripts/validate-skill.mjs
node --test tests/test_security_check.mjs
node scripts/security-check.mjs examples/hardened --fail-on low
```

## Pull Request Checklist

- All tests and validator checks pass with zero unapproved suppressions.
- Inline `sec-ignore:` comments include exact rule ID and `-- <reason>`.
- `CHANGELOG.md` is updated for user-facing rule or guidance changes.
