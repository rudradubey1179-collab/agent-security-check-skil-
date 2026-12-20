## Summary

Describe the security rule, reference update, or fix in 1–3 concise bullets.

## Security & Quality Checklist

- [ ] No real secrets, tokens, or unauthorized exploit payloads committed
- [ ] `node scripts/validate-skill.mjs` passes
- [ ] `node --test tests/test_security_check.mjs` passes
- [ ] `SKILL.md` remains concise (`<= 350` lines); deep content lives in `references/`
- [ ] Any `sec-ignore:` suppression includes exact rule ID and `-- <reason>`
- [ ] Regexes added to `scripts/security-check.mjs` avoid nested quantifiers (ReDoS-safe)
