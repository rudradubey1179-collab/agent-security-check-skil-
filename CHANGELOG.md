# Changelog

All notable changes to `secure-optimal-engineer` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-20

### Added
- **Progressive-disclosure `SKILL.md`** with 6 non-negotiable core laws,
  Build/Harden vs. Audit/Review modes, 4-phase execution workflow, quick gate,
  and 8-point pre-output audit checklist.
- **Six deep reference guides under `references/`:**
  - `owasp-hardening-matrix.md` (AuthN, AuthZ, Idempotency, Rate Limits,
    Business Logic, Injection, SSRF, Uploads, Crypto, Headers with CWE/OWASP IDs)
  - `database-and-concurrency.md` (PostgreSQL isolation, lock ordering,
    idempotency DDL, double-entry ledger, transactional outbox, refresh rotation,
    ESR indexes & keyset pagination)
  - `ai-agent-and-llm-security.md` (OWASP LLM Top 10:2025, prompt injection,
    confused-deputy prevention, HITL argument-hash approvals, RAG ACL
    pre-filtering, MCP supply-chain hardening, runaway loop/cost budgets)
  - `language-patterns.md` (TypeScript/Node.js, Python/FastAPI, Go, PostgreSQL RLS)
  - `api-and-infra-checklist.md` (Webhooks, multi-tenant SaaS, GraphQL,
    WebSockets/SSE, DNS-pinned SSRF, upload/archive pipeline, GitHub Actions &
    Docker hardening)
  - `audit-output-and-scoring.md` (Severity rubric, Audit & Harden output
    templates, inline suppression policy)
- **Zero-dependency CLI scripts (`scripts/`):**
  - `security-check.mjs` — static triage scanner with 25 rules, secret
    redaction, reasoned `sec-ignore` suppressions, and `text`, `markdown`,
    `json`, and `sarif` (2.1.0) outputs.
  - `validate-skill.mjs` — validates frontmatter, progressive-disclosure line
    budget, internal relative links, rule metadata, and repo dogfood scan.
- **Vulnerable vs. Hardened examples** (`examples/vulnerable/` and
  `examples/hardened/`) including `schema.sql` with RLS and invariants.
- **Automated `node --test` suite** and least-privilege GitHub Actions CI
  workflow with SARIF upload support.
