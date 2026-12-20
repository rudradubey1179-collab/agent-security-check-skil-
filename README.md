# secure-optimal-engineer

**An AI agent security audit, active hardening, and optimal engineering skill** —
built for [Agent Skills](https://agentskills.io)-compatible coding agents
(Google Antigravity, Claude Code, Codex CLI, Cursor, and more).

Ships with a lean progressive-disclosure `SKILL.md`, six deep reference guides
(including **OWASP Top 10**, **PostgreSQL concurrency**, and **OWASP LLM / AI
Agent security**), vulnerable vs. hardened side-by-side examples, and a
**zero-dependency static security triage scanner** with **SARIF 2.1.0** output
for GitHub Code Scanning.

> **Defensive scope:** Use strictly on systems and codebases you own or are
> authorized to audit and harden.

---

## Why This Skill Exists

General AI coding assistants optimize for *"looks runnable"* — often leaving
behind IDOR/BOLA flaws, mass assignment, check-then-act race conditions,
floating-point money bugs, hardcoded secret fallbacks, DNS-rebinding SSRF, or
confused-deputy agent tools.

`secure-optimal-engineer` forces a structured **4-phase adversarial workflow**
every time an agent writes, refactors, or reviews code:

1. **Threat & Bottleneck Audit** — map trust boundaries, run static triage, and
   hunt logic flaws (IDOR, BFLA, TOCTOU, replays, prompt injection, N+1).
2. **Invariant Design** — specify tenant scoping, atomic DB constraints,
   integer money bounds, state transitions, and tool permissions.
3. **Hardened Implementation** — enforce invariants at the lowest reliable
   layer with flat, concise, strictly typed code.
4. **Adversarial Self-Audit** — attack the draft concurrently, tamper with
   IDs/prices/refunds/arguments, and patch every gap before responding.

---

## Architecture (Progressive Disclosure)

```text
secure-optimal-engineer/
├── SKILL.md                           # Lean entrypoint (~212 lines) loaded on demand
├── references/
│   ├── owasp-hardening-matrix.md      # AuthN, AuthZ, Idempotency, Rate Limits, Payments, Injection, SSRF, Crypto, Headers
│   ├── database-and-concurrency.md    # Isolation levels, lock order, idempotency DDL, ledger, outbox, indexes
│   ├── ai-agent-and-llm-security.md   # Prompt injection, tool AuthZ, HITL approvals, RAG ACLs, MCP supply chain
│   ├── language-patterns.md           # TypeScript/Node, Python/FastAPI, Go, PostgreSQL RLS patterns
│   ├── api-and-infra-checklist.md     # Webhooks, SaaS tenancy, GraphQL, WebSockets, uploads, SSRF pinning, CI/CD
│   └── audit-output-and-scoring.md    # Severity rubric, Audit vs. Harden templates, suppression policy
├── scripts/
│   ├── security-check.mjs             # Zero-dependency CLI scanner (text, markdown, json, sarif 2.1.0)
│   └── validate-skill.mjs             # Validates frontmatter, links, line budget, rules, and dogfood scan
├── examples/
│   ├── vulnerable/                    # Intentionally flawed synthetic fixtures (test cases only)
│   └── hardened/                      # Hardened TS checkout, Python agent tool, and PostgreSQL RLS schema
├── tests/
│   └── test_security_check.mjs        # Automated node:test verification suite
└── .github/workflows/ci.yml           # Least-privilege SHA-pinned CI workflow
```

Keeping `SKILL.md` compact minimizes context-window overhead while letting agents
pull only the exact reference guide required for the current task.

---

## Installation

Clone the repository and place (or symlink) it into your agent's skills
directory:

### Google Antigravity

Global (all workspaces):

```bash
git clone https://github.com/rudradubey1179-collab/agent-security-check-skil-.git ~/.gemini/config/skills/secure-optimal-engineer
```

Project-local (shared via repo):

```bash
mkdir -p .agents/skills
git clone https://github.com/rudradubey1179-collab/agent-security-check-skil-.git .agents/skills/secure-optimal-engineer
```

Windows PowerShell (global):

```powershell
git clone https://github.com/rudradubey1179-collab/agent-security-check-skil-.git "$HOME\.gemini\config\skills\secure-optimal-engineer"
```

### Claude Code / Other Skill-Compatible Agents

Copy or symlink this folder into your agent's `skills/` directory (e.g.,
`~/.claude/skills/secure-optimal-engineer` or `.claude/skills/secure-optimal-engineer`).

---

## CLI Static Security Triage Scanner

Requires **Node.js >= 18**. Zero `npm install` needed.

```bash
# Human-readable report (fails with exit code 1 on HIGH or CRITICAL findings)
node scripts/security-check.mjs path/to/repo --fail-on high

# Markdown table (ready for PR reviews or agent summaries)
node scripts/security-check.mjs path/to/repo --format markdown --exclude tests,fixtures

# JSON output
node scripts/security-check.mjs path/to/repo --format json --output report.json

# SARIF 2.1.0 for GitHub Code Scanning
node scripts/security-check.mjs path/to/repo --format sarif --output security.sarif
```

### Key Scanner Guarantees
- **25 high-signal rules** covering secrets, fallback env secrets, JWT `alg: none`,
  timing-unsafe comparisons, mass assignment, SQLi, shell/eval sinks, XSS,
  unsafe deserialization, weak crypto, non-CSPRNG tokens, disabled TLS, CORS +
  credentials, NoSQL `$where`, prototype pollution, SSRF, stack-trace/secret
  leaks, float money, confused-deputy AI tool args, `SELECT *`, and GitHub
  Actions supply-chain flaws.
- **Secret redaction** — lines matching credential or log rules are redacted in
  CLI/JSON/SARIF output so logs never leak raw secrets.
- **Auditable suppressions** — inline `sec-ignore: <RULE-ID> -- <reason>` is
  honored only when an exact rule ID and non-empty reason are supplied.
- **Fail-closed traversal** — skips symlinks, caps file size (2 MiB) and count
  (5,000), and uses linear-time regexes to resist DoS/ReDoS.

> **Important:** Static triage is a fast floor, not a substitute for manual
> review of authorization scoping, concurrency races, business logic, and
> indirect prompt injection.

---

## Verification & Self-Tests

```bash
node scripts/validate-skill.mjs
node --test tests/test_security_check.mjs
```

---

## GitHub Code Scanning Integration (Optional)

To upload SARIF results to GitHub Security alerts, add a job with
`permissions: { security-events: write, contents: read }` running
`node scripts/security-check.mjs . --format sarif --output security.sarif --fail-on none`
and upload `security.sarif` via `github/codeql-action/upload-sarif` (pinned to a
verified 40-character commit SHA).

---

## Contributing & Security

- Contributions: see [CONTRIBUTING.md](./CONTRIBUTING.md)
- Vulnerability reports: see [SECURITY.md](./SECURITY.md)
- Changes: see [CHANGELOG.md](./CHANGELOG.md)

## License

Released under the [MIT License](./LICENSE).
