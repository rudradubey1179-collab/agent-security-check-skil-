import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { RULES, scanContent, scanPath } from '../scripts/security-check.mjs';
import { validateSkill } from '../scripts/validate-skill.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCANNER_CLI = path.join(REPO_ROOT, 'scripts', 'security-check.mjs');

function ruleIds(findings) {
  return new Set(findings.map((f) => f.ruleId));
}

describe('security-check static triage rules', () => {
  it('detects seeded vulnerabilities in examples/vulnerable/checkout_api.ts', () => {
    const res = scanPath(path.join(REPO_ROOT, 'examples', 'vulnerable', 'checkout_api.ts'));
    const ids = ruleIds(res.findings);
    for (const expected of [
      'SEC-SECRET-002',
      'SEC-CRYPTO-001',
      'SEC-CRYPTO-002',
      'SEC-AUTH-002',
      'SEC-MONEY-001',
      'SEC-LOG-001',
      'SEC-SQL-001',
      'SEC-DB-001',
      'SEC-AUTHZ-001',
      'SEC-SSRF-001',
      'SEC-ERR-001',
      'SEC-CORS-001',
    ]) {
      assert.ok(ids.has(expected), `Expected ${expected} in ${[...ids].join(', ')}`);
    }
  });

  it('detects seeded vulnerabilities in examples/vulnerable/agent_tool.py', () => {
    const res = scanPath(path.join(REPO_ROOT, 'examples', 'vulnerable', 'agent_tool.py'));
    const ids = ruleIds(res.findings);
    for (const expected of [
      'SEC-SECRET-002',
      'SEC-AGENT-001',
      'SEC-SQL-001',
      'SEC-DB-001',
      'SEC-EXEC-001',
      'SEC-DESER-001',
      'SEC-CODE-001',
    ]) {
      assert.ok(ids.has(expected), `Expected ${expected} in ${[...ids].join(', ')}`);
    }
  });

  it('produces zero findings on examples/hardened/', () => {
    const res = scanPath(path.join(REPO_ROOT, 'examples', 'hardened'));
    assert.deepEqual(res.findings, []);
  });

  it('detects GitHub Actions supply-chain flaws and expression injection', () => {
    const yaml = [
      'on: pull_request_target',
      'jobs:',
      '  triage:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - run: |',
      '          echo "${{ github.event.issue.title }}"',
    ].join('\n');
    const ids = ruleIds(scanContent(yaml, '.github/workflows/bad.yml', '.yml'));
    assert.ok(ids.has('SEC-GHA-003'));
    assert.ok(ids.has('SEC-GHA-002'));
    assert.ok(ids.has('SEC-GHA-001'));
  });

  it('detects hardcoded secrets and redacts them from snippets', () => {
    // Construct dummy test literal dynamically so the test file itself has no token literal.
    const fakeKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const sample = `const awsKey = "${fakeKey}";\n`;
    const findings = scanContent(sample, 'src/cfg.ts', '.ts');
    const secretHit = findings.find((f) => f.ruleId === 'SEC-SECRET-001');
    assert.ok(secretHit, 'Expected SEC-SECRET-001');
    assert.equal(secretHit.snippet.includes(fakeKey), false);
    assert.match(secretHit.snippet, /REDACTED/);
  });

  it('honors inline sec-ignore suppressions only when a reason is provided', () => {
    const withReason = [
      '// sec-ignore: SEC-CODE-001 -- isolated static test case',
      'const x = eval("1+1");',
    ].join('\n');
    assert.equal(scanContent(withReason, 'src/a.ts', '.ts').length, 0);

    const withoutReason = [
      '// sec-ignore: SEC-CODE-001',
      'const x = eval("1+1");',
    ].join('\n');
    assert.equal(scanContent(withoutReason, 'src/a.ts', '.ts').length, 1);
  });

  it('emits valid SARIF 2.1.0 and fails with exit code 1 above threshold', () => {
    let status = 0;
    let stdout = '';
    try {
      execFileSync(
        process.execPath,
        [SCANNER_CLI, path.join(REPO_ROOT, 'examples', 'vulnerable'), '--format', 'sarif', '--fail-on', 'high'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
    } catch (err) {
      status = err.status;
      stdout = err.stdout;
    }
    assert.equal(status, 1);
    const sarif = JSON.parse(stdout);
    assert.equal(sarif.version, '2.1.0');
    assert.ok(Array.isArray(sarif.runs) && sarif.runs.length === 1);
    assert.ok(sarif.runs[0].results.length > 0);
  });

  it('exits 0 on clean hardened fixtures and exposes unique rule IDs', () => {
    const out = execFileSync(
      process.execPath,
      [SCANNER_CLI, path.join(REPO_ROOT, 'examples', 'hardened'), '--format', 'json', '--fail-on', 'low'],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.findings.length, 0);
    assert.equal(new Set(RULES.map((r) => r.id)).size, RULES.length);
  });
});

describe('skill validation and repository dogfooding', () => {
  it('validates SKILL.md, relative links, rule metadata, and repo dogfood scan', () => {
    assert.deepEqual(validateSkill(REPO_ROOT), []);
  });
});
