#!/usr/bin/env node
/**
 * Zero-dependency static security triage scanner for secure-optimal-engineer.
 * Emits text, markdown, JSON, or SARIF 2.1.0 for local audits and GitHub CI.
 *
 * Usage:
 *   node scripts/security-check.mjs [target] [--format text|markdown|json|sarif]
 *     [--fail-on critical|high|medium|low|info|none] [--exclude path1,path2]
 *     [--output file]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SEVERITY_RANK = new Map([
  ['info', 1],
  ['low', 2],
  ['medium', 3],
  ['high', 4],
  ['critical', 5],
]);

const SARIF_LEVEL = new Map([
  ['info', 'note'],
  ['low', 'note'],
  ['medium', 'warning'],
  ['high', 'error'],
  ['critical', 'error'],
]);

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  'out',
  '__pycache__',
  '.venv',
  'venv',
  'coverage',
  'vendor',
  '.pytest_cache',
]);

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.jsx',
  '.ts', '.mts', '.cts', '.tsx',
  '.py',
  '.go',
  '.sql',
  '.yml', '.yaml',
  '.sh', '.bash',
  '.env',
]);

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5000;
const SUPPRESSION_RE = /(?:\/\/|#|--)\s*sec-ignore:\s*([A-Z0-9-]+)\s+--\s+(\S.{2,})/;

const JS_TS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const PY = new Set(['.py']);
const GO = new Set(['.go']);
const SQL = new Set(['.sql']);
const YAML = new Set(['.yml', '.yaml']);
const ALL_CODE = new Set([...JS_TS, ...PY, ...GO, ...SQL, '.sh', '.bash']);

export const RULES = [
  {
    id: 'SEC-SECRET-001',
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: 'A02:2021',
    title: 'Hardcoded high-confidence credential or private key',
    remediation: 'Remove the secret, rotate it immediately, and load credentials from a secret manager or validated env var.',
    redact: true,
    languages: new Set([...ALL_CODE, ...YAML, '.env']),
    patterns: [
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
      /\bsk_live_[A-Za-z0-9]{20,}\b/,
      /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/,
    ],
  },
  {
    id: 'SEC-SECRET-002',
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A02:2021',
    title: 'Hardcoded fallback value for secret environment variable',
    remediation: 'Fail fast at startup if required secrets are missing or below minimum entropy; never provide literal fallbacks.',
    redact: true,
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /process\.env\.[A-Z0-9_]*(?:SECRET|TOKEN|PRIVATE_KEY|API_KEY|PASSWORD)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*['"`][^'"`]+['"`]/,
      /os\.(?:getenv|environ\.get)\(\s*['"][A-Z0-9_]*(?:SECRET|TOKEN|PRIVATE_KEY|API_KEY|PASSWORD)[A-Z0-9_]*['"]\s*,\s*['"][^'"]+['"]\s*\)/,
    ],
  },
  {
    id: 'SEC-AUTH-001',
    severity: 'critical',
    cwe: 'CWE-347',
    owasp: 'A07:2021',
    title: 'JWT allows "none" algorithm',
    remediation: 'Explicitly pin allowed signing algorithms (e.g., ["EdDSA"] or ["HS256"]) and require iss, aud, and exp claims.',
    languages: new Set([...JS_TS, ...PY, ...GO]),
    patterns: [
      /algorithms\s*[:=]\s*\[[^\]]*['"]none['"]/i,
      /\balg['"]?\s*[:=]\s*['"]none['"]/i,
    ],
  },
  {
    id: 'SEC-AUTH-002',
    severity: 'high',
    cwe: 'CWE-208',
    owasp: 'A07:2021',
    title: 'Possible non-constant-time comparison on secret, token, or signature',
    remediation: 'Use crypto.timingSafeEqual (Node), hmac.compare_digest (Python), or subtle.ConstantTimeCompare (Go).',
    languages: new Set([...JS_TS, ...PY, ...GO]),
    patterns: [
      /\b(?:signature|hmac|expectedSig|providedSig|apiKey|api_key|csrfToken|csrf_token|resetToken|reset_token)\s*(?:===|!==|==|!=)\s*(?!null\b|undefined\b|None\b|""|'')/,
      /(?!null\b|undefined\b|None\b|""|'')\b[A-Za-z_][A-Za-z0-9_]*\s*(?:===|!==|==|!=)\s*(?:signature|hmac|expectedSig|providedSig|apiKey|api_key|csrfToken|csrf_token)\b/,
    ],
  },
  {
    id: 'SEC-AUTHZ-001',
    severity: 'high',
    cwe: 'CWE-915',
    owasp: 'API3:2023',
    title: 'Potential mass assignment from raw request payload',
    remediation: 'Validate input with a strict allowlist schema (Zod .strict(), Pydantic extra="forbid", Go DisallowUnknownFields) and pick explicit fields.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\.(?:update|create|insert|findOneAndUpdate)\(\s*req\.body\b/,
      /\bdata\s*:\s*(?:req\.body|\{\s*\.\.\.req\.body\b)/,
      /\*\*\s*(?:payload|body|data|req_body)\.(?:dict|model_dump)\(/,
    ],
  },
  {
    id: 'SEC-SQL-001',
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    title: 'Dynamic SQL query built via interpolation or concatenation',
    remediation: 'Use parameterized queries/prepared statements; map dynamic identifiers (ORDER BY, columns) through a strict allowlist.',
    languages: new Set([...JS_TS, ...PY, ...GO]),
    patterns: [
      /\.(?:query|execute|raw)\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i,
      /\.(?:query|execute|raw)\(\s*f"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{/i,
      /\.(?:query|execute|raw)\(\s*f'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{/i,
      /\.(?:query|execute|raw)\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+/i,
      /\.(?:query|execute|raw)\(\s*'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+/i,
      /\btext\(\s*f"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{/i,
      /\btext\(\s*f'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{/i,
      /\b(?:query|sql|stmt)\s*=\s*f"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{/i,
      /\b(?:query|sql|stmt)\s*=\s*f'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{/i,
      /\b(?:query|sql|stmt)\s*=\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i,
    ],
  },
  {
    id: 'SEC-EXEC-001',
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    title: 'Shell command execution sink',
    remediation: 'Avoid shells; use execFile/spawn or subprocess.run with argument arrays, shell: false, and strict allowlists.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\bshell\s*=\s*True\b/,
      /\bchild_process\s*\.\s*exec\s*\(/,
      /\bos\.(?:system|popen)\s*\(/,
    ],
  },
  {
    id: 'SEC-CODE-001',
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    title: 'Dynamic code evaluation (eval / new Function)',
    remediation: 'Never evaluate untrusted strings as code; use safe parsers (JSON.parse, ast.literal_eval) or explicit dispatch maps.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /(?<![.\w])eval\s*\(/,
      /\bnew\s+Function\s*\(/,
    ],
  },
  {
    id: 'SEC-XSS-001',
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    title: 'Dangerous HTML or DOM injection sink',
    remediation: 'Use contextual auto-escaping; if HTML is required, sanitize strictly with DOMPurify and enforce a nonce-based CSP.',
    languages: JS_TS,
    patterns: [
      /\bdangerouslySetInnerHTML\b/,
      /\.(?:innerHTML|outerHTML)\s*=/,
      /\bdocument\.write\s*\(/,
    ],
  },
  {
    id: 'SEC-DESER-001',
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    title: 'Unsafe deserialization call',
    remediation: 'Use JSON or yaml.safe_load with strict schema validation; never deserialize untrusted pickle, marshal, or unsafe YAML.',
    languages: PY,
    patterns: [
      /\bpickle\.loads?\s*\(/,
      /\bmarshal\.loads?\s*\(/,
      /\byaml\.load\s*\((?![^)]*SafeLoader)/,
    ],
  },
  {
    id: 'SEC-CRYPTO-001',
    severity: 'high',
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    title: 'Weak cryptographic hash or cipher algorithm',
    remediation: 'Use Argon2id/bcrypt/scrypt for passwords, SHA-256/HMAC-SHA-256 for digests, and AES-256-GCM or XChaCha20-Poly1305 for encryption.',
    languages: new Set([...JS_TS, ...PY, ...GO]),
    patterns: [
      /createHash\(\s*['"](?:md5|sha1)['"]\s*\)/i,
      /createCipheriv\(\s*['"]aes-(?:128|192|256)-ecb['"]/i,
      /hashlib\.(?:md5|sha1)\s*\(/i,
      /\b(?:crypto\/md5|crypto\/sha1)\b/,
    ],
  },
  {
    id: 'SEC-CRYPTO-002',
    severity: 'medium',
    cwe: 'CWE-338',
    owasp: 'A02:2021',
    title: 'Non-cryptographic PRNG used in security-sensitive context',
    remediation: 'Use CSPRNG APIs: crypto.randomBytes/randomUUID (Node), secrets module (Python), or crypto/rand (Go).',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\b(?:token|secret|otp|code|nonce|session|password|apiKey|api_key|reset|salt)\b[^;\n]{0,40}(?:Math\.random|random\.random)\s*\(/i,
    ],
  },
  {
    id: 'SEC-TLS-001',
    severity: 'high',
    cwe: 'CWE-295',
    owasp: 'A07:2021',
    title: 'TLS certificate verification disabled',
    remediation: 'Keep TLS verification enabled; configure private CA roots explicitly via trusted env/cert bundles.',
    languages: new Set([...JS_TS, ...PY, ...GO]),
    patterns: [
      /\brejectUnauthorized\s*:\s*false\b/,
      /\bverify\s*=\s*False\b/,
      /\bInsecureSkipVerify\s*:\s*true\b/,
      /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
    ],
  },
  {
    id: 'SEC-NOSQL-001',
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A03:2021',
    title: 'Dangerous NoSQL JavaScript execution operator',
    remediation: 'Remove $where/$function operators and validate scalar input types strictly against allowlist schemas.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /['"]\$(?:where|function)['"]\s*:/,
    ],
  },
  {
    id: 'SEC-PROTO-001',
    severity: 'high',
    cwe: 'CWE-1321',
    owasp: 'A08:2021',
    title: 'Direct prototype mutation sink',
    // sec-ignore: SEC-PROTO-001 -- remediation message names forbidden keys
    remediation: 'Use Map for dynamic keys, reject __proto__/constructor/prototype keys, and guard lookups with Object.hasOwn.',
    languages: JS_TS,
    patterns: [
      // sec-ignore: SEC-PROTO-001 -- static rule regex definition
      /__proto__/,
      /\bconstructor\.prototype\b/,
    ],
  },
  {
    id: 'SEC-SSRF-001',
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'A10:2021',
    title: 'Outbound HTTP request directly using untrusted request field',
    remediation: 'Allowlist destinations or resolve DNS once, block private/loopback/metadata/IPv4-mapped ranges, pin the resolved IP, and disable redirects.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\bfetch\s*\(\s*req\.(?:body|query|params)\./,
      /\baxios\.(?:get|post|put|request)\s*\(\s*req\.(?:body|query|params)\./,
      /\brequests\.(?:get|post|put|request)\s*\(\s*(?:request\.|payload\.)/,
      /\bhttpx\.(?:get|post|put|request)\s*\(\s*(?:request\.|payload\.)/,
    ],
  },
  {
    id: 'SEC-ERR-001',
    severity: 'medium',
    cwe: 'CWE-209',
    owasp: 'A05:2021',
    title: 'Stack trace exposed in HTTP response',
    remediation: 'Log full error context server-side with redaction and return a sanitized error code plus request correlation ID.',
    languages: JS_TS,
    patterns: [
      /res(?:\.status\(\d{3}\))?\.(?:send|json)\s*\([^)\n]*\b(?:err|error)\.stack\b/,
    ],
  },
  {
    id: 'SEC-LOG-001',
    severity: 'medium',
    cwe: 'CWE-532',
    owasp: 'A09:2021',
    title: 'Potential secret or credential written to logs',
    remediation: 'Redact authorization headers, cookies, passwords, tokens, and API keys before emitting structured logs.',
    redact: true,
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\b(?:console\.(?:log|info|warn|error)|logger\.(?:info|debug|warn|error))\s*\([^)\n]*\b(?:req\.headers\.authorization|req\.headers\.cookie|password|apiSecret|api_key|refreshToken|refresh_token|accessToken|access_token)\b/i,
    ],
  },
  {
    id: 'SEC-MONEY-001',
    severity: 'medium',
    cwe: 'CWE-682',
    owasp: 'A04:2021',
    title: 'Floating-point parsing used on financial value',
    remediation: 'Represent currency in integer minor units (cents/paise) or exact DECIMAL/NUMERIC; never use IEEE-754 floats for money.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /\bparseFloat\s*\([^)\n]*(?:price|amount|total|balance|refund|discount|subtotal)\b/i,
      /(?<![.\w])float\s*\([^)\n]*(?:price|amount|total|balance|refund|discount|subtotal)\b/i,
    ],
  },
  {
    id: 'SEC-AGENT-001',
    severity: 'high',
    cwe: 'CWE-863',
    owasp: 'LLM06:2025',
    title: 'Possible confused-deputy AI tool parameter accepting identity or role',
    remediation: 'Bind user_id, tenant_id, and role from authenticated server context outside the LLM tool schema and handler arguments.',
    languages: new Set([...JS_TS, ...PY]),
    patterns: [
      /def\s+[a-zA-Z0-9_]*tool[a-zA-Z0-9_]*\s*\([^)]*\b(?:user_id|tenant_id|role|is_admin)\b/,
      /function\s+[a-zA-Z0-9_]*[Tt]ool[a-zA-Z0-9_]*\s*\([^)]*\b(?:userId|tenantId|role|isAdmin)\b/,
    ],
  },
  {
    id: 'SEC-DB-001',
    severity: 'low',
    cwe: 'CWE-200',
    owasp: 'API3:2023',
    title: 'Unscoped SELECT * may expose sensitive columns or over-fetch data',
    remediation: 'Explicitly project only required public columns to prevent leaking password hashes, tokens, or internal flags.',
    languages: new Set([...JS_TS, ...PY, ...GO, ...SQL]),
    patterns: [
      /\bSELECT\s+\*\s+FROM\b/i,
    ],
  },
  {
    id: 'SEC-GHA-002',
    severity: 'medium',
    cwe: 'CWE-829',
    owasp: 'A08:2021',
    title: 'GitHub Action pinned to mutable tag instead of full commit SHA',
    remediation: 'Pin third-party actions to a full 40-character commit SHA with a trailing version comment.',
    languages: YAML,
    fileFilter: (rel) => rel.includes('.github/workflows/'),
    patterns: [
      /^\s*-?\s*uses:\s*(?!\.\/)[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?@(?!([0-9a-f]{40})\b)[^\s#]+/,
    ],
  },
  {
    id: 'SEC-GHA-003',
    severity: 'high',
    cwe: 'CWE-829',
    owasp: 'A08:2021',
    title: 'Workflow uses pull_request_target trigger (verify untrusted checkout isolation)',
    remediation: 'Prefer pull_request; if pull_request_target is required, never check out or execute untrusted PR head code with elevated secrets.',
    languages: YAML,
    fileFilter: (rel) => rel.includes('.github/workflows/'),
    patterns: [
      /\bpull_request_target\b/,
    ],
  },
];

const CORS_RULE = {
  id: 'SEC-CORS-001',
  severity: 'high',
  cwe: 'CWE-942',
  owasp: 'A05:2021',
  title: 'Overly permissive CORS configuration paired with credentials',
  remediation: 'Validate Origin against an exact scheme+host+port allowlist Set; never combine wildcard or reflected origin with credentials: true.',
};

const GHA_EXPR_RULE = {
  id: 'SEC-GHA-001',
  severity: 'high',
  cwe: 'CWE-78',
  owasp: 'A03:2021',
  title: 'Untrusted GitHub event expression interpolated inside workflow run script',
  remediation: 'Pass untrusted event fields via env: variables and quote "$VAR" inside the shell script.',
};

function parseArgs(argv) {
  const opts = {
    target: '.',
    format: 'text',
    failOn: 'high',
    exclude: [],
    output: null,
  };
  let positionalSeen = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      return { help: true };
    }
    if (arg === '--format' || arg === '--fail-on' || arg === '--exclude' || arg === '--output') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) {
        throw new Error(`Missing value for ${arg}`);
      }
      i += 1;
      if (arg === '--format') {
        if (!['text', 'markdown', 'json', 'sarif'].includes(value)) {
          throw new Error(`Unsupported format: ${value}`);
        }
        opts.format = value;
      } else if (arg === '--fail-on') {
        if (value !== 'none' && !SEVERITY_RANK.has(value)) {
          throw new Error(`Unsupported --fail-on value: ${value}`);
        }
        opts.failOn = value;
      } else if (arg === '--exclude') {
        opts.exclude.push(
          ...value.split(',').map((s) => s.trim().replaceAll('\\', '/')).filter(Boolean),
        );
      } else {
        opts.output = value;
      }
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}`);
    }
    if (positionalSeen) {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
    opts.target = arg;
    positionalSeen = true;
  }
  return { help: false, opts };
}

function isExcluded(relPosix, excludePrefixes) {
  for (const raw of excludePrefixes) {
    const norm = raw.replace(/^\.\//, '').replace(/\/+$/, '');
    if (!norm) continue;
    if (relPosix === norm || relPosix.startsWith(`${norm}/`)) {
      return true;
    }
  }
  return false;
}

function collectFiles(rootAbs, targetAbs, excludePrefixes) {
  const results = [];
  const stack = [targetAbs];

  while (stack.length > 0) {
    const current = stack.pop();
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) continue;

    const relPosix = path.relative(rootAbs, current).replaceAll('\\', '/');
    if (relPosix && isExcluded(relPosix, excludePrefixes)) continue;

    if (stat.isDirectory()) {
      const base = path.basename(current);
      if (SKIP_DIRS.has(base)) continue;
      for (const entry of fs.readdirSync(current)) {
        stack.push(path.join(current, entry));
      }
      continue;
    }

    if (!stat.isFile()) continue;
    if (stat.size > MAX_FILE_BYTES) continue;

    const base = path.basename(current);
    const ext = path.extname(base).toLowerCase();
    const isEnv = base === '.env' || base.startsWith('.env.');
    if (!CODE_EXTS.has(ext) && !isEnv) continue;

    results.push({ abs: current, rel: relPosix || base, ext: isEnv ? '.env' : ext });
    if (results.length >= MAX_FILES) {
      throw new Error(`Scan file limit exceeded (${MAX_FILES}). Narrow target or add --exclude.`);
    }
  }

  results.sort((a, b) => a.rel.localeCompare(b.rel));
  return results;
}

function isCommentOnlyLine(trimmed, ext) {
  if (ext === '.py' || ext === '.yml' || ext === '.yaml' || ext === '.sh' || ext === '.bash' || ext === '.env') {
    return trimmed.startsWith('#');
  }
  if (ext === '.sql') {
    return trimmed.startsWith('--');
  }
  return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
}

function isSuppressed(lines, idx, ruleId) {
  const sameLine = lines[idx].match(SUPPRESSION_RE);
  if (sameLine && sameLine[1] === ruleId) return true;
  if (idx > 0) {
    const prevLine = lines[idx - 1].match(SUPPRESSION_RE);
    if (prevLine && prevLine[1] === ruleId) return true;
  }
  return false;
}

function formatSnippet(line, redact) {
  const clean = line.trim().slice(0, 140);
  return redact ? '[REDACTED — sensitive line matched]' : clean;
}

function pushFinding(findings, meta, fileRel, lineNum, snippet) {
  findings.push({
    ruleId: meta.id,
    severity: meta.severity,
    cwe: meta.cwe,
    owasp: meta.owasp,
    title: meta.title,
    remediation: meta.remediation,
    file: fileRel,
    line: lineNum,
    snippet,
  });
}

function scanWorkflowRunExpressions(lines, fileRel, findings) {
  let inRunBlock = false;
  let runIndent = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = raw.length - raw.trimStart().length;
    if (inRunBlock && indent <= runIndent) {
      inRunBlock = false;
    }

    const isRunKey = /^(?:-\s*)?run:\s*/.test(trimmed);
    const hasUntrustedExpr = /\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review|head_commit)/.test(raw);
    if (isRunKey) {
      if (hasUntrustedExpr && !isSuppressed(lines, i, GHA_EXPR_RULE.id)) {
        pushFinding(findings, GHA_EXPR_RULE, fileRel, i + 1, formatSnippet(raw, false));
      }
      if (/[|>]-?\s*$/.test(trimmed)) {
        inRunBlock = true;
        runIndent = indent;
      }
      continue;
    }

    if (inRunBlock && hasUntrustedExpr && !isSuppressed(lines, i, GHA_EXPR_RULE.id)) {
      pushFinding(findings, GHA_EXPR_RULE, fileRel, i + 1, formatSnippet(raw, false));
    }
  }
}

export function scanContent(content, fileRel, ext) {
  const findings = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || isCommentOnlyLine(trimmed, ext)) continue;

    for (const rule of RULES) {
      if (!rule.languages.has(ext)) continue;
      if (rule.fileFilter && !rule.fileFilter(fileRel)) continue;
      if (!rule.patterns.some((re) => re.test(line))) continue;
      if (isSuppressed(lines, i, rule.id)) continue;

      pushFinding(findings, rule, fileRel, i + 1, formatSnippet(line, Boolean(rule.redact)));
    }
  }

  if (YAML.has(ext) && fileRel.includes('.github/workflows/')) {
    scanWorkflowRunExpressions(lines, fileRel, findings);
  }

  if (JS_TS.has(ext) && /\bcredentials\s*:\s*true\b/.test(content)) {
    for (let i = 0; i < lines.length; i += 1) {
      if (/origin\s*:\s*(?:['"]\*['"]|true|req\.headers\.origin)/.test(lines[i])) {
        if (!isSuppressed(lines, i, CORS_RULE.id)) {
          pushFinding(findings, CORS_RULE, fileRel, i + 1, formatSnippet(lines[i], false));
        }
      }
    }
  }

  return findings;
}

export function scanPath(targetPath, { exclude = [] } = {}) {
  const targetAbs = path.resolve(targetPath);
  if (!fs.existsSync(targetAbs)) {
    throw new Error(`Target does not exist: ${targetPath}`);
  }
  const stat = fs.lstatSync(targetAbs);
  const rootAbs = stat.isDirectory() ? targetAbs : path.dirname(targetAbs);
  const files = collectFiles(rootAbs, targetAbs, exclude);

  const findings = [];
  for (const file of files) {
    const content = fs.readFileSync(file.abs, 'utf8');
    findings.push(...scanContent(content, file.rel, file.ext));
  }

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK.get(b.severity) ?? 0) - (SEVERITY_RANK.get(a.severity) ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    return fileDiff !== 0 ? fileDiff : a.line - b.line;
  });

  return { filesScanned: files.length, findings };
}

function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return counts;
}

function formatText({ filesScanned, findings }) {
  if (findings.length === 0) {
    return `PASS: Scanned ${filesScanned} file(s), 0 findings.\n`;
  }
  const lines = findings.map(
    (f) => `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}/${f.owasp}) ${f.file}:${f.line} — ${f.title}\n  ${f.snippet}\n  Fix: ${f.remediation}`,
  );
  const c = summarize(findings);
  lines.push(
    `\nScanned ${filesScanned} file(s): ${findings.length} finding(s) (critical=${c.critical}, high=${c.high}, medium=${c.medium}, low=${c.low}, info=${c.info})`,
  );
  return `${lines.join('\n')}\n`;
}

function formatMarkdown({ filesScanned, findings }) {
  const c = summarize(findings);
  const header = [
    '## Security Triage Report',
    '',
    `Scanned **${filesScanned}** file(s) — **${findings.length}** finding(s) ` +
      `(critical: ${c.critical}, high: ${c.high}, medium: ${c.medium}, low: ${c.low}, info: ${c.info}).`,
    '',
  ];
  if (findings.length === 0) {
    return [...header, 'No static findings detected. Still perform manual authz, concurrency, and business-logic review.'].join('\n') + '\n';
  }
  const table = [
    '| Severity | Rule | CWE / OWASP | Location | Issue | Fix |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...findings.map(
      (f) => `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${f.cwe} / ${f.owasp} | \`${f.file}:${f.line}\` | ${f.title} | ${f.remediation} |`,
    ),
  ];
  return `${[...header, ...table].join('\n')}\n`;
}

function formatSarif({ findings }) {
  const allRules = [...RULES, CORS_RULE, GHA_EXPR_RULE];
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'secure-optimal-engineer',
              version: '1.0.0',
              informationUri: 'https://github.com/rudradubey1179-collab/agent-security-check-skil-',
              rules: allRules.map((r) => ({
                id: r.id,
                shortDescription: { text: r.title },
                help: { text: `${r.remediation} (${r.cwe}, ${r.owasp})` },
                defaultConfiguration: { level: SARIF_LEVEL.get(r.severity) ?? 'warning' },
                properties: { tags: ['security', r.cwe, r.owasp], severity: r.severity },
              })),
            },
          },
          results: findings.map((f) => ({
            ruleId: f.ruleId,
            level: SARIF_LEVEL.get(f.severity) ?? 'warning',
            message: { text: `${f.title}. Fix: ${f.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: f.line },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2,
  ) + '\n';
}

function shouldFail(findings, failOn) {
  if (failOn === 'none') return false;
  const threshold = SEVERITY_RANK.get(failOn) ?? 4;
  return findings.some((f) => (SEVERITY_RANK.get(f.severity) ?? 0) >= threshold);
}

function printHelp() {
  process.stdout.write(
    'Usage: node scripts/security-check.mjs [target] [--format text|markdown|json|sarif] [--fail-on critical|high|medium|low|info|none] [--exclude p1,p2] [--output file]\n',
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const parsed = parseArgs(process.argv.slice(2));
    if (parsed.help) {
      printHelp();
      process.exit(0);
    }
    const { opts } = parsed;
    const result = scanPath(opts.target, { exclude: opts.exclude });
    let rendered;
    if (opts.format === 'markdown') rendered = formatMarkdown(result);
    else if (opts.format === 'json') rendered = `${JSON.stringify({ ...result, summary: summarize(result.findings) }, null, 2)}\n`;
    else if (opts.format === 'sarif') rendered = formatSarif(result);
    else rendered = formatText(result);

    if (opts.output) {
      const outAbs = path.resolve(opts.output);
      fs.mkdirSync(path.dirname(outAbs), { recursive: true });
      fs.writeFileSync(outAbs, rendered, 'utf8');
    } else {
      process.stdout.write(rendered);
    }
    process.exit(shouldFail(result.findings, opts.failOn) ? 1 : 0);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  }
}
