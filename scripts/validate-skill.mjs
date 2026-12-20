#!/usr/bin/env node
/**
 * Validates skill structure, SKILL.md frontmatter, progressive-disclosure size,
 * internal relative links, and scanner rule metadata.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULES, scanPath } from './security-check.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAX_SKILL_LINES = 350;
const LINK_RE = /\[[^\]]+\]\((\.[^)#\s]+)(?:#[^)]*)?\)/g;

function fail(errors, msg) {
  errors.push(msg);
}

function parseFrontmatter(content) {
  if (!content.startsWith('---\n') && !content.startsWith('---\r\n')) {
    return null;
  }
  const end = content.indexOf('\n---', 3);
  if (end === -1) return null;
  const block = content.slice(4, end).trim();
  const nameMatch = block.match(/^name:\s*([a-z0-9-]+)\s*$/m);
  const descMatch = block.match(/^description:\s*(?:>-\s*\r?\n((?:[ \t]+.*\r?\n?)+)|(.+))$/m);
  const description = descMatch
    ? (descMatch[1] ?? descMatch[2]).replace(/\s+/g, ' ').trim()
    : '';
  return { name: nameMatch?.[1] ?? '', description };
}

function validateMarkdownLinks(fileAbs, errors) {
  const content = fs.readFileSync(fileAbs, 'utf8');
  const dir = path.dirname(fileAbs);
  const relFile = path.relative(REPO_ROOT, fileAbs).replaceAll('\\', '/');

  for (const match of content.matchAll(LINK_RE)) {
    const rawLink = match[1];
    const resolved = path.resolve(dir, rawLink);
    if (resolved !== REPO_ROOT && !resolved.startsWith(`${REPO_ROOT}${path.sep}`)) {
      fail(errors, `${relFile}: link escapes repo root -> ${rawLink}`);
      continue;
    }
    if (!fs.existsSync(resolved)) {
      fail(errors, `${relFile}: broken relative link -> ${rawLink}`);
    }
  }
}

export function validateSkill(rootDir = REPO_ROOT) {
  const errors = [];
  const skillPath = path.join(rootDir, 'SKILL.md');
  if (!fs.existsSync(skillPath)) {
    return ['Missing SKILL.md at repo root'];
  }

  const skillText = fs.readFileSync(skillPath, 'utf8');
  const lineCount = skillText.split(/\r?\n/).length;
  if (lineCount > MAX_SKILL_LINES) {
    fail(errors, `SKILL.md has ${lineCount} lines (budget: <= ${MAX_SKILL_LINES} for progressive disclosure)`);
  }

  const fm = parseFrontmatter(skillText);
  if (!fm) {
    fail(errors, 'SKILL.md missing valid YAML frontmatter');
  } else {
    if (!fm.name || !/^[a-z0-9-]+$/.test(fm.name)) {
      fail(errors, `Invalid frontmatter name: "${fm.name}"`);
    }
    if (!fm.description || fm.description.length > 1024) {
      fail(errors, `Frontmatter description missing or exceeds 1024 chars (${fm.description.length})`);
    }
  }

  const mdFiles = [skillPath];
  const readmePath = path.join(rootDir, 'README.md');
  if (fs.existsSync(readmePath)) mdFiles.push(readmePath);
  const refsDir = path.join(rootDir, 'references');
  if (fs.existsSync(refsDir)) {
    for (const entry of fs.readdirSync(refsDir)) {
      if (entry.endsWith('.md')) mdFiles.push(path.join(refsDir, entry));
    }
  }
  for (const md of mdFiles) {
    validateMarkdownLinks(md, errors);
  }

  const seenIds = new Set();
  const validSeverities = new Set(['critical', 'high', 'medium', 'low', 'info']);
  for (const rule of RULES) {
    if (seenIds.has(rule.id)) fail(errors, `Duplicate rule ID: ${rule.id}`);
    seenIds.add(rule.id);
    if (!validSeverities.has(rule.severity)) fail(errors, `Invalid severity on ${rule.id}: ${rule.severity}`);
    if (!/^CWE-\d+$/.test(rule.cwe)) fail(errors, `Invalid CWE on ${rule.id}: ${rule.cwe}`);
    if (!rule.title || !rule.remediation) fail(errors, `Missing title/remediation on ${rule.id}`);
    if (!rule.patterns || rule.patterns.length === 0) fail(errors, `No patterns on ${rule.id}`);
  }

  // Dogfood the scanner across the repo, excluding intentionally vulnerable fixtures
  const scan = scanPath(rootDir, { exclude: ['examples/vulnerable', 'tests'] });
  for (const f of scan.findings) {
    fail(errors, `Dogfood finding: [${f.severity}] ${f.ruleId} ${f.file}:${f.line} — ${f.title}`);
  }

  return errors;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const errors = validateSkill(REPO_ROOT);
  if (errors.length > 0) {
    for (const err of errors) process.stderr.write(`FAIL: ${err}\n`);
    process.exit(1);
  }
  process.stdout.write(`PASS: SKILL.md, references, ${RULES.length} scanner rules, and dogfood scan validated cleanly.\n`);
}
