import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve, sep } from 'node:path';
import { extractTools } from './extract.js';
import { RULES } from './rules.js';
import { SEVERITY_ORDER } from './severity.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  'vendor',
  '.cache',
]);

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.json']);
const DOC_EXT = new Set(['.md', '.mdx']);
const MAX_FILES = 4000;
const MAX_BYTES = 1024 * 1024;

export function fingerprint(finding) {
  const normalized = String(finding.evidence || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);
  return createHash('sha256')
    .update(`${finding.ruleId}|${finding.file}|${normalized}`)
    .digest('hex')
    .slice(0, 16);
}

function walk(root, dir, files, relBase) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (files.length >= MAX_FILES) return;
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(root, abs, files, relBase);
      continue;
    }
    if (!entry.isFile()) continue;
    const ext = extname(entry.name).toLowerCase();
    if (!CODE_EXT.has(ext) && !DOC_EXT.has(ext)) continue;
    let stats;
    try {
      stats = statSync(abs);
    } catch {
      continue;
    }
    if (stats.size > MAX_BYTES) continue;
    let text;
    try {
      text = readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    const rel = relative(relBase, abs).split(sep).join('/');
    files.push({ path: rel, text });
  }
}

export function collectFiles(root) {
  const absolute = resolve(root);
  if (!existsSync(absolute)) {
    throw new Error(`path not found: ${root}`);
  }
  const files = [];
  const stats = statSync(absolute);
  if (stats.isFile()) {
    const ext = extname(absolute).toLowerCase();
    if (CODE_EXT.has(ext) || DOC_EXT.has(ext)) {
      files.push({ path: absolute.split(sep).slice(-1)[0], text: readFileSync(absolute, 'utf8') });
    }
    return files;
  }
  walk(absolute, absolute, files, absolute);
  return files;
}

export function evaluateContext(ctx) {
  const findings = [];
  for (const rule of RULES) {
    let hits = [];
    try {
      hits = rule.run(ctx) || [];
    } catch (error) {
      hits = [];
      if (process.env.AGENTVET_DEBUG) {
        console.error(`agentvet: rule ${rule.id} failed on ${ctx.file}: ${error.message}`);
      }
    }
    for (const hit of hits) {
      const finding = {
        ruleId: rule.id,
        title: rule.title,
        severity: hit.severity || rule.severity,
        message: hit.message,
        evidence: hit.evidence || '',
        file: ctx.file,
        line: hit.line && hit.line > 0 ? hit.line : 1,
        remediation: rule.remediation,
      };
      finding.fingerprint = fingerprint(finding);
      findings.push(finding);
    }
  }
  return findings;
}

export function scanFiles(files) {
  const findings = [];
  for (const file of files) {
    const ext = extname(file.path).toLowerCase();
    findings.push(
      ...evaluateContext({
        file: file.path,
        text: file.text,
        tools: extractTools(file.path, file.text),
        isCode: CODE_EXT.has(ext),
        isDoc: DOC_EXT.has(ext),
      }),
    );
  }

  const seen = new Set();
  return findings
    .filter((finding) => {
      if (seen.has(finding.fingerprint)) return false;
      seen.add(finding.fingerprint);
      return true;
    })
    .sort(
      (a, b) =>
        (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0) ||
        a.file.localeCompare(b.file) ||
        a.line - b.line,
    );
}

export function scanPath(root) {
  return scanFiles(collectFiles(root));
}

export function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}
