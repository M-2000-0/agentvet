import { readFileSync } from 'node:fs';
import { SEVERITY_ORDER } from './severity.js';

const DEFAULT_POLICY = {
  ignore: [],
  allow: [],
  minSeverity: 'low',
  failOn: 'high',
};

export function loadPolicy(path) {
  if (!path) return { ...DEFAULT_POLICY };
  const raw = JSON.parse(readFileSync(path, 'utf8'));
  return {
    ignore: Array.isArray(raw.ignore) ? raw.ignore : [],
    allow: Array.isArray(raw.allow) ? raw.allow : [],
    minSeverity: raw.minSeverity || DEFAULT_POLICY.minSeverity,
    failOn: raw.failOn || DEFAULT_POLICY.failOn,
  };
}

export function applyPolicy(findings, policy) {
  const ignored = new Set(policy.ignore || []);
  const floor = SEVERITY_ORDER[policy.minSeverity] || 1;
  return findings.filter((finding) => {
    if (ignored.has(finding.ruleId)) return false;
    if ((SEVERITY_ORDER[finding.severity] || 0) < floor) return false;
    for (const entry of policy.allow || []) {
      if (!entry || !entry.rule) continue;
      if (entry.rule !== finding.ruleId) continue;
      if (!entry.path || finding.file.includes(entry.path)) return false;
    }
    return true;
  });
}

export function loadBaseline(path) {
  if (!path) return null;
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    const list = Array.isArray(raw.fingerprints) ? raw.fingerprints : [];
    return new Set(list);
  } catch {
    return new Set();
  }
}

export function splitBaseline(findings, baseline) {
  if (!baseline) return { visible: findings, suppressed: 0 };
  const visible = [];
  let suppressed = 0;
  for (const finding of findings) {
    if (baseline.has(finding.fingerprint)) suppressed += 1;
    else visible.push(finding);
  }
  return { visible, suppressed };
}

export function baselineFile(findings) {
  return {
    version: 1,
    generatedBy: 'agentvet',
    fingerprints: findings.map((finding) => finding.fingerprint).sort(),
  };
}
