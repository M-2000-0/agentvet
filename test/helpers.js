import assert from 'node:assert/strict';
import { scanFiles } from '../src/scan.js';

const file = (path, text) => [{ path, text }];

export function scanOne(path, text) {
  return scanFiles(file(path, text));
}

export function ids(findings) {
  return findings.map((finding) => finding.ruleId);
}

export function assertHas(findings, ruleId) {
  assert.ok(ids(findings).includes(ruleId), `expected ${ruleId}, got ${ids(findings).join(', ') || 'none'}`);
}
