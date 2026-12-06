import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/agentvet.js', import.meta.url));
const REPO = fileURLToPath(new URL('..', import.meta.url));

function run(...args) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd: REPO, encoding: 'utf8' });
}

test('rules command lists detections', () => {
  const result = run('rules');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /AV001/);
  assert.match(result.stdout, /AV014/);
});

test('explain describes a rule', () => {
  const result = run('explain', 'av002');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /free-form/i);
  assert.match(result.stdout, /Fix:/);
});

test('unknown rule exits 1', () => {
  const result = run('explain', 'AV999');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /unknown rule/);
});

test('version command prints the package version', () => {
  const result = run('version');
  assert.equal(result.status, 0);
  assert.match(result.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test('vulnerable scan exits 2 and renders findings', () => {
  const result = run('scan', 'examples/vulnerable-server');
  assert.equal(result.status, 2);
  assert.match(result.stdout, /CRITICAL/);
  assert.match(result.stdout, /findings? \(/);
});

test('clean scan exits 0 with no findings', () => {
  const result = run('scan', 'examples/clean-server');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /No findings\./);
});

test('--fail-on none never fails on findings', () => {
  const result = run('scan', 'examples/vulnerable-server', '--fail-on', 'none');
  assert.equal(result.status, 0);
});

test('json output parses and reports the summary', () => {
  const result = run('scan', 'examples/vulnerable-server', '--format', 'json');
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.tool, 'agentvet');
  assert.equal(parsed.summary.critical, 1);
  assert.ok(parsed.findings.length > 5);
  assert.ok(parsed.findings.every((finding) => finding.fingerprint.length === 16));
});

test('--min-severity keeps only critical findings', () => {
  const result = run('scan', 'examples/vulnerable-server', '--format', 'json', '--min-severity', 'critical');
  const parsed = JSON.parse(result.stdout);
  assert.ok(parsed.findings.length >= 1);
  assert.ok(parsed.findings.every((finding) => finding.severity === 'critical'));
});

test('sarif output is written to disk and is valid JSON', () => {
  const dir = mkdtempSync(join(tmpdir(), 'agentvet-'));
  const out = join(dir, 'agentvet.sarif');
  const result = run('scan', 'examples/vulnerable-server', '--format', 'sarif', '--output', out, '--fail-on', 'none');
  assert.equal(result.status, 0);
  const sarif = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.length > 0);
});

test('baseline round trip suppresses every known finding', () => {
  const dir = mkdtempSync(join(tmpdir(), 'agentvet-'));
  const baseline = join(dir, 'baseline.json');
  const first = run('scan', 'examples/vulnerable-server', '--write-baseline', baseline, '--fail-on', 'none');
  assert.equal(first.status, 0);
  const second = run('scan', 'examples/vulnerable-server', '--baseline', baseline);
  assert.equal(second.status, 0);
  assert.match(second.stdout, /suppressed by baseline/);
});

test('policy can reduce findings to nothing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'agentvet-'));
  const policy = join(dir, 'policy.json');
  writeFileSync(
    policy,
    JSON.stringify({ ignore: ['AV002'], minSeverity: 'critical', failOn: 'high' }),
    'utf8',
  );
  const result = run('scan', 'examples/vulnerable-server', '--policy', policy);
  assert.equal(result.status, 0);
});

test('missing path exits 1 with a clear error', () => {
  const result = run('scan', 'examples/does-not-exist');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /path not found/);
});

test('unknown format exits 1', () => {
  const result = run('scan', 'examples/clean-server', '--format', 'yaml');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /invalid --format/);
});
