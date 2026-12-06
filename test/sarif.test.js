import assert from 'node:assert/strict';
import test from 'node:test';
import { scanPath } from '../src/scan.js';
import { RULES } from '../src/rules.js';
import { toSarif } from '../src/sarif.js';

test('SARIF document has the required shape', () => {
  const findings = scanPath('examples/vulnerable-server');
  const sarif = toSarif(findings, '0.1.0');

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'agentvet');
  assert.equal(sarif.runs[0].tool.driver.rules.length, RULES.length);
  assert.equal(sarif.runs[0].results.length, findings.length);
});

test('every SARIF result points at a real rule and a valid location', () => {
  const sarif = toSarif(scanPath('examples/vulnerable-server'), '0.1.0');
  const rules = sarif.runs[0].tool.driver.rules;

  for (const result of sarif.runs[0].results) {
    assert.ok(['error', 'warning', 'note'].includes(result.level));
    assert.ok(rules[result.ruleIndex], 'ruleIndex resolves');
    assert.equal(rules[result.ruleIndex].id, result.ruleId);
    assert.ok(result.locations.length >= 1);
    const location = result.locations[0].physicalLocation;
    assert.ok(!location.artifactLocation.uri.includes('\\'), 'URI uses forward slashes');
    assert.ok(location.region.startLine >= 1);
    assert.match(result.partialFingerprints.agentvetFingerprint, /^[a-f0-9]{16}$/);
  }
});

test('empty findings produce an empty SARIF results array', () => {
  const sarif = toSarif([], '0.1.0');
  assert.deepEqual(sarif.runs[0].results, []);
  assert.equal(sarif.runs[0].tool.driver.rules.length, RULES.length);
});
