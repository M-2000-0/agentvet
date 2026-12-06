import { RULES } from './rules.js';
import { summarize } from './scan.js';
import { VERSION } from './version.js';

const LABEL = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

export function renderText(findings, meta = {}) {
  const lines = [];
  lines.push(`agentvet ${VERSION} · ${meta.label || 'scan'}`);
  if (meta.filesScanned !== undefined) {
    lines.push(`${meta.filesScanned} files · ${meta.toolCount || 0} tool definitions found`);
  }
  lines.push('');

  for (const finding of findings) {
    lines.push(`${LABEL[finding.severity] || 'INFO'} ${finding.ruleId}  ${finding.file}:${finding.line}`);
    lines.push(`  ${finding.message}`);
    if (finding.evidence) lines.push(`  > ${finding.evidence}`);
    lines.push(`  fix: ${finding.remediation}`);
    lines.push('');
  }

  const counts = summarize(findings);
  const total = findings.length;
  if (total === 0) {
    lines.push('No findings.');
  } else {
    lines.push(
      `${total} finding${total === 1 ? '' : 's'} (${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low)`,
    );
  }
  if (meta.suppressed) {
    lines.push(`${meta.suppressed} known finding${meta.suppressed === 1 ? '' : 's'} suppressed by baseline.`);
  }
  return `${lines.join('\n')}\n`;
}

export function renderRules() {
  const lines = [`agentvet ${VERSION} · ${RULES.length} rules`, ''];
  for (const rule of RULES) {
    lines.push(`${rule.id}  ${rule.severity.padEnd(8)}  ${rule.title}`);
  }
  return `${lines.join('\n')}\n`;
}

export function renderRule(rule) {
  return [
    `${rule.id} · ${rule.severity.toUpperCase()} · ${rule.title}`,
    '',
    rule.description,
    '',
    `Fix: ${rule.remediation}`,
    `Tags: ${rule.tags.join(', ')}`,
    '',
  ].join('\n');
}
