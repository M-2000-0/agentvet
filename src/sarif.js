import { RULES } from './rules.js';
import { sarifLevel } from './severity.js';

export function toSarif(findings, version) {
  const ruleIndex = new Map(RULES.map((rule, index) => [rule.id, index]));
  const results = findings.map((finding) => ({
    ruleId: finding.ruleId,
    ruleIndex: ruleIndex.get(finding.ruleId),
    level: sarifLevel(finding.severity),
    message: { text: `${finding.title}: ${finding.message || ''}`.trim() },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: { startLine: Math.max(1, finding.line || 1) },
        },
      },
    ],
    partialFingerprints: { agentvetFingerprint: finding.fingerprint },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'agentvet',
            version,
            informationUri: 'https://github.com/M-2000-0/agentvet',
            rules: RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              help: {
                text: `${rule.description}\n\nRemediation: ${rule.remediation}`,
                markdown: `${rule.description}\n\n**Fix:** ${rule.remediation}`,
              },
              defaultConfiguration: { level: sarifLevel(rule.severity) },
              properties: { tags: rule.tags, securitySeverity: rule.severity },
            })),
          },
        },
        results,
      },
    ],
  };
}
