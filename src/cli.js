import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { parseArgs } from 'node:util';
import { extractTools } from './extract.js';
import { scanUrl } from './live.js';
import {
  applyPolicy,
  baselineFile,
  loadBaseline,
  loadPolicy,
  splitBaseline,
} from './policy.js';
import { renderRule, renderRules, renderText } from './report.js';
import { RULES_BY_ID } from './rules.js';
import { collectFiles, scanFiles, summarize } from './scan.js';
import { toSarif } from './sarif.js';
import { atLeast, SEVERITIES } from './severity.js';
import { VERSION } from './version.js';

const HELP = `agentvet ${VERSION} — supply-chain firewall for AI agent extensions

Usage:
  agentvet scan [path] [options]      scan a directory or file (default: .)
  agentvet scan --url <mcp-url>       introspect a live HTTP MCP server
  agentvet rules                      list detection rules
  agentvet explain <rule-id>          explain one rule
  agentvet version

Options:
  --format text|json|sarif            output format (default: text)
  --output <file>                     write the report to a file
  --fail-on <severity>                exit 2 at or above severity (default: high)
  --min-severity <severity>           drop findings below severity
  --baseline <file>                   suppress known findings
  --write-baseline <file>             write the current findings as a baseline
  --policy <file>                     JSON policy: ignore, allow, minSeverity, failOn
  --url <url>                         introspect a live MCP endpoint over HTTP
  --quiet                             no report output, exit code only
  --json                              shorthand for --format json
  -h, --help                          show this help
  -v, --version                       print the version

Exit codes: 0 clean · 1 error · 2 findings at or above --fail-on

Examples:
  npx agentvet scan ./mcp-server
  npx agentvet scan . --format sarif --output agentvet.sarif
  npx agentvet scan --url http://localhost:3000/mcp
`;

const KNOWN = new Set(['scan', 'rules', 'explain', 'version', 'help']);

function writeOut(file, content) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content, 'utf8');
}

function validateSeverity(name, value) {
  if (value === undefined || value === 'none') return;
  if (!SEVERITIES.includes(value)) {
    throw new Error(`invalid ${name} "${value}" (use low, medium, high, critical, or none)`);
  }
}

export async function main(argv) {
  const args = [...argv];
  let command = 'scan';
  if (args.length > 0 && KNOWN.has(args[0])) {
    command = args.shift();
  } else if (args.includes('--version') || args.includes('-v')) {
    command = 'version';
  } else if (args.includes('--help') || args.includes('-h')) {
    command = 'help';
  }

  if (command === 'version') {
    console.log(VERSION);
    return 0;
  }
  if (command === 'help') {
    console.log(HELP);
    return 0;
  }

  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    strict: false,
    options: {
      url: { type: 'string' },
      format: { type: 'string' },
      output: { type: 'string' },
      'fail-on': { type: 'string' },
      'min-severity': { type: 'string' },
      baseline: { type: 'string' },
      'write-baseline': { type: 'string' },
      policy: { type: 'string' },
      quiet: { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help) {
    console.log(HELP);
    return 0;
  }
  if (command === 'rules') {
    console.log(renderRules());
    return 0;
  }
  if (command === 'explain') {
    const id = (positionals[0] || '').toUpperCase();
    const rule = RULES_BY_ID.get(id);
    if (!rule) {
      console.error(`agentvet: unknown rule "${id}". Run "agentvet rules" to list them.`);
      return 1;
    }
    console.log(renderRule(rule));
    return 0;
  }

  validateSeverity('--fail-on', values['fail-on']);
  validateSeverity('--min-severity', values['min-severity']);

  const policy = loadPolicy(values.policy);
  if (values['min-severity']) policy.minSeverity = values['min-severity'];
  const threshold = values['fail-on'] || policy.failOn || 'high';
  const format = values.format || (values.json ? 'json' : 'text');
  if (!['text', 'json', 'sarif'].includes(format)) {
    throw new Error(`invalid --format "${format}" (use text, json, or sarif)`);
  }

  let findings;
  let meta;

  if (values.url) {
    findings = await scanUrl(values.url);
    meta = { label: values.url };
  } else {
    const target = positionals[0] || '.';
    const files = collectFiles(target);
    if (files.length === 0) {
      console.error(`agentvet: no scannable files under ${target}`);
    }
    const toolCount = files.reduce((count, file) => count + extractTools(file.path, file.text).length, 0);
    findings = scanFiles(files);
    meta = { label: target, filesScanned: files.length, toolCount };
  }

  findings = applyPolicy(findings, policy);
  const baseline = values.baseline ? loadBaseline(values.baseline) : null;
  const { visible, suppressed } = splitBaseline(findings, baseline);
  meta.suppressed = suppressed;

  if (values['write-baseline']) {
    writeOut(values['write-baseline'], `${JSON.stringify(baselineFile(findings), null, 2)}\n`);
  }

  let rendered;
  if (format === 'sarif') {
    rendered = JSON.stringify(toSarif(visible, VERSION), null, 2);
  } else if (format === 'json') {
    rendered = JSON.stringify(
      {
        tool: 'agentvet',
        version: VERSION,
        label: meta.label,
        findings: visible,
        summary: summarize(visible),
        suppressed,
      },
      null,
      2,
    );
  } else {
    rendered = renderText(visible, meta);
  }

  if (values.output) {
    writeOut(values.output, `${rendered}\n`);
    if (!values.quiet && format === 'text') {
      console.error(`agentvet: wrote ${values.output}`);
    }
  } else if (!values.quiet) {
    console.log(rendered.trimEnd());
  }

  const failing = visible.filter((finding) => atLeast(finding.severity, threshold));
  return failing.length > 0 ? 2 : 0;
}
