/**
 * Best-effort extraction of tool definitions from static text.
 * No code is executed. Heuristics are documented in RULES.md.
 */

export function lineOf(text, index) {
  if (typeof index !== 'number' || index < 0) return 1;
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function pushTool(out, tool) {
  if (!tool || typeof tool.name !== 'string') return;
  if (tool.name.length > 120) return;
  if (['name', 'displayName', 'title', 'description'].includes(tool.name)) return;
  if (out.some((t) => t.name === tool.name && t.line === tool.line)) return;
  out.push(tool);
}

function walkJson(value, out, text, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 12) return;

  if (Array.isArray(value)) {
    for (const item of value) walkJson(item, out, text, depth + 1);
    return;
  }

  const name = value.name;
  const schema =
    value.inputSchema ||
    value.input_schema ||
    (value.schema && typeof value.schema === 'object' ? value.schema : null);
  const description = typeof value.description === 'string' ? value.description : '';
  const annotations =
    value.annotations && typeof value.annotations === 'object' ? value.annotations : null;

  if (typeof name === 'string' && (schema || annotations)) {
    const quoted = JSON.stringify(name);
    let index = text.indexOf(quoted);
    if (index < 0) index = text.indexOf(`"${name}"`);
    out.push({
      name,
      description,
      schemaText: schema ? JSON.stringify(schema) : '',
      block: JSON.stringify(value).slice(0, 4000),
      line: lineOf(text, index),
      annotations,
      source: 'json',
    });
  }

  for (const key of Object.keys(value)) {
    if (key === 'schema' || key === 'inputSchema' || key === 'input_schema') continue;
    if (key === 'parameters') continue;
    walkJson(value[key], out, text, depth + 1);
  }
}

const CALL_RE = /(?:\.|\b)(?:tool|registerTool)\s*\(\s*(['"`])([A-Za-z0-9_.:-]{1,80})\1/g;
const OBJECT_RE = /name\s*:\s*(['"`])([A-Za-z0-9_.:-]{1,80})\1/g;
const HINT_RE = /inputSchema|input_schema|parameters\s*:|description\s*:|schema\s*:/;

function extractJsTools(text) {
  const candidates = [];

  let match;
  CALL_RE.lastIndex = 0;
  while ((match = CALL_RE.exec(text)) !== null) {
    candidates.push({ index: match.index, name: match[2], kind: 'call' });
  }
  OBJECT_RE.lastIndex = 0;
  while ((match = OBJECT_RE.exec(text)) !== null) {
    candidates.push({ index: match.index, name: match[2], kind: 'object' });
  }

  candidates.sort((a, b) => a.index - b.index);

  const out = [];
  for (let i = 0; i < candidates.length; i += 1) {
    const candidate = candidates[i];
    const next = candidates[i + 1];
    const end = next ? next.index : Math.min(text.length, candidate.index + 2600);
    const block = text.slice(candidate.index, end);
    if (candidate.kind === 'object' && !/inputSchema|input_schema|parameters\s*:|schema\s*:/.test(block)) {
      continue;
    }

    let description = '';
    if (candidate.kind === 'call') {
      const quoted = block.indexOf(candidate.name);
      const after = quoted >= 0 ? block.slice(quoted + candidate.name.length) : '';
      const desc = after.match(/^['"`]\s*,\s*(['"`])([\s\S]{0,1500}?)\1\s*,/);
      if (desc) description = desc[2];
    } else {
      const desc = block.match(/description\s*:\s*(['"`])([\s\S]{0,800}?)\1/);
      if (desc) description = desc[2];
    }

    const nameOffset = block.indexOf(candidate.name);
    pushTool(out, {
      name: candidate.name,
      description,
      schemaText: block,
      block,
      line: lineOf(text, candidate.index + (nameOffset > 0 ? nameOffset : 0)),
      annotations: null,
      source: 'js',
    });
  }
  return out;
}

export function extractTools(file, text) {
  const out = [];
  const ext = file.slice(file.lastIndexOf('.')).toLowerCase();

  if (ext === '.json') {
    try {
      const parsed = JSON.parse(text);
      walkJson(parsed, out, text);
    } catch {
      // Not valid JSON: fall through to the heuristic below.
    }
  }

  if (['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'].includes(ext)) {
    for (const tool of extractJsTools(text)) pushTool(out, tool);
  }

  return out;
}
