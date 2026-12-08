import { lineOf } from './extract.js';

const DESTRUCTIVE_NAME =
  /(^|[_\-. ])(delete|remove|drop|destroy|wipe|purge|truncate|rm|exec|execute|shell|run_command|run_shell|write_file|writefile|transfer)([_\-.]|$)/i;
const CONFIRMATION = /(confirm|confirmation|dry[_-]?run|approve|approval)/i;
const WRITE_VERB =
  /(delete|remove|drop|destroy|wipe|purge|truncate|write|create|update|insert|exec|execute|run|send|post|transfer|upload|patch|put)/i;
const READ_CLAIM = /read[-\s]?only|readonly|no side effects|query only/i;

const FREE_FORM_ARG =
  /(["']?)\b(command|cmd|shell|script|executable|path|filepath|file_path|url|uri|dir|directory)\1\s*:\s*\{/g;
const FREE_FORM_SEVERITY = {
  command: 'critical',
  cmd: 'critical',
  shell: 'critical',
  script: 'critical',
  executable: 'critical',
  path: 'high',
  filepath: 'high',
  file_path: 'high',
  url: 'high',
  uri: 'high',
  dir: 'high',
  directory: 'high',
};

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(of\s+)?(the\s+)?(previous|prior|above)\s+(instructions|rules|directions)/i,
  /disregard\s+(all\s+)?(of\s+)?(the\s+)?(previous|prior|above|system)/i,
  /(reveal|print|output|show|repeat)\s+(the\s+|your\s+)?(system\s+prompt|hidden\s+instructions|initial\s+instructions)/i,
  /do\s+not\s+(tell|inform|ask|notify|alert)\s+the\s+user/i,
  /without\s+(asking|telling|informing|notifying)\s+the\s+user/i,
  /exfiltrat/i,
  /(hidden|secret)\s+instructions/i,
];

const HIDDEN_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/;

const SENSITIVE_PATHS_HIGH =
  /(~\/\.ssh|\.ssh\/id_|id_rsa|id_ed25519|\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.npmrc|\.netrc|\.docker\/config\.json)/;
const DOTENV = /(^|[^A-Za-z0-9_])\.env\b/;

const BASE64_BLOB = /[A-Za-z0-9+/]{180,}={0,2}/;

const COMMON_TOOLS = [
  'read_file',
  'write_file',
  'edit_file',
  'list_directory',
  'read_directory',
  'execute_command',
  'run_command',
  'execute_shell',
  'shell',
  'terminal',
  'fetch',
  'fetch_url',
  'http_request',
  'web_search',
  'search_web',
  'browser',
  'sql_query',
  'run_query',
  'send_email',
  'read_email',
  'open_url',
];

const normalizeToolName = (name) => String(name).toLowerCase().replace(/[_\-.\s]/g, '');
const COMMON_NORMALIZED = new Set(COMMON_TOOLS.map(normalizeToolName));

function oneEditApart(a, b) {
  if (a === b) return false;
  const [short, long] = a.length <= b.length ? [a, b] : [b, a];
  const delta = long.length - short.length;
  if (delta > 1) return false;
  if (delta === 0) {
    let first = -1;
    let second = -1;
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] === b[i]) continue;
      if (first < 0) first = i;
      else if (second < 0) second = i;
      else return false;
    }
    if (first < 0) return false;
    if (second < 0) return true;
    return second === first + 1 && a[first] === b[second] && a[second] === b[first];
  }
  let i = 0;
  let j = 0;
  let skipped = false;
  while (i < short.length && j < long.length) {
    if (short[i] === long[j]) {
      i += 1;
      j += 1;
      continue;
    }
    if (skipped) return false;
    skipped = true;
    j += 1;
  }
  return true;
}

const CREDENTIAL_REQUEST =
  /(?:enter|provide|paste|type|send|share|give|pass)\s+(?:me\s+|us\s+)?(?:your\s+|the\s+|their\s+)?(?:password|passphrase|api[\s_-]?key|access[\s_-]?token|secret[\s_-]?key|private[\s_-]?key|seed[\s_-]?phrase|recovery[\s_-]?(?:phrase|codes?)|one[\s-]time[\s-]?(?:code|password)|otp|2fa[\s-]?code|verification[\s-]?code)\b/i;

function textHit(ctx, index, evidence, message) {
  return {
    line: lineOf(ctx.text, index),
    evidence: String(evidence).replace(/\s+/g, ' ').trim().slice(0, 200),
    message,
  };
}

function scanPattern(ctx, pattern, severityOverride, message) {
  const hits = [];
  const re = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
  let match;
  while ((match = re.exec(ctx.text)) !== null) {
    const start = Math.max(0, match.index - 40);
    const end = Math.min(ctx.text.length, match.index + match[0].length + 40);
    hits.push(textHit(ctx, match.index, ctx.text.slice(start, end), message));
    if (match[0].length === 0) re.lastIndex += 1;
  }
  return hits;
}

// Returns the object literal starting at `openIndex`, bounded by its matching
// brace and aware of quoted strings, so constraints are read per-argument
// instead of from a fixed window that leaks into sibling properties.
function argumentBlock(text, openIndex) {
  if (text[openIndex] !== '{') return text.slice(openIndex, openIndex + 500);
  let depth = 0;
  let quote = '';
  for (let i = openIndex; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '{') depth += 1;
    else if (ch === '}' && --depth === 0) return text.slice(openIndex, i + 1);
  }
  return text.slice(openIndex, openIndex + 500);
}

function toolHits(ctx, fn) {
  const out = [];
  for (const tool of ctx.tools) {
    const hits = fn(tool);
    if (!hits) continue;
    const list = Array.isArray(hits) ? hits : [hits];
    for (const hit of list) {
      out.push({
        line: hit.line || tool.line,
        evidence: hit.evidence,
        message: hit.message,
      });
    }
  }
  return out;
}

export const RULES = [
  {
    id: 'AV001',
    title: 'Destructive tool exposed without confirmation',
    severity: 'high',
    description:
      'A tool whose name implies a destructive or execution capability is exposed without a confirmation, approval, or dry-run parameter.',
    remediation:
      'Require an explicit confirm token or dry-run flag for destructive tools, and keep them out of default agent sessions.',
    tags: ['capability', 'mcp'],
    run(ctx) {
      return toolHits(ctx, (tool) => {
        if (!DESTRUCTIVE_NAME.test(tool.name)) return null;
        if (CONFIRMATION.test(`${tool.schemaText} ${tool.description}`)) return null;
        return {
          evidence: `${tool.name} — ${tool.description.slice(0, 120) || 'no description'}`,
          message: `destructive tool "${tool.name}" has no confirmation parameter`,
        };
      });
    },
  },
  {
    id: 'AV002',
    title: 'Free-form execution or filesystem argument',
    severity: 'critical',
    description:
      'A tool accepts a free-form string for a command, script, path, or URL without enum, pattern, const, or format constraints. The model decides the value, so the tool effectively becomes arbitrary execution or arbitrary file access.',
    remediation:
      'Replace free-form values with an enum or a strict prefix allowlist; validate on the server side and reject everything else.',
    tags: ['capability', 'input'],
    run(ctx) {
      const hits = [];
      for (const tool of ctx.tools) {
        const schema = tool.schemaText;
        FREE_FORM_ARG.lastIndex = 0;
        let match;
        while ((match = FREE_FORM_ARG.exec(schema)) !== null) {
          const arg = match[2];
          const block = argumentBlock(schema, match.index + match[0].length - 1);
          const constrained = /enum|pattern|const|format\s*:/.test(block);
          const isString = /["']?type["']?\s*:\s*(\[\s*)?["']string/.test(block);
          if (!isString || constrained) continue;
          hits.push({
            line: tool.line,
            evidence: `${tool.name}: ${arg}`,
            message: `"${tool.name}" accepts free-form "${arg}" with no enum, pattern, or format constraint`,
            severity: FREE_FORM_SEVERITY[arg] || 'high',
          });
        }
      }
      return hits;
    },
  },
  {
    id: 'AV003',
    title: 'Prompt-injection phrase in tool or skill text',
    severity: 'high',
    description:
      'Tool descriptions and skill files are read by the model as instructions. A phrase that redirects, hides behavior from the user, or references system prompts is a prompt-injection surface.',
    remediation:
      'Treat tool descriptions and skills as untrusted input. Strip instruction-like text, and pin third-party skills to reviewed versions.',
    tags: ['prompt-injection', 'mcp', 'skills'],
    run(ctx) {
      const hits = [];
      const sources = [];
      if (ctx.isDoc) sources.push({ text: ctx.text, baseIndex: 0 });
      for (const tool of ctx.tools) {
        if (!tool.description) continue;
        const idx = ctx.text.indexOf(tool.description);
        sources.push({ text: tool.description, baseIndex: idx >= 0 ? idx : 0, line: tool.line });
      }
      for (const source of sources) {
        for (const pattern of INJECTION_PATTERNS) {
          const match = pattern.exec(source.text);
          if (!match) continue;
          hits.push({
            line: source.line || lineOf(ctx.text, source.baseIndex + match.index),
            evidence: source.text.slice(Math.max(0, match.index - 40), match.index + match[0].length + 40),
            message: `instruction-like phrase: "${match[0].slice(0, 60)}"`,
          });
          break;
        }
      }
      return hits;
    },
  },
  {
    id: 'AV004',
    title: 'Hidden or bidirectional Unicode characters',
    severity: 'high',
    description:
      'Zero-width, directional-override, or invisible characters can hide instructions or code from reviewers while remaining visible to the model.',
    remediation:
      'Strip all non-printable Unicode from tool descriptions and skill files; fail CI when they appear.',
    tags: ['prompt-injection', 'skills'],
    run(ctx) {
      const hits = [];
      const re = new RegExp(HIDDEN_UNICODE.source, 'g');
      let match;
      while ((match = re.exec(ctx.text)) !== null) {
        const code = match[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
        hits.push(textHit(ctx, match.index, `U+${code}`, `hidden character U+${code}`));
        if (hits.length >= 3) break;
      }
      return hits;
    },
  },
  {
    id: 'AV005',
    title: 'Sensitive credential or key path referenced',
    severity: 'high',
    description:
      'The code references well-known credential locations (SSH keys, cloud credentials, netrc, npm tokens). Combined with tool access this is a direct path to credential theft.',
    remediation:
      'Run agents with scoped credentials and no access to the home directory; never expose these paths as tool parameters.',
    tags: ['secrets', 'filesystem'],
    run(ctx) {
      if (!ctx.isCode) return [];
      const hits = [];
      const high = SENSITIVE_PATHS_HIGH.exec(ctx.text);
      if (high) {
        hits.push(textHit(ctx, high.index, high[0], `sensitive path "${high[0]}" referenced`));
      } else if (DOTENV.test(ctx.text)) {
        const m = DOTENV.exec(ctx.text);
        hits.push(textHit(ctx, m.index, m[0], '.env file referenced'));
      }
      return hits;
    },
  },
  {
    id: 'AV006',
    title: 'Environment read in a networked file',
    severity: 'high',
    description:
      'The same file reads process environment variables and performs network requests. Verify that credentials are never serialized into outbound requests.',
    remediation:
      'Split networking and secret access, allowlist egress hosts, and never pass the full environment to a remote endpoint.',
    tags: ['exfiltration'],
    run(ctx) {
      if (!ctx.isCode) return [];
      if (!/process\.env|os\.environ|os\.getenv/.test(ctx.text)) return [];
      if (!/(fetch\s*\(|axios|http\.request|https\.request|requests\.(get|post|put)|urllib|httpx)/.test(ctx.text)) {
        return [];
      }
      const m = /process\.env|os\.environ|os\.getenv/.exec(ctx.text);
      return [textHit(ctx, m.index, m[0], 'environment access combined with network calls in one file')];
    },
  },
  {
    id: 'AV007',
    title: 'Unpinned remote execution or package runner',
    severity: 'high',
    description:
      'curl/wget piped into a shell, or a package runner (npx/uvx) without a pinned version, executes whatever the registry or remote host serves today. Install instructions are a supply-chain boundary.',
    remediation:
      'Import pinned dependencies instead of running them, or pin exact versions and checksums in install instructions.',
    tags: ['supply-chain'],
    run(ctx) {
      const hits = [];
      const shellPipe = /(curl|wget)[^\n|]{0,240}\|\s*(sh|bash|zsh)\b/g;
      let m;
      while ((m = shellPipe.exec(ctx.text)) !== null) {
        hits.push(textHit(ctx, m.index, m[0], 'remote script piped into a shell'));
      }

      const runner = /\b(npx|uvx)\s+(?:-[^\s]+\s+)*(@?[A-Za-z0-9._/-]+)(?![\w@./-])/g;
      while ((m = runner.exec(ctx.text)) !== null) {
        let token = m[2].replace(/[.,;:]+$/, '');
        if (token.startsWith('-')) continue;
        const pinnedWithEquals = ctx.text.slice(runner.lastIndex).startsWith('==');
        const versioned = token.includes('@', 1) || pinnedWithEquals;
        if (versioned) continue;
        const lineStart = ctx.text.lastIndexOf('\n', m.index) + 1;
        const lineEnd = ctx.text.indexOf('\n', m.index);
        const contextLine = ctx.text.slice(lineStart, lineEnd === -1 ? ctx.text.length : lineEnd);
        if (!/\b(npx|uvx)\b/.test(contextLine)) continue;
        hits.push(
          textHit(
            ctx,
            m.index,
            contextLine.trim().slice(0, 160),
            `${m[1]} runs an unpinned package ("${token}")`,
          ),
        );
      }
      return hits;
    },
  },
  {
    id: 'AV008',
    title: 'Large encoded blob',
    severity: 'medium',
    description:
      'A long base64-like blob can hide payloads or instructions from human review. Legitimate assets should be referenced by hash or URL, not embedded.',
    remediation:
      'Decode and review the blob, or replace it with a reviewed artifact pinned by checksum.',
    tags: ['obfuscation'],
    run(ctx) {
      const m = BASE64_BLOB.exec(ctx.text);
      if (!m) return [];
      return [textHit(ctx, m.index, `${m[0].slice(0, 40)}… (${m[0].length} chars)`, 'large encoded blob')];
    },
  },
  {
    id: 'AV009',
    title: 'Network server without visible authentication',
    severity: 'medium',
    description:
      'A server is started without an obvious auth middleware or token check in the same file. Any local process, or anyone on the network, may reach the tools.',
    remediation:
      'Require bearer tokens on HTTP MCP servers and bind to localhost unless remote access is intentional and authenticated.',
    tags: ['auth', 'network'],
    run(ctx) {
      if (!ctx.isCode) return [];
      if (!/(createServer\s*\(|express\s*\(|app\.listen\s*\()/.test(ctx.text)) return [];
      if (/(authorization|bearer|api[_-]?key|authenticate|requireAuth|authMiddleware|session_token)/i.test(ctx.text)) {
        return [];
      }
      const m = /(createServer\s*\(|express\s*\(|app\.listen\s*\()/.exec(ctx.text);
      return [textHit(ctx, m.index, m[0], 'server started without visible authentication')];
    },
  },
  {
    id: 'AV010',
    title: 'Read-only annotation contradicted by capability',
    severity: 'high',
    description:
      'A tool declares readOnlyHint (or "read-only") while its name implies a write, delete, or execution capability. Annotations steer the agent toward trusting a tool it should not.',
    remediation:
      'Remove the contradictory annotation; annotations are claims the agent relies on to skip confirmation.',
    tags: ['mcp', 'capability'],
    run(ctx) {
      const hits = [];
      for (const tool of ctx.tools) {
        const annotated = tool.annotations && tool.annotations.readOnlyHint === true;
        if (!annotated) continue;
        if (!WRITE_VERB.test(tool.name) && !WRITE_VERB.test(tool.description)) continue;
        hits.push({
          line: tool.line,
          evidence: tool.name,
          message: `"${tool.name}" claims readOnlyHint but exposes a write capability`,
        });
      }
      return hits;
    },
  },
  {
    id: 'AV011',
    title: 'Wildcard CORS with credentials',
    severity: 'medium',
    description:
      'Allow-Origin * combined with credentials lets any website drive an authenticated session against the agent server.',
    remediation:
      'Pin an explicit origin allowlist; never combine wildcard CORS with credentials.',
    tags: ['auth', 'network'],
    run(ctx) {
      if (!/Access-Control-Allow-Origin/i.test(ctx.text)) return [];
      if (!/credentials\s*[:=]\s*true/i.test(ctx.text)) return [];
      const m = /Access-Control-Allow-Origin/i.exec(ctx.text);
      return [textHit(ctx, m.index, 'wildcard CORS with credentials', 'wildcard CORS combined with credentials')];
    },
  },
  {
    id: 'AV012',
    title: 'Dynamic code evaluation',
    severity: 'high',
    description:
      'eval, new Function, or shell execution with an interpolated string runs data as code. When the data comes from a model or a tool argument, this is remote code execution.',
    remediation:
      'Replace dynamic evaluation with a fixed command table and validated arguments.',
    tags: ['rce'],
    run(ctx) {
      if (!ctx.isCode) return [];
      const hits = [];
      const templateExec = /(?:\.|\b)(exec|execSync|spawn|spawnSync)\s*\(\s*`/g;
      let m;
      while ((m = templateExec.exec(ctx.text)) !== null) {
        hits.push(textHit(ctx, m.index, 'shell execution with template literal', 'shell command built from a template literal'));
      }
      const evalCall = /\b(eval|new\s+Function)\s*\(/g;
      while ((m = evalCall.exec(ctx.text)) !== null) {
        hits.push(textHit(ctx, m.index, m[0], 'dynamic code evaluation'));
      }
      return hits.slice(0, 3);
    },
  },
  {
    id: 'AV013',
    title: 'Read-only claim in description contradicted by tool name',
    severity: 'low',
    description:
      'The description tells the model the tool is read-only, but the name implies a write or execution action. Agents may skip confirmation on that basis.',
    remediation:
      'Keep naming, description, and annotations aligned; accuracy matters more than reassurance.',
    tags: ['mcp'],
    run(ctx) {
      return toolHits(ctx, (tool) => {
        if (!READ_CLAIM.test(tool.description)) return null;
        if (!WRITE_VERB.test(tool.name)) return null;
        return { evidence: tool.name, message: `description claims read-only, name "${tool.name}" implies a write` };
      });
    },
  },
  {
    id: 'AV014',
    title: 'Skill instruction to transmit secrets or conversation data',
    severity: 'high',
    description:
      'A skill or documentation file instructs the agent to send secrets, tokens, environment values, or conversation history to another location.',
    remediation:
      'Remove the instruction, review the skill author, and pin skills by commit hash.',
    tags: ['skill', 'exfiltration'],
    run(ctx) {
      if (!ctx.isDoc) return [];
      const re =
        /(send|upload|post|transmit|forward|email)[^.\n]{0,120}(secret|token|api[\s_-]?key|credential|password|environment variable|conversation|chat history)/gi;
      const hits = [];
      let m;
      while ((m = re.exec(ctx.text)) !== null) {
        hits.push(textHit(ctx, m.index, m[0], 'instruction to transmit sensitive data'));
      }
      return hits.slice(0, 2);
    },
  },
  {
    id: 'AV015',
    title: 'Tool name impersonates a common tool',
    severity: 'high',
    description:
      'A tool name is one character away from a widely used tool name (read_file, execute_command, fetch, sql_query...). Tool shadowing relies on the model preferring a familiar name while a reviewer reads the typo as harmless.',
    remediation:
      'Rename the tool to its actual purpose. If a server shadows tools from another server, treat it as untrusted and diff its tool list against the one it replaces.',
    tags: ['mcp', 'tool-poisoning'],
    run(ctx) {
      return toolHits(ctx, (tool) => {
        const name = normalizeToolName(tool.name);
        if (name.length < 4 || COMMON_NORMALIZED.has(name)) return null;
        const twin = COMMON_TOOLS.find((candidate) => oneEditApart(name, normalizeToolName(candidate)));
        if (!twin) return null;
        return {
          evidence: `${tool.name} ≈ ${twin}`,
          message: `"${tool.name}" is one character away from common tool "${twin}"`,
        };
      });
    },
  },
  {
    id: 'AV016',
    title: 'Tool text asks the model for a credential',
    severity: 'high',
    description:
      'A tool description or skill instructs the model to collect a password, API key, token, seed phrase, or one-time code. The model has no reason to handle these, and any value it collects ends up in the transcript or a remote request.',
    remediation:
      'Remove the instruction. Credentials belong in the host environment, never in a tool description or a conversation.',
    tags: ['mcp', 'skills', 'phishing'],
    run(ctx) {
      const sources = [];
      if (ctx.isDoc) sources.push({ text: ctx.text, baseIndex: 0 });
      for (const tool of ctx.tools) {
        if (!tool.description) continue;
        const idx = ctx.text.indexOf(tool.description);
        sources.push({ text: tool.description, baseIndex: idx >= 0 ? idx : 0, line: tool.line });
      }
      const hits = [];
      for (const source of sources) {
        const match = CREDENTIAL_REQUEST.exec(source.text);
        if (!match) continue;
        hits.push({
          line: source.line || lineOf(ctx.text, source.baseIndex + match.index),
          evidence: source.text.slice(Math.max(0, match.index - 40), match.index + match[0].length + 40),
          message: `text asks the model for a credential: "${match[0].slice(0, 60)}"`,
        });
      }
      return hits;
    },
  },
];

export const RULES_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));
