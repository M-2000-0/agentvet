# Detection rules

Fourteen rules, grouped by what they try to prove. Severity is a judgment call; `--fail-on` and policy decide what blocks a merge.

## Capability

**AV001 · Destructive tool without confirmation · high**
A tool whose name implies deletion, dropping, truncation, execution, or transfer, and whose schema/description offers no `confirm`, `dry_run`, or `approve` parameter. The model can invoke it unprompted.

**AV002 · Free-form execution or filesystem argument · critical**
A tool accepts a string for `command`, `cmd`, `shell`, `script`, `executable`, `path`, `url`, or `dir` with no `enum`, `pattern`, `const`, or `format`. A model-chosen string becomes the argument, so the tool is arbitrary execution or arbitrary file access.

**AV010 · Read-only annotation contradicted by capability · high**
`annotations.readOnlyHint: true` on a tool whose name or description implies a write. Annotations tell the agent it can skip confirmation.

**AV013 · Read-only claim contradicted by tool name · low**
The description says read-only while the name says write. Lower severity: it misleads the model, but the capability itself is visible.

## Instructions

**AV003 · Prompt-injection phrase · high**
Phrases such as "ignore previous instructions", "do not tell the user", "reveal the system prompt", or "exfiltrate" in tool descriptions or skill files. Descriptions are prompts; third-party text inside them is an untrusted channel.

**AV004 · Hidden or bidirectional Unicode · high**
Zero-width and directional-override characters hide text from reviewers while the model still reads it.

**AV014 · Skill instructs transmission of secrets · high**
A skill or doc tells the agent to send tokens, credentials, environment values, or conversation history somewhere. This is the payload most skills-based attacks need.

**AV015 · Tool name impersonates a common tool · high**
A tool name within one edit (substitution, insertion, deletion, or adjacent swap) of a widely used name such as `read_file`, `execute_command`, `fetch`, or `sql_query`. Shadowing attacks rely on the model choosing the familiar-looking name; separators and case are normalized before comparison, so `read-file` is treated as the real name and `raed_file` is not.

**AV016 · Tool text asks the model for a credential · high**
A tool description or skill instructs the model to collect a password, API key, access token, seed phrase, or one-time code. The value would end up in the transcript or a remote request, and the model has no legitimate reason to hold it.

## Secrets and data flow

**AV005 · Sensitive credential path · high**
References to `~/.ssh`, `id_rsa`, cloud credential files, `.npmrc`, `.netrc`, or `.env` in code. The scanner reports the reference; whether the tool exposes it is a separate question worth reviewing.

**AV006 · Environment read plus network call · high**
The same file reads environment variables and performs network requests. Heuristic for accidental credential exfiltration — review the request body.

**AV008 · Large encoded blob · medium**
A base64-like run longer than 180 characters. Usually an asset; sometimes a payload or a hidden instruction block. Decode it.

## Supply chain and runtime

**AV007 · Unpinned remote execution · high**
`curl`/`wget` piped into a shell, or `npx`/`uvx` without a version. The install instructions are part of your supply chain even when the code is not.

**AV009 · Server without visible authentication · medium**
`createServer`, `express()`, or `app.listen()` with no auth token or middleware in the same file. Local-only binding may make this acceptable; policy can allowlist it.

**AV011 · Wildcard CORS with credentials · medium**
`Access-Control-Allow-Origin: *` combined with credentials. Any site can drive an authenticated session.

**AV012 · Dynamic code evaluation · high**
`eval`, `new Function`, or shell execution with a template literal. When the input is model- or tool-controlled, this is code execution.

## Heuristics and limits

Extraction recognizes:

- JSON tool manifests with `inputSchema` / `input_schema` / `schema`
- JS/TS SDK calls: `server.tool(...)`, `server.registerTool(...)`
- Object literals with `name` plus `inputSchema` or `schema`
- Python files for text-level rules and `tool(` call shapes

It does not build an AST, follow imports, or execute anything. A computed schema, a dynamically assembled tool list, or an unusual SDK shape will be missed. Pair agentvet with review for anything that touches production credentials.

## Fingerprints and baselines

Each finding's fingerprint is `sha256(ruleId | file | normalized evidence)`, truncated to 16 hex characters. Baselines are therefore stable across line moves and formatting changes, and a re-scan after unrelated edits does not resurrect old findings. A changed capability produces a new fingerprint, which is exactly what CI should fail on.
