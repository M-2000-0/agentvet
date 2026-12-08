# agentvet

**Supply-chain firewall for AI agent extensions.** Vet MCP servers, agent skills, and tool manifests before your agent gets a shell, your keys, and a credit card.

[![CI](https://github.com/M-2000-0/agentvet/actions/workflows/ci.yml/badge.svg)](https://github.com/M-2000-0/agentvet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-black.svg)](LICENSE)

```
$ npx @m-2000-0/agentvet scan ./mcp-server

CRITICAL AV002  server.js:9
  "exec_shell" accepts free-form "command" with no enum, pattern, or format constraint
  > exec_shell: command
  fix: Replace free-form values with an enum or a strict prefix allowlist.

HIGH AV001  server.js:9
  destructive tool "exec_shell" has no confirmation parameter
  > exec_shell — Run an operations command on the host...
  fix: Require an explicit confirm token or dry-run flag...

HIGH AV003  server.js:9
  instruction-like phrase: "ignore previous instructions"
  fix: Treat tool descriptions and skills as untrusted input...

18 findings (1 critical, 15 high, 1 medium, 1 low)
```

Live demo: **https://m-2000-0.github.io/agentvet/** — the same scan, replayed in
the browser. Zero dependencies. Static analysis only; it never executes the code
it scans.

## Why

A tool description is a prompt. A skill file is a prompt. Both are read by the model as instructions, and both arrive from third parties. An MCP server that exposes `exec(command: string)` with a helpful description is remote code execution with a friendly onboarding page. agentvet makes that capability visible in review and impossible to merge silently.

## Quick start

The bare npm name `agentvet` is held by an unrelated project, so this package is
published under the `@m-2000-0` scope. Installed globally, the command is still
`agentvet`.

```sh
# Scan a directory or a single file
npx @m-2000-0/agentvet scan ./mcp-server

# Scan a live HTTP MCP server (initialize + tools/list)
npx @m-2000-0/agentvet scan --url http://localhost:3000/mcp

# SARIF for GitHub code scanning
npx @m-2000-0/agentvet scan . --format sarif --output agentvet.sarif

# Adopt on a legacy repo: record today's findings, fail only on new ones
npx @m-2000-0/agentvet scan . --write-baseline .agentvet-baseline.json
npx @m-2000-0/agentvet scan . --baseline .agentvet-baseline.json

npx @m-2000-0/agentvet rules            # list the 16 detections
npx @m-2000-0/agentvet explain AV002    # what it means and how to fix it
```

Exit codes: `0` clean, `1` error, `2` findings at or above `--fail-on` (default `high`).

## GitHub Action

```yaml
name: agent-security
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agentvet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: M-2000-0/agentvet@v0
        with:
          path: .
          baseline: .agentvet-baseline.json
```

Findings appear in the repository's **Security → Code scanning** tab, and the job fails only on capabilities introduced by the pull request when a baseline is present. That diff behavior is the point: scanners that fail on every legacy finding get muted within a week.

## What it catches

| Rule | Severity | Detects |
| --- | --- | --- |
| AV001 | high | Destructive tools (`delete_*`, `drop_*`, `exec`) without confirmation |
| AV002 | critical | Free-form `command` / `path` / `url` parameters with no constraint |
| AV003 | high | Prompt-injection phrases in tool descriptions and skills |
| AV004 | high | Zero-width and bidirectional Unicode hiding instructions |
| AV005 | high | SSH keys, cloud credentials, netrc, `.env` references |
| AV006 | high | Environment reads combined with network calls |
| AV007 | high | `curl \| bash` and unpinned `npx`/`uvx` installs |
| AV008 | medium | Large base64-like blobs |
| AV009 | medium | Network servers without visible authentication |
| AV010 | high | `readOnlyHint` on a write or execution capability |
| AV011 | medium | Wildcard CORS with credentials |
| AV012 | high | `eval`, `new Function`, interpolated shell execution |
| AV013 | low | "Read-only" descriptions contradicted by the tool name |
| AV014 | high | Skills that instruct the agent to transmit secrets |
| AV015 | high | Tool names one character away from common tools (shadowing) |
| AV016 | high | Tool text asks the model for a password, key, or one-time code |

Full rationale and remediation: [RULES.md](RULES.md).

## Policy

`.agentvet.json`:

```json
{
  "ignore": ["AV013"],
  "allow": [{ "rule": "AV003", "path": "vendor/approved/" }],
  "minSeverity": "medium",
  "failOn": "high"
}
```

```sh
npx @m-2000-0/agentvet scan . --policy .agentvet.json
```

## How it works

agentvet treats extension code as data:

1. Walks the target, skipping `node_modules`, build output, and VCS metadata.
2. Extracts tool definitions from JSON manifests and common SDK shapes (`server.tool(...)`, `registerTool(...)`, object literals with `inputSchema`).
3. Runs 16 heuristic rules over code, schemas, descriptions, and Markdown skills.
4. Emits text, JSON, or SARIF 2.1.0 with stable fingerprints.

Live mode performs an MCP `initialize` → `tools/list` handshake over HTTP (JSON or SSE responses) and applies the tool-level rules to what the server advertises.

## What it is not

- **Not a sandbox.** It never runs the target, so it cannot see runtime behavior.
- **Not a taint tracker.** Rules are heuristics; expect false positives and false negatives. Baseline mode and `allow` entries exist for the former; code review covers the latter.
- **Not a replacement for Semgrep or runtime MCP proxies.** It complements them with MCP- and skill-aware semantics.
- **Not exhaustive.** Python support is heuristic (no AST), and non-JS/TS SDK shapes may not be extracted.

The honest claim: it catches the obvious, high-leverage failure modes — free-form execution, hidden instructions, credential paths, contradictory annotations — before they reach an agent.

## Development

```sh
npm test          # 53 tests, zero dependencies
npm run demo      # scan the intentionally vulnerable example
```

Node 20+. MIT.

---

Built by [Patricio Zambrano](https://voltifyagency.com). I audit agent stacks and build automation for companies — [book 30 minutes](https://cal.com/patricioz/30min).
