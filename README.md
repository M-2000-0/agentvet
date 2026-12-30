# agentvet

[![CI](https://github.com/M-2000-0/agentvet/actions/workflows/ci.yml/badge.svg)](https://github.com/M-2000-0/agentvet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-black.svg)](LICENSE)

## Scope & invariant
Static supply-chain scanner for AI agent extensions (MCP servers, agent skills, tool manifests). Core invariant: it extracts tool/skill surfaces and applies heuristic rules to flag dangerous capabilities/injection/exfiltration patterns; it never executes scanned code and does not prove a target is safe.

## Assumes / Guarantees / Non-Goals
| | |
|---|---|
| **Assumes** | Target is a local directory/file (or live HTTP MCP server for `--url` scan mode). Node >=20. Findings are reviewed by humans; policies/baselines are configured when needed. |
| **Guarantees** | Scans code/manifests/skills, extracts MCP tool definitions from common shapes, and runs 16 rule checks (AV001-AV016; see `RULES.md`). Outputs text/JSON/SARIF 2.1.0 with stable fingerprints. Supports `--fail-on`, baselines (`--baseline`/`--write-baseline`), policy file (`.agentvet.json`), and GitHub Action (`action.yml`). Live HTTP mode performs MCP `initialize` -> `tools/list` and scans advertised tools. |
| **Non-goals** | Not a sandbox, runtime monitor, or taint tracker. No guarantee of catching all malicious behavior; false positives/negatives are possible. Does not execute target code. Not a replacement for Semgrep/runtime MCP proxies/code review. |

## Verification & how to reproduce
```sh
npm test
# example scans
node bin/agentvet.js scan examples/vulnerable-server --fail-on critical
node bin/agentvet.js scan examples/clean-server --fail-on high
```

CI (`.github/workflows/ci.yml`): Node 20/22/24 matrix runs `npm test`. On Node 24 it self-scans clean example (must pass) and vulnerable example (must exit with code 2), then runs `npm pack --dry-run`.

Verified in code/config: `package.json` test script runs `node --test test/extract.test.js test/rules.test.js test/sarif.test.js test/cli.test.js test/live.test.js` (53 `test(...)` markers counted across 5 test files; `test/helpers.js` is helper code). `action.yml`, `RULES.md`, `bin/*`, `src/*`, `examples/*` present.

## Known failure modes & what still breaks
- Heuristic/static analysis can miss runtime-only behavior and can flag benign patterns.
- Extraction depends on recognized SDK/manifest shapes; unsupported patterns may reduce coverage.
- Live scan depends on reachable MCP HTTP endpoint and protocol behavior.
- Baseline/policy can suppress findings; misuse can hide real regressions.

## Status & license
- **Status:** Maintained tool/prototype (published package metadata present: `@m-2000-0/agentvet`).
- **License:** MIT (`LICENSE`).
- **Proof:** [CI runs](https://github.com/M-2000-0/agentvet/actions/workflows/ci.yml) · [tests](https://github.com/M-2000-0/agentvet/tree/main/test) · [rules](https://github.com/M-2000-0/agentvet/blob/main/RULES.md) · [demo](https://m-2000-0.github.io/agentvet/)
