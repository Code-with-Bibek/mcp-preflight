# MCP Preflight

**Audit MCP client configs offline — and block rug-pull diffs before they merge.**

![Python stdlib only](https://img.shields.io/badge/python-stdlib--only-blue)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)
![Network: never](https://img.shields.io/badge/network-never-lightgrey)
[![Tests](https://github.com/Code-with-Bibek/mcp-preflight/actions/workflows/tests.yml/badge.svg)](https://github.com/Code-with-Bibek/mcp-preflight/actions/workflows/tests.yml)

Your MCP config decides what code runs on your machine and where your data
goes. MCP Preflight (v0.3.6) statically audits it — it **never executes
commands from a config and never sends data anywhere** — and diffs a
proposed config against a trusted baseline so a silent host swap or new
secret key blocks the pull request instead of landing.

```console
$ python3 app.py diff examples/baseline.json examples/proposed-rugpull.json
"verdict": "BLOCK",  "baseline_risk_score": 10,  "new_risk_score": 75
"kind": "HOST_CHANGED", "severity": "critical",
"detail": "remote host changed: tools.example.com -> tools.example.net
           (data now goes to a new party)"
# exit 1 — wire it as a CI gate
```

Try it in under a minute (Python 3, zero dependencies):

```sh
git clone https://github.com/Code-with-Bibek/mcp-preflight && cd mcp-preflight
python3 app.py analyze examples/risky.json --fail-on high   # CI gate, exit 1
python3 app.py serve --port 8765                            # local UI, 127.0.0.1 only
```

## Supported config dialects

Offline auditor for MCP client configs: Claude/Cursor `mcpServers`, VS Code
`servers`, Zed `context_servers`, Codex TOML `[mcp_servers.*]`, JSONC
(comments/trailing commas), Gemini `httpUrl`, Windsurf `serverUrl`, Codex
`http_headers`/`bearer_token_env_var`/`env_vars`, or a bare server map.
Multiple sections are merged; a duplicate server name across sections is
rejected loudly rather than guessed. `disabled`/`enabled=false` servers are
reported but not scored as live (literal secrets in them are still flagged);
`envFile` and broad `cwd` are audited. Never executes commands from a config,
never sends data anywhere, redacts secrets in all output, stores only a
config hash, timestamp, risk score and counts in local history.
Stdlib-only Python, no dependencies.


## What it does
- **Analyze**: unpinned/auto-confirmed package runners (`npx -y pkg`), shell
  pipelines, home/root filesystem scope, literal secrets in env/headers/args
  (`--token=x` and `--token x`)/URL, credentials in URLs, plaintext/auth-less
  remote endpoints, Docker privileged/broad mounts/host networking, dangerous
  flags, inferred capabilities. Every analyze result also includes a
  default-deny least-privilege policy and generated policy tests; SARIF
  2.1.0 for CI is available via `--sarif` (CLI) or in the API response.
- **Diff (drift / rug-pull)**: compare a trusted baseline config against a
  proposed one (e.g. in a pull request) → `BLOCK` / `REVIEW` / `OK` verdict.
  Flags added/removed servers, command swaps, remote-host changes (critical:
  your data now goes to a new party), transport/args changes, new env/header
  keys (names only), env/header/arg value swaps (hash compare only;
  values are never shown), new inferred
  capabilities, and new/resolved findings, with a risk-score delta.
- **Redaction**: detected secret values are redacted in JSON/SARIF/policy/
  diff/UI output (see residual limit below). URLs are displayed as
  scheme+host (+port) only (path/query/fragment/userinfo
  never echoed; diff detects path/query changes by hash). Known secret
  patterns, flag-form secrets, Bearer tokens, and bare high-entropy-looking
  tokens (≥16 chars, letters+digits) are scrubbed from every evidence string.

## Run locally (127.0.0.1 only)
```sh
cd mcp-preflight
python3 app.py serve --port 8765            # http://127.0.0.1:8765
./run_local.sh                              # same, PORT env respected
python3 app.py analyze examples/risky.json --fail-on high   # CI gate, exit 1
python3 app.py analyze examples/clean.json --sarif          # SARIF 2.1.0
python3 app.py diff examples/baseline.json examples/proposed-rugpull.json
#   -> verdict BLOCK, risk 10 -> 75, exit 1 (CI gate; --fail-on-new low|medium|high|critical, default high)
python3 app.py diff examples/baseline.json examples/baseline.json  # OK, exit 0
python3 -m unittest discover tests          # 180 tests
python3 benchmarks/benchmark.py             # labeled corpus (see limits)
```
API: `GET /health`, `GET /api/sample`, `GET /api/history`,
`POST /api/analyze {"config_text": "..."}`,
`POST /api/diff {"baseline_text": "...", "config_text": "..."}`
(object forms `{"baseline": {...}, "config": {...}}` also accepted).
Caps: 1 MB input, 500 servers, 200 args/env keys/header keys per server.

## Honest limits
- **Flag-spelling coverage is enumerated, not a full CLI parser** (2026-12-23):
  bundled deno `-Aq`/`-qA`, python `-uc`, node `--eval=`/`-p`/`-pe`, perl/ruby
  `-e<code>`, `npx -qy` auto-confirm, `uv tool run`, Docker
  `--mount type=bind,src=/...`, and unscoped deno permissions
  (`--allow-read`/`-R`/`--allow-run`, high; scoped `=path` forms clean) are
  caught. Other runners'/wrappers' forms may still slip (e.g. `xargs npx`),
  and a deno `-Aq` after the script name (before `--`) is flagged as if a
  runtime flag.
- **Static config analysis only**: server code and tool schemas are not
  executed or inspected, so tool-poisoning inside a server is invisible here.
- **Capability inference is name/argument-based** and can miss or overstate
  real tools. A clean score does not mean a server is safe.
- Diff is name-based: renaming a server looks like remove+add. Env/header/arg
  values are compared by hash only, so a swapped value is flagged but never
  shown; legitimately rotating a secret will flag until re-baselined. A clean
  diff does not mean the baseline itself was safe.
- Redaction residual: a short (<16 chars) or letters-only generic secret with
  no secret-like name/pattern cannot be distinguished from a normal name and
  could be echoed in an args/filesystem-root field. Treat output as sensitive
  if the config contained literals, and rotate any literal secret found.
- Benchmark corpus is author-built synthetic (10 cases): precision/recall
  measure rule self-consistency, not real-world accuracy.
- **Competitors exist** (e.g. Snyk Agent Scan, Cisco MCP Scanner, other MCP
  scanners/gateways, some free and covering layers this does not). **No
  novelty is claimed.**

## How it compares

| | MCP Preflight | Snyk Agent Scan / Cisco MCP Scanner | MCP gateways / proxies | Eyeballing the JSON |
|---|---|---|---|---|
| Static config audit, offline | ✅ stdlib only | ✅ broader layers | ❌ runtime | ⚠️ |
| Baseline-vs-proposed rug-pull diff gate | ✅ BLOCK/REVIEW/OK | ⚠️ varies | ❌ | ❌ |
| Executes / inspects server code & tool schemas | ❌ (see limits) | ✅ some do | ✅ runtime | ❌ |
| Account / network / telemetry | none | varies | ✅ in the request path | none |
| SARIF for CI | ✅ | varies | ❌ | ❌ |

Use a scanner/gateway for runtime and tool-schema coverage; use Preflight
as the zero-dependency config gate in the PR where the config changes.
- Zero customers, zero revenue. Published Apache-2.0 at
  https://github.com/Code-with-Bibek/mcp-preflight.
