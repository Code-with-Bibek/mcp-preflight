# MCP Preflight v0.3.1

Offline auditor for MCP client configs (Claude/Cursor `mcpServers`, VS Code
`servers`, or a bare server map). Never executes commands from a config,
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
  keys (names only — values are never read into the diff), new inferred
  capabilities, and new/resolved findings, with a risk-score delta.
- **Redaction**: detected secret values are redacted in JSON/SARIF/policy/
  diff/UI output (see residual limit below). URLs are displayed as
  scheme+host (+port) only (path/query/fragment/userinfo
  never echoed; diff detects path/query changes by hash). Known secret
  patterns, flag-form secrets, Bearer tokens, and bare high-entropy-looking
  tokens (≥16 chars, letters+digits) are scrubbed from every evidence string.

## Run locally (127.0.0.1 only)
```sh
git clone https://github.com/Code-with-Bibek/mcp-preflight.git
cd mcp-preflight
python3 app.py serve --port 8765            # http://127.0.0.1:8765
./run_local.sh                              # same, PORT env respected
python3 app.py analyze examples/risky.json --fail-on high   # CI gate, exit 1
python3 app.py analyze examples/clean.json --sarif          # SARIF 2.1.0
python3 app.py diff examples/baseline.json examples/proposed-rugpull.json
#   -> verdict BLOCK, risk 10 -> 75, exit 1 (CI gate; --fail-on-new low|medium|high|critical, default high)
python3 app.py diff examples/baseline.json examples/baseline.json  # OK, exit 0
python3 -m unittest discover tests          # 74 tests
python3 benchmarks/benchmark.py             # labeled corpus (see limits)
```
API: `GET /health`, `GET /api/sample`, `GET /api/history`,
`POST /api/analyze {"config_text": "..."}`,
`POST /api/diff {"baseline_text": "...", "config_text": "..."}`
(object forms `{"baseline": {...}, "config": {...}}` also accepted).
Caps: 1 MB input, 500 servers, 200 args/env keys/header keys per server.

## Honest limits
- **Static config analysis only**: server code and tool schemas are not
  executed or inspected, so tool-poisoning inside a server is invisible here.
- **Capability inference is name/argument-based** and can miss or overstate
  real tools. A clean score does not mean a server is safe.
- Diff is name-based: renaming a server looks like remove+add. Env/header
  values are never compared, so a swapped secret value is invisible. A clean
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
- Early release: zero customers and zero revenue so far. Publishing does not
  create users; feedback and issues are welcome.

## License

Apache License 2.0. Copyright 2026 Bibek Lamichhane. See [LICENSE](LICENSE).
