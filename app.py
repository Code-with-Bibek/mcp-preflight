#!/usr/bin/env python3
"""MCP Preflight: offline MCP config auditor + least-privilege policy generator.

Stdlib only. Never executes commands found in a config. Secrets are redacted
in every output and never persisted (history stores hash + counts only).
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qsl

VERSION = "0.3.1"  # merged canonical: v0.2 secret-redaction + v0.3 drift + merge hardening
MAX_BYTES = 1_000_000
MAX_SERVERS = 500
MAX_ARGS = 200
MAX_ENV_KEYS = 200
MAX_HEADER_KEYS = 200
SEVERITY_POINTS = {"critical": 35, "high": 20, "medium": 10, "low": 4, "info": 0}
SECRET_NAME = re.compile(r"(api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|auth)", re.I)
PLACEHOLDER = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|x{3,}|\*{3,}|your[-_ ].*|changeme|example.*|test.*)$", re.I)
CAPABILITY_HINTS = {
    "shell_execution": ("shell", "terminal", "exec", "command-runner", "bash"),
    "filesystem_write": ("filesystem", "file-system", "files", "workspace"),
    "browser_control": ("browser", "playwright", "puppeteer", "chrome"),
    "database_write": ("postgres", "mysql", "sqlite", "mongodb", "database", "supabase"),
    "email_send": ("gmail", "email", "smtp", "mail"),
    "payment": ("stripe", "payment", "billing", "paypal"),
    "cloud_admin": ("aws", "gcp", "azure", "kubernetes", "k8s", "terraform"),
    "code_hosting_write": ("github", "gitlab", "bitbucket"),
}
DANGEROUS_FLAGS = ("--allow-all", "--dangerously-skip-permissions", "--no-sandbox",
                   "--privileged", "--network=host", "--network", "host", "777", "sudo")

def safe_url(url):
    """Display form of a URL: scheme + host (+port) only. Path, query, fragment
    and userinfo are never echoed -- a generic secret can hide in any of them
    under a non-secret-looking name. Change detection uses a hash (see diff)."""
    u = urlparse(str(url))
    if not u.hostname:
        return "[url redacted]" if str(url) else ""
    netloc = u.hostname + (f":{u.port}" if u.port else "")
    return scrub(f"{u.scheme or 'https'}://{netloc}/...")

def redact(value):
    return "[REDACTED]"  # no prefix: even 2 chars of a secret are a leak

SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9\-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
def scrub(text):
    """Redact secret-looking substrings from any evidence string (defense in depth:
    joined command lines / URLs must never echo a literal secret back)."""
    t = str(text)
    t = SECRET_VALUE.sub("[REDACTED]", t)
    t = re.sub(r"((?:api[_-]?key|token|secret|password|passwd|credential|authorization)\s*[:=]\s*)\S+", r"\1[REDACTED]", t, flags=re.I)
    t = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1[REDACTED]", t)
    t = re.sub(r"([?&#](?:api[_-]?key|token|secret|password|access_token)=)[^&\s]+", r"\1[REDACTED]", t, flags=re.I)
    # space form: --token <value> / --api-key <value> (no '=')
    t = re.sub(r"(--?(?:api[_-]?key|token|secret|password|passwd|credential)\s+)\S+", r"\1[REDACTED]", t, flags=re.I)
    # URL userinfo: scheme://user:pass@host
    t = re.sub(r"(://[^/\s:@]+:)[^/\s@]+(@)", r"\1[REDACTED]\2", t)
    # bare high-entropy-looking token (>=16 chars, letters+digits): a generic
    # secret with no secret-like name. Letters-only names (packages, env keys)
    # and dotted versions/hostnames are untouched.
    t = re.sub(r"[A-Za-z0-9_\-]{16,}",
               lambda m: "[REDACTED]" if (any(c.isdigit() for c in m.group())
                                           and any(c.isalpha() for c in m.group())) else m.group(), t)
    return t
def is_placeholder(v):
    return bool(PLACEHOLDER.match(re.sub(r"^Bearer\s+", "", str(v).strip(), flags=re.I)))
def finding(code, severity, server, title, evidence, remediation):
    return {"code": code, "severity": severity, "server": scrub(server), "title": scrub(title),
            "evidence": scrub(evidence), "remediation": remediation}

def extract_servers(config):
    if not isinstance(config, dict):
        raise ValueError("config root must be a JSON object")
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(config.get(key), dict):
            return config[key]
    # A bare {name: {command/url...}} mapping is also accepted.
    if config and all(isinstance(v, dict) and ("command" in v or "url" in v) for v in config.values()):
        return config
    raise ValueError("no MCP servers found: expected mcpServers/servers object")

def capabilities(name, spec):
    raw_args = spec.get("args", [])
    arg_text = " ".join(map(str, raw_args)) if isinstance(raw_args, list) else ""
    hay = " ".join([str(name), str(spec.get("command","") or ""), arg_text,
                    str(spec.get("url","") or "")]).lower()
    return sorted(cap for cap, hints in CAPABILITY_HINTS.items() if any(h in hay for h in hints))

def is_broad_path(arg):
    a = str(arg).strip()
    return a in ("/", "~", "~/", "$HOME", "${HOME}", "..", "../", "C:\\", "C:/", "/etc", "/root", "/home") or (a.startswith("~/") and a.count("/") <= 1) or bool(re.match(r"^[A-Za-z]:\\(Users(\\[^\\]+)?)?$", a)) or bool(re.match(r"^/home/[^/]+$", a))

def analyze_config(config):
    servers = extract_servers(config)
    if len(servers) > MAX_SERVERS:
        raise ValueError(f"too many servers ({len(servers)} > {MAX_SERVERS})")
    findings, policy_servers = [], {}
    for name in sorted(servers):
        spec = servers[name]
        if not isinstance(spec, dict):
            findings.append(finding("INVALID_SERVER", "high", name, "Server entry is not an object",
                                    type(spec).__name__, "Replace with a command/url object."))
            continue
        command = str(spec.get("command", "") or "")
        args = [str(a) for a in spec.get("args", [])] if isinstance(spec.get("args", []), list) else []
        if len(args) > MAX_ARGS:
            raise ValueError(f"server {name!r}: too many args ({len(args)} > {MAX_ARGS})")
        env = spec.get("env", {}) if isinstance(spec.get("env", {}), dict) else {}
        if len(env) > MAX_ENV_KEYS:
            raise ValueError(f"server {name!r}: too many env keys ({len(env)} > {MAX_ENV_KEYS})")
        headers = spec.get("headers", {}) if isinstance(spec.get("headers", {}), dict) else {}
        if len(headers) > MAX_HEADER_KEYS:
            raise ValueError(f"server {name!r}: too many header keys ({len(headers)} > {MAX_HEADER_KEYS})")
        url = str(spec.get("url", "") or "")
        joined = " ".join([command] + args)
        caps = capabilities(name, spec)

        if re.search(r"\b(curl|wget)\b.*\|\s*(sh|bash)\b", joined) or re.search(r"\b(sh|bash|zsh|powershell|cmd)\b.*\s-(c|Command)\b", joined):
            findings.append(finding("SHELL_PIPE_OR_INLINE", "critical", name,
                "Shell pipeline / inline shell execution", joined[:160],
                "Run a pinned, reviewed executable directly; never pipe downloads into a shell."))
        if command and Path(command).name in ("sh", "bash", "zsh", "powershell", "cmd", "cmd.exe"):
            findings.append(finding("SHELL_AS_COMMAND", "high", name, "Shell used as MCP command",
                command, "Invoke the server executable directly with fixed arguments."))
        # Unpinned package runners
        runner = Path(command).name if command else ""
        if runner in ("npx", "uvx", "pipx", "bunx", "pnpm", "yarn"):
            pkgs = [a for a in args if not a.startswith("-")]
            for pkg in pkgs[:1]:
                pinned = bool(re.search(r"(@\d|==\d|@sha256:)", pkg)) and not pkg.endswith("@latest")
                if not pinned:
                    findings.append(finding("UNPINNED_PACKAGE", "high", name,
                        "Package runner fetches an unpinned package", f"{runner} {pkg}",
                        "Pin an exact version (and verify publisher/checksum where available)."))
            if "-y" in args or "--yes" in args:
                findings.append(finding("AUTO_INSTALL_CONFIRM", "medium", name,
                    "Package installation auto-confirmed (-y)", joined[:160],
                    "Pre-install a pinned version; remove auto-confirm from agent configs."))
        for arg in args:
            if is_broad_path(arg):
                findings.append(finding("BROAD_FILESYSTEM_SCOPE", "critical", name,
                    "Filesystem scope is home/root/parent-wide", arg,
                    "Scope to one project directory with the narrowest read/write access."))
            if arg.startswith("/") and arg.count("/") == 1 and len(arg) > 1 and runner not in ("docker",):
                findings.append(finding("ROOT_LEVEL_PATH", "medium", name,
                    "Root-level path argument", arg, "Confirm this path is intentional and minimal."))
        low = joined.lower()
        for flag in ("--allow-all", "--dangerously-skip-permissions", "--no-sandbox", "--privileged", "sudo", "chmod 777"):
            if flag in low:
                findings.append(finding("DANGEROUS_FLAG", "critical" if flag in ("--privileged","--allow-all") else "high",
                    name, f"Dangerous flag present: {flag}", joined[:160],
                    "Remove the flag; grant the specific permission instead."))
        if runner == "docker":
            if "--privileged" in args:
                pass  # already flagged
            for i, a in enumerate(args):
                if a in ("-v", "--volume") and i + 1 < len(args):
                    mount = args[i+1]
                    src = mount.split(":")[0]
                    if src in ("/", "~", "$HOME", "/etc", "/root", "/home") or src.startswith("~/") or re.match(r"^/home/[^/]+$", src):
                        findings.append(finding("DOCKER_BROAD_MOUNT", "critical", name,
                            "Docker mount exposes home/root", mount,
                            "Mount only the project directory, read-only where possible."))
            for a in args:
                if a.startswith("--mount=") or "source=" in a:
                    m = re.search(r"(?:source|src)=([^,]+)", a)
                    if m and (m.group(1) in ("/", "~", "$HOME", "/etc", "/root", "/home") or m.group(1).startswith("~/")):
                        findings.append(finding("DOCKER_BROAD_MOUNT", "critical", name,
                            "Docker --mount exposes home/root/system dir", a,
                            "Mount only the project directory, read-only where possible."))
            if "host" in args and "--network" in args:
                findings.append(finding("DOCKER_HOST_NETWORK", "high", name,
                    "Docker host networking", joined[:160], "Use bridge networking with explicit ports."))
        # Secrets: literal values in env/headers
        for scope, mapping in (("env", env), ("headers", headers)):
            for k, v in mapping.items():
                if not isinstance(v, str): continue
                if (SECRET_NAME.search(k) or SECRET_VALUE.search(v)) and v and not is_placeholder(v):
                    findings.append(finding("LITERAL_SECRET", "critical", name,
                        f"Literal secret in {scope}.{k}", f"{k}={redact(v)}",
                        "Move to an OS keychain/secret manager; reference it, never commit it. Rotate if shared."))
                elif SECRET_NAME.search(k) and is_placeholder(v.strip() or "x"):
                    findings.append(finding("SECRET_REFERENCE", "info", name,
                        f"Secret referenced (not literal) in {scope}.{k}", k,
                        "Good. Ensure the referenced secret is scoped to this server only."))
        for i, arg in enumerate(args):
            m = re.match(r"--?(?:api[_-]?key|token|secret|password|passwd|credential)=(.+)", arg, re.I)
            space_form = (re.fullmatch(r"--?(?:api[_-]?key|token|secret|password|passwd|credential)", arg, re.I)
                          and i + 1 < len(args) and not is_placeholder(args[i + 1]))
            if (m and not is_placeholder(m.group(1))) or space_form or SECRET_VALUE.search(arg):
                findings.append(finding("SECRET_IN_ARGS", "critical", name,
                    "Literal secret in command arguments (visible in process list/config)",
                    arg[:80], "Pass secrets via a secret-manager reference, never argv. Rotate if shared."))
        # Remote endpoint checks
        host = None
        if url:
            parsed = urlparse(url)
            host = parsed.hostname
            if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(finding("PLAINTEXT_REMOTE", "high", name,
                    "Remote MCP endpoint over plaintext HTTP", safe_url(url)[:160],
                    "Use HTTPS with authentication."))
            if parsed.scheme in ("http", "https") and host not in ("localhost", "127.0.0.1", "::1") and not headers:
                findings.append(finding("REMOTE_NO_AUTH_HEADER", "medium", name,
                    "Remote endpoint with no auth header configured", safe_url(url)[:160],
                    "Confirm authentication is configured; unauthenticated remote tool access is unsafe."))
            for qk, qv in parse_qsl(parsed.query):
                if SECRET_NAME.search(qk) and qv and not is_placeholder(qv):
                    findings.append(finding("SECRET_IN_URL_QUERY", "critical", name,
                        "Literal secret in URL query string", safe_url(url)[:160],
                        "Move the secret to an auth header reference; query strings leak into logs. Rotate if shared."))
            if parsed.username or parsed.password:
                findings.append(finding("CREDENTIALS_IN_URL", "critical", name,
                    "Credentials embedded in URL", f"{parsed.scheme}://{redact(parsed.username or '')}@{host}",
                    "Remove credentials from the URL; use a secret reference header."))
        if not command and not url:
            findings.append(finding("NO_TRANSPORT", "medium", name,
                "Server has neither command nor url", name,
                "Add a stdio command or remote url, or remove the entry."))
        for cap in caps:
            findings.append(finding("CAPABILITY_" + cap.upper(), "info", name,
                f"Inferred capability: {cap.replace('_',' ')}", name,
                "Gate write/destructive tools behind explicit approval and per-call scope."))
        policy_servers[scrub(name)] = {
            "default_decision": "deny",
            "transport": "remote" if url else "stdio",
            "allowed_hosts": [host] if host else [],
            "command_basename": scrub(Path(command).name) if command else None,
            "env_allowlist_names_only": sorted(scrub(k) for k in env.keys()),
            "inferred_capabilities": caps,
            "approval_required_for": [c for c in caps if c not in ()],
            "filesystem_roots_to_confirm": [scrub(a) for a in args if a.startswith(("/", "~", "."))],
            "require_pinned_package": runner in ("npx", "uvx", "pipx", "bunx", "pnpm", "yarn"),
        }
    score = min(100, sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_POINTS}
    tests = []
    for name, pol in policy_servers.items():
        tests.append({"server": scrub(name), "case": "unknown_tool_is_denied", "expect": "deny"})
        for cap in pol["approval_required_for"]:
            tests.append({"server": scrub(name), "case": f"{cap}_requires_approval", "expect": "require_approval"})
        for h in pol["allowed_hosts"]:
            tests.append({"server": scrub(name), "case": f"egress_only_to_{h}", "expect": "deny_other_hosts"})
    return {
        "tool": "mcp-preflight", "version": VERSION, "risk_score": score,
        "grade": "F" if score >= 70 else "D" if score >= 45 else "C" if score >= 25 else "B" if score >= 10 else "A",
        "server_count": len(servers), "counts": counts, "findings": findings,
        "least_privilege_policy": {"version": 1, "default_decision": "deny", "servers": policy_servers},
        "generated_policy_tests": tests,
        "limitations": [
            "Static config analysis only: server code and tool schemas were not executed or inspected.",
            "Capability inference is name/argument based and can miss or overstate real tools.",
            "A clean score does not mean a server is safe; pin, review, and sandbox regardless.",
        ],
    }

def analyze_text(text):
    if len(text.encode()) > MAX_BYTES: raise ValueError("config too large (1 MB limit)")
    return analyze_config(json.loads(text))


# --- config drift / rug-pull detection (v0.3) ---
# Compare a trusted baseline config against a proposed one (e.g. in a PR).
# Env/header VALUES are never read into the diff: keys only. All strings scrubbed.
def _fingerprint(name, spec):
    if not isinstance(spec, dict):
        return {"invalid": True, "command": "", "host": None, "url": "", "url_hash": "",
                "args": [], "env_keys": [], "header_keys": [], "capabilities": []}
    url = str(spec.get("url", "") or "")
    return {
        "invalid": False,
        "command": scrub(str(spec.get("command", "") or "")),
        "host": urlparse(url).hostname if url else None,
        "url": safe_url(url) if url else "",
        "url_hash": hashlib.sha256(url.encode()).hexdigest()[:12] if url else "",
        "args": [scrub(a) for a in spec.get("args", [])] if isinstance(spec.get("args", []), list) else [],
        "env_keys": sorted(str(k) for k in spec.get("env", {})) if isinstance(spec.get("env", {}), dict) else [],
        "header_keys": sorted(str(k) for k in spec.get("headers", {})) if isinstance(spec.get("headers", {}), dict) else [],
        "capabilities": capabilities(name, spec),
    }

def diff_configs(old_config, new_config):
    old_servers, new_servers = extract_servers(old_config), extract_servers(new_config)
    old_r, new_r = analyze_config(old_config), analyze_config(new_config)
    changes = []
    def add(server, kind, severity, detail):
        changes.append({"server": scrub(server), "kind": kind, "severity": severity,
                        "detail": scrub(detail)})
    for name in sorted(set(new_servers) - set(old_servers)):
        worst = max((f["severity"] for f in new_r["findings"] if f["server"] == name),
                    key=lambda x: SEVERITY_POINTS[x], default="info")
        add(name, "SERVER_ADDED", "high" if worst in ("critical", "high") else "medium",
            f"new server (worst finding: {worst}); requires explicit approval")
    for name in sorted(set(old_servers) - set(new_servers)):
        add(name, "SERVER_REMOVED", "low", "server removed from config")
    for name in sorted(set(old_servers) & set(new_servers)):
        o, n = _fingerprint(name, old_servers[name]), _fingerprint(name, new_servers[name])
        if bool(o["command"]) != bool(n["command"]) or bool(o["url"]) != bool(n["url"]):
            add(name, "TRANSPORT_CHANGED", "high",
                f"transport changed: command={o['command'] or '-'} url={o['url'] or '-'} -> "
                f"command={n['command'] or '-'} url={n['url'] or '-'}")
        elif o["command"] != n["command"]:
            add(name, "COMMAND_CHANGED", "high",
                f"command changed: {o['command']} -> {n['command']} (possible rug-pull; re-review publisher)")
        if o["host"] != n["host"]:
            add(name, "HOST_CHANGED", "critical",
                f"remote host changed: {o['host']} -> {n['host']} (data now goes to a new party)")
        elif o["url_hash"] != n["url_hash"]:
            add(name, "URL_CHANGED", "medium",
                f"url path/query changed on same host (display redacted): {o['url']} -> {n['url']}")
        if o["args"] != n["args"]:
            add(name, "ARGS_CHANGED", "medium",
                f"args changed: {' '.join(o['args'])} -> {' '.join(n['args'])}")
        for k in sorted(set(n["env_keys"]) - set(o["env_keys"])):
            add(name, "ENV_KEY_ADDED", "high" if SECRET_NAME.search(k) else "medium",
                f"new env key {k} (value not inspected in diff)")
        for k in sorted(set(o["env_keys"]) - set(n["env_keys"])):
            add(name, "ENV_KEY_REMOVED", "low", f"env key {k} removed")
        for k in sorted(set(n["header_keys"]) - set(o["header_keys"])):
            add(name, "HEADER_KEY_ADDED", "medium", f"new header {k} (value not inspected in diff)")
        for cap in sorted(set(n["capabilities"]) - set(o["capabilities"])):
            add(name, "CAPABILITY_ADDED", "high", f"new inferred capability: {cap}")
    old_keys = {(f["server"], f["code"]) for f in old_r["findings"] if f["severity"] != "info"}
    new_keys = {(f["server"], f["code"]) for f in new_r["findings"] if f["severity"] != "info"}
    sev = {(f["server"], f["code"]): f["severity"] for f in new_r["findings"]}
    for server, code in sorted(new_keys - old_keys):
        add(server, "FINDING_NEW", sev[(server, code)], f"new finding {code}")
    for server, code in sorted(old_keys - new_keys):
        add(server, "FINDING_RESOLVED", "info", f"resolved finding {code}")
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    worst = max((c["severity"] for c in changes), key=lambda x: order[x], default="info")
    verdict = "BLOCK" if order[worst] >= 3 else "REVIEW" if order[worst] == 2 else "OK"
    return {"tool": "mcp-preflight", "version": VERSION, "mode": "diff",
            "verdict": verdict, "worst_change_severity": worst,
            "baseline_risk_score": old_r["risk_score"], "new_risk_score": new_r["risk_score"],
            "risk_delta": new_r["risk_score"] - old_r["risk_score"],
            "servers_added": sorted(scrub(x) for x in set(new_servers) - set(old_servers)),
            "servers_removed": sorted(scrub(x) for x in set(old_servers) - set(new_servers)),
            "changes": changes,
            "limitations": ["Diff is static and name-based: renaming a server looks like remove+add.",
                            "Env/header values are never compared, so a swapped secret value is invisible.",
                            "A clean diff does not mean the baseline itself was safe."]}

def diff_texts(old_text, new_text):
    for t in (old_text, new_text):
        if len(t.encode()) > MAX_BYTES: raise ValueError("config too large (1 MB limit)")
    return diff_configs(json.loads(old_text), json.loads(new_text))

def to_sarif(result):
    rules, seen = [], set()
    for f in result["findings"]:
        if f["code"] not in seen:
            seen.add(f["code"])
            rules.append({"id": f["code"], "name": f["code"],
                          "shortDescription": {"text": f["title"]},
                          "fullDescription": {"text": f["remediation"]}})
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "mcp-preflight", "version": VERSION, "rules": rules}},
                      "results": [{"ruleId": f["code"], "level": level[f["severity"]],
                                   "message": {"text": f"[{f['server']}] {f['title']}. {f['remediation']}"},
                                   "properties": {"server": f["server"], "severity": f["severity"],
                                                  "evidence": f["evidence"]}}
                                  for f in result["findings"]]}]}

# --- local history (hash + counts only; raw config/secrets never stored) ---
DB = Path(os.environ.get("MCP_PREFLIGHT_DB", Path(__file__).parent / "history.db"))
def record_history(text, result):
    DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS scans(ts REAL, config_sha256 TEXT, risk_score INT, servers INT, findings INT)")
    con.execute("INSERT INTO scans VALUES (?,?,?,?,?)",
                (time.time(), hashlib.sha256(text.encode()).hexdigest(),
                 result["risk_score"], result["server_count"], len(result["findings"])))
    con.commit(); con.close()
def history(limit=20):
    if not DB.exists(): return []
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row
    try: rows = con.execute("SELECT * FROM scans ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    except sqlite3.Error: return []
    con.close(); return [dict(r) for r in rows]

SAMPLE = {"mcpServers": {
    "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "~"]},
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.1.0"],
               "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
    "remote": {"url": "http://tools.example.com/mcp"}}}

HTML = """<!doctype html><html><head><meta charset=utf-8><title>MCP Preflight</title>
<style>body{font-family:system-ui;margin:2rem auto;max-width:960px;padding:0 1rem;background:#fff;color:#111}
textarea{width:100%;height:220px;font-family:monospace}button{padding:.5rem 1rem;margin:.3rem .3rem .3rem 0}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem;text-align:left}
.critical{color:#b00020;font-weight:700}.high{color:#d35400;font-weight:700}.medium{color:#8a6d00}</style></head>
<body><h1>MCP Preflight</h1><p>Offline MCP config auditor. Nothing leaves this machine; commands in your config are never executed; secrets are redacted.</p>
<textarea id=cfg aria-label="MCP config JSON"></textarea><br>
<button onclick=sample()>Load risky sample</button><button onclick=run()>Analyze</button>
<button onclick=download('json')>Download JSON</button><button onclick=download('sarif')>Download SARIF</button>
<button onclick=download('policy')>Download policy</button>
<div id=out></div>
<script>
let last=null;const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function sample(){const r=await fetch('/api/sample');document.getElementById('cfg').value=JSON.stringify(await r.json(),null,2)}
async function run(){const t=document.getElementById('cfg').value;
 const r=await fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config_text:t})});
 const d=await r.json();last=d;const o=document.getElementById('out');
 if(d.error){o.innerHTML='<p class=critical>'+esc(d.error)+'</p>';return}
 let h='<h2>Risk '+d.risk_score+'/100 (grade '+d.grade+') · '+d.server_count+' servers</h2><table><tr><th>Severity</th><th>Server</th><th>Finding</th><th>Fix</th></tr>';
 for(const f of d.findings)h+='<tr><td class='+esc(f.severity)+'>'+esc(f.severity)+'</td><td>'+esc(f.server)+'</td><td>'+esc(f.title)+'<br><small>'+esc(f.evidence)+'</small></td><td>'+esc(f.remediation)+'</td></tr>';
 o.innerHTML=h+'</table><p>'+esc(d.limitations.join(' '))+'</p>'}
function download(kind){if(!last)return alert('Analyze first');
 const data=kind==='sarif'?last.sarif:kind==='policy'?last.least_privilege_policy:last;
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
 a.download='mcp-preflight-'+kind+'.json';a.click()}
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode() if ctype == "application/json" else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == "/": self._send(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/health": self._send(200, {"status": "ok", "tool": "mcp-preflight", "version": VERSION})
        elif self.path == "/api/sample": self._send(200, SAMPLE)
        elif self.path == "/api/history": self._send(200, {"scans": history()})
        else: self._send(404, {"error": "not found"})
    def do_POST(self):
        if self.path not in ("/api/analyze", "/api/diff"): return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length < 0: raise ValueError("invalid request size")
            if length > MAX_BYTES:
                # Drain (capped) before replying, else closing with unread data
                # resets the connection and the client never sees the 400.
                remaining = min(length, MAX_BYTES + 4_000_000)
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk: break
                    remaining -= len(chunk)
                raise ValueError("request too large (1 MB limit)")
            payload = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(payload, dict): raise ValueError("JSON object body required")
            def cfg_text(text_key, obj_key):
                v = payload.get(text_key)
                if isinstance(v, str): return v
                if isinstance(payload.get(obj_key), dict): return json.dumps(payload[obj_key])
                raise ValueError(f"{text_key} (string) or {obj_key} (object) required")
            if self.path == "/api/diff":
                return self._send(200, diff_texts(cfg_text("baseline_text", "baseline"),
                                                  cfg_text("config_text", "config")))
            text = cfg_text("config_text", "config")
            result = analyze_text(text); result["sarif"] = to_sarif(result)
            record_history(text, result); self._send(200, result)
        except Exception as e: self._send(400, {"error": scrub(str(e))})
    def log_message(self, *a): pass

def main(argv=None):
    p = argparse.ArgumentParser(prog="mcp-preflight")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze"); a.add_argument("file"); a.add_argument("--sarif", action="store_true")
    a.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default=None)
    d = sub.add_parser("diff", help="drift/rug-pull check: baseline vs proposed config")
    d.add_argument("baseline"); d.add_argument("config")
    d.add_argument("--fail-on-new", choices=["critical", "high", "medium", "low"], default="high")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8765)
    args = p.parse_args(argv)
    if args.cmd == "serve":
        srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
        print(f"MCP Preflight on http://127.0.0.1:{args.port} (local only)", flush=True)
        srv.serve_forever(); return 0
    if args.cmd == "diff":
        try:
            result = diff_texts(Path(args.baseline).read_text(), Path(args.config).read_text())
        except Exception as e: print(f"error: {scrub(str(e))}", file=sys.stderr); return 2
        print(json.dumps(result, indent=2))
        order = ["info", "low", "medium", "high", "critical"]
        return 1 if order.index(result["worst_change_severity"]) >= order.index(args.fail_on_new) else 0
    text = Path(args.file).read_text()
    try: result = analyze_text(text)
    except Exception as e: print(f"error: {scrub(str(e))}", file=sys.stderr); return 2
    record_history(text, result)
    print(json.dumps(to_sarif(result) if args.sarif else result, indent=2))
    order = ["low", "medium", "high", "critical"]
    if args.fail_on and any(order.index(f["severity"]) >= order.index(args.fail_on)
                            for f in result["findings"] if f["severity"] != "info"):
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
