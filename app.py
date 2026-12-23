#!/usr/bin/env python3
"""MCP Preflight: offline MCP config auditor + least-privilege policy generator.

Stdlib only. Never executes commands found in a config. Secrets are redacted
in every output and never persisted (history stores hash + counts only).
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sqlite3, sys, time, tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qsl

VERSION = "0.3.6"
MAX_BYTES = 1_000_000
MAX_SERVERS = 500
MAX_ARGS = 200
MAX_ENV_KEYS = 200
MAX_HEADER_KEYS = 200
SEVERITY_POINTS = {"critical": 35, "high": 20, "medium": 10, "low": 4, "info": 0}
SECRET_NAME = re.compile(r"(api[_-]?key|access[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|private[_-]?key|auth|bearer|cookie|session|dsn|connection[_-]?string|database[_-]?url|client[_-]?secret|(^|[_\-])pat($|[_\-]))", re.I)
PLACEHOLDER = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|x{3,}|\*{3,}|your[-_ ].*|changeme|example|test|placeholder|redacted|none|null)$", re.I)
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
    t = re.sub(r"((?:api[_-]?key|access[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|private[_-]?key|auth|bearer|cookie|session|dsn|database[_-]?url|client[_-]?secret|pat)\s*[:=]\s*)\S+", r"\1[REDACTED]", t, flags=re.I)
    t = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1[REDACTED]", t)
    t = re.sub(r"([?&#](?:api[_-]?key|token|secret|password|access_token)=)[^&\s]+", r"\1[REDACTED]", t, flags=re.I)
    # space form: --token <value> / --api-key <value> (no '=')
    t = re.sub(r"(--?(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|auth|bearer|cookie|session|client[_-]?secret)\s+)\S+", r"\1[REDACTED]", t, flags=re.I)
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
    s = re.sub(r"^Bearer\s+", "", str(v).strip(), flags=re.I)
    # ${VAR:-literal} / ${VAR:=literal}: the fallback IS a literal secret
    # committed in the config, even though the whole string looks like a
    # reference. Only a pure reference counts as a placeholder.
    m = re.match(r"^\$\{[^}:]+:[-=](.+)\}$", s)
    if m:
        return is_placeholder(m.group(1))
    return bool(PLACEHOLDER.match(s))

def command_basename(command):
    """Normalized executable name: strip POSIX and Windows directories and
    Windows extensions, so npx / npx.cmd / C:\\...\\npx.exe are one runner."""
    name = re.split(r"[/\\]", str(command).strip().strip('"'))[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1|com)$", "", name)
def finding(code, severity, server, title, evidence, remediation):
    return {"code": code, "severity": severity, "server": scrub(server), "title": scrub(title),
            "evidence": scrub(evidence), "remediation": remediation}

SERVER_SECTIONS = ("mcpServers", "servers", "mcp_servers", "context_servers", "contextServers")

def _normalize_spec(spec):
    """Fold client dialects into one shape so no server is silently unscanned:
    Zed context_servers command objects, Gemini httpUrl, Windsurf serverUrl,
    Codex http_headers/bearer_token_env_var/env_vars, command-as-list,
    disabled/enabled, envFile/cwd aliases. Values are never executed."""
    if not isinstance(spec, dict):
        return spec
    out = dict(spec)
    for alias in ("httpUrl", "serverUrl", "http_url", "server_url"):
        if not out.get("url") and out.get(alias):
            out["url"] = out[alias]
    headers = {}
    for key in ("headers", "http_headers", "httpHeaders"):
        if isinstance(out.get(key), dict):
            headers.update(out[key])
    if out.get("bearer_token_env_var"):
        # A reference by name, not a literal: auth IS configured.
        headers.setdefault("Authorization", "${" + str(out["bearer_token_env_var"]) + "}")
    if headers:
        out["headers"] = headers
    env = dict(out["env"]) if isinstance(out.get("env"), dict) else {}
    if isinstance(out.get("env_vars"), list):  # Codex: names passed through
        for k in out["env_vars"]:
            if isinstance(k, str):
                env.setdefault(k, "${" + k + "}")
    if env:
        out["env"] = env
    cmd = out.get("command")
    if isinstance(cmd, dict):  # Zed: {"path": ..., "args": [...]}
        extra = cmd.get("args") if isinstance(cmd.get("args"), list) else []
        out["command"] = cmd.get("path") or cmd.get("command") or ""
        out["args"] = list(extra) + (list(out["args"]) if isinstance(out.get("args"), list) else [])
    elif isinstance(cmd, list) and cmd:
        out["command"] = cmd[0]
        out["args"] = list(cmd[1:]) + (list(out["args"]) if isinstance(out.get("args"), list) else [])
    if out.get("disabled") is True or out.get("enabled") is False:
        out["disabled"] = True
    if not out.get("envFile") and out.get("env_file"):
        out["envFile"] = out["env_file"]
    for alias in ("working_directory", "workingDirectory"):
        if not out.get("cwd") and out.get(alias):
            out["cwd"] = out[alias]
    return out

def _looks_like_server_map(value):
    return isinstance(value, dict) and bool(value) and all(
        isinstance(v, dict) and any(k in v for k in
        ("command", "url", "httpUrl", "serverUrl", "cmd", "args", "env"))
        for v in value.values())

def extract_servers(config):
    if not isinstance(config, dict):
        raise ValueError("config root must be a JSON/TOML object")
    # Fail closed: a known section with the wrong shape, or an unknown
    # top-level section that contains server-shaped entries, must never be
    # silently skipped while the rest of the config scores clean.
    for key, value in config.items():
        if key in SERVER_SECTIONS:
            if value is not None and not isinstance(value, dict):
                raise ValueError(
                    f"server section {key!r} must be an object, got "
                    f"{type(value).__name__}; refusing to guess which servers run")
        elif _looks_like_server_map(value):
            raise ValueError(
                f"unknown server section {key!r} contains server-shaped "
                "entries; refusing to silently skip unscanned servers")
    merged = {}
    for key in SERVER_SECTIONS:
        section = config.get(key)
        if isinstance(section, dict):
            for name, spec in section.items():
                if name in merged:
                    # Ambiguous: guessing which entry runs would risk a
                    # false clean result. Reject loudly instead.
                    raise ValueError(f"duplicate server name {name!r} across config sections")
                merged[name] = _normalize_spec(spec)
    if merged:
        return merged
    # A bare {name: {command/url...}} mapping is also accepted.
    if config and all(isinstance(v, dict) and any(k in v for k in
                      ("command", "url", "httpUrl", "serverUrl")) for v in config.values()):
        return {name: _normalize_spec(spec) for name, spec in config.items()}
    raise ValueError("no MCP servers found: expected mcpServers/servers/context_servers object")

def _strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas, string-aware so a
    URL or comment-like string value is never corrupted."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1; continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if text.startswith("//", i):
            j = text.find("\n", i); i = n if j < 0 else j; continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0: raise ValueError("unterminated /* comment in config")
            i = j + 2; continue
        out.append(c); i += 1
    cleaned = "".join(out)
    # Trailing commas, string-aware: drop a comma outside a string only when
    # the next non-space character closes a container.
    out, i, n, in_str = [], 0, len(cleaned), False
    while i < n:
        c = cleaned[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(cleaned[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1; continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if c == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1; continue
        out.append(c); i += 1
    return "".join(out)

def _no_duplicate_keys(pairs):
    # Duplicate keys are last-wins in most parsers: an attacker can hide a
    # dangerous first entry behind a benign second one (or vice versa for
    # the client). Ambiguous input is rejected, never guessed.
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}: ambiguous config rejected")
        obj[k] = v
    return obj

def parse_config_text(text):
    """JSON, JSONC (comments/trailing commas, several clients), or Codex
    TOML ([mcp_servers.*]). Anything else is rejected, never guessed."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as e:
        if "duplicate JSON key" in str(e):
            raise
    try:
        return json.loads(_strip_jsonc(text), object_pairs_hook=_no_duplicate_keys)
    except ValueError as e:
        if "duplicate JSON key" in str(e):
            raise
    if "[mcp_servers" in text or "[mcpServers" in text:
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"invalid TOML config: {e}") from e
    raise ValueError("could not parse config as JSON, JSONC, or Codex TOML")

def capabilities(name, spec):
    raw_args = spec.get("args", [])
    arg_text = " ".join(map(str, raw_args)) if isinstance(raw_args, list) else ""
    hay = " ".join([str(name), str(spec.get("command","") or ""), arg_text,
                    str(spec.get("url","") or "")]).lower()
    return sorted(cap for cap, hints in CAPABILITY_HINTS.items() if any(h in hay for h in hints))

def is_broad_path(arg):
    a = str(arg).strip()
    if a in ("/", "~", "~/", "$HOME", "${HOME}", "..", "../", "C:\\", "C:/",
             "/etc", "/root", "/home", "/Users", "%USERPROFILE%", "%HOME%"):
        return True
    if re.fullmatch(r"(\.\./?)+", a):  # .., ../.., ../../.. : escapes project
        return True
    # one level under home, in any spelling: ~/x, $HOME/x, ${HOME}/x
    if re.match(r"^(~|\$HOME|\$\{HOME\})/[^/]+/?$", a):
        return True
    return bool(re.match(r"^[A-Za-z]:\\(Users(\\[^\\]+)?)?$", a)
                or re.match(r"^/(home|Users)/[^/]+/?$", a))

SENSITIVE_PATH = re.compile(
    r"(^|[/\\])(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config[/\\]gcloud)([/\\]|$)"
    r"|(^|[/\\])(id_rsa|id_ed25519|id_ecdsa|id_dsa)(\.pub)?$"
    r"|(^|[/\\])(\.env(\..*)?|credentials(\.json)?|\.netrc|\.npmrc|\.pypirc)$"
    r"|^/etc/(passwd|shadow|sudoers)$|^/root(/|$)"
    r"|^[A-Za-z]:\\Windows\\System32\\config", re.I)

def is_sensitive_path(arg):
    a = str(arg).strip().strip('"').replace("\\", "/")
    return bool(SENSITIVE_PATH.search(a))

def escapes_project(arg):
    a = str(arg).strip().replace("\\", "/")
    return a == ".." or a.startswith("../") or "/../" in a or a.endswith("/..")

def effective_invocation(command, args):
    """Unwrap runner indirection (env/timeout/nice/nohup/stdbuf) so the
    real executable is what gets checked: `env npx -y evil` is npx."""
    cmd, rest = command, list(args)
    for _ in range(4):
        base = command_basename(cmd) if cmd else ""
        if base == "env":
            i = 0
            while i < len(rest) and (rest[i].startswith("-")
                                     or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", rest[i])):
                i += 2 if rest[i] in ("-u", "--unset") else 1
            if i >= len(rest): break
            cmd, rest = rest[i], rest[i + 1:]
        elif base == "timeout":
            i = 0
            while i < len(rest) and rest[i].startswith("-"):
                i += 2 if rest[i] in ("-k", "--kill-after", "-s", "--signal") else 1
            if i < len(rest) and re.fullmatch(r"\d+(\.\d+)?[smhd]?", rest[i]):
                i += 1
            if i >= len(rest): break
            cmd, rest = rest[i], rest[i + 1:]
        elif base in ("nice", "nohup", "stdbuf", "ionice"):
            i = 0
            while i < len(rest) and rest[i].startswith("-"):
                i += 2 if rest[i] in ("-n", "-o", "-e", "-i", "-c") else 1
            if i >= len(rest): break
            cmd, rest = rest[i], rest[i + 1:]
        else:
            break
    return cmd, rest

def display_path(path):
    """Path for evidence with the home username removed (output may land in
    CI logs/SARIF): /home/<user>/x and /Users/<user>/x become ~/x."""
    p = re.sub(r"^/(home|Users)/[^/]+", "~", str(path))
    return re.sub(r"^[A-Za-z]:\\Users\\[^\\]+", "~", p)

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
        # Fail closed on malformed shapes: never coerce args/env/headers/
        # command/url to empty and score the remainder clean. Malformed
        # content is flagged AND still scanned in string form.
        def malformed(field, value):
            findings.append(finding("MALFORMED_FIELD", "high", name,
                f"Field {field!r} has unsupported type {type(value).__name__}; "
                "cannot verify what the client will execute",
                f"{field}={str(value)[:80]}",
                "Use the documented types: command/url strings, args list of "
                "strings, env/headers objects of strings."))
        raw_command = spec.get("command", "")
        if raw_command is not None and not isinstance(raw_command, str):
            malformed("command", raw_command)
        command = raw_command if isinstance(raw_command, str) else str(raw_command or "")
        raw_args = spec.get("args", [])
        if isinstance(raw_args, str):
            malformed("args", raw_args)
            args = raw_args.split()
        elif isinstance(raw_args, list):
            args = []
            for a in raw_args:
                if not isinstance(a, str):
                    malformed("args[]", a)
                args.append(str(a))
        elif raw_args is None:
            args = []
        else:
            malformed("args", raw_args)
            args = [str(raw_args)]
        if len(args) > MAX_ARGS:
            raise ValueError(f"server {name!r}: too many args ({len(args)} > {MAX_ARGS})")
        def string_map(field):
            raw = spec.get(field, {})
            if raw is None:
                return {}
            if isinstance(raw, dict):
                out = {}
                for k, v in raw.items():
                    if not isinstance(v, str):
                        malformed(f"{field}.{k}", v)
                        v = str(v)
                    out[str(k)] = v
                return out
            malformed(field, raw)
            out = {}
            if isinstance(raw, list):
                for item in raw:
                    text = str(item)
                    if "=" in text:
                        k, v = text.split("=", 1)
                        out[k.strip()] = v.strip()
                    elif ":" in text:
                        k, v = text.split(":", 1)
                        out[k.strip()] = v.strip()
                    else:
                        out[text] = ""
            return out
        env = string_map("env")
        if len(env) > MAX_ENV_KEYS:
            raise ValueError(f"server {name!r}: too many env keys ({len(env)} > {MAX_ENV_KEYS})")
        headers = string_map("headers")
        if len(headers) > MAX_HEADER_KEYS:
            raise ValueError(f"server {name!r}: too many header keys ({len(headers)} > {MAX_HEADER_KEYS})")
        raw_url = spec.get("url", "")
        if raw_url is not None and not isinstance(raw_url, str):
            malformed("url", raw_url)
        url = raw_url if isinstance(raw_url, str) else str(raw_url or "")
        # Top-level secret-bearing fields (bearerToken/apiKey/token/...)
        # and any unknown field carrying a secret-looking literal.
        for k, v in spec.items():
            if k in ("env", "headers", "http_headers", "httpHeaders", "args",
                     "command", "url", "httpUrl", "serverUrl"):
                continue
            if str(k).endswith(("_env_var", "_env", "_var", "_name", "_ref", "_reference")):
                continue  # a reference by name, not a literal secret
            if isinstance(v, str) and v and not is_placeholder(v) and (
                    SECRET_NAME.search(str(k)) or SECRET_VALUE.search(v)):
                findings.append(finding("LITERAL_SECRET", "critical", name,
                    f"Literal secret in top-level field {k}", f"{k}={redact(v)}",
                    "Move to a secret-manager reference; never commit it. Rotate if shared."))
        joined = " ".join([command] + args)
        caps = capabilities(name, spec)
        disabled = spec.get("disabled") is True
        if disabled:
            findings.append(finding("SERVER_DISABLED", "info", name,
                "Server is disabled/enabled=false: execution risk not scored, "
                "literal secrets still checked", name,
                "Remove the entry entirely if it is no longer needed; re-review before enabling."))
        else:
            env_file = str(spec.get("envFile", "") or "")
            if env_file:
                parent = env_file.rsplit("/", 1)[0] if "/" in env_file else ""
                broad = (is_broad_path(parent or env_file)
                         or bool(re.match(r"^(/home|/Users)/[^/]+/", env_file))
                         or env_file.startswith(("~/", "$HOME/", "%USERPROFILE%"))
                         or bool(re.match(r"^[A-Za-z]:\\Users\\[^\\]+\\", env_file)))
                findings.append(finding(
                    "ENV_FILE_BROAD_SCOPE" if broad else "ENV_FILE_REFERENCE",
                    "medium" if broad else "info", name,
                    "envFile loads secrets from a home/root-wide file" if broad
                    else "envFile referenced (better than literal secrets; keep it out of git)",
                    display_path(env_file),
                    "Scope the env file to this project, keep it out of version control, "
                    "and ensure it holds only this server's secrets."))
            cwd = str(spec.get("cwd", "") or "")
            if cwd and is_broad_path(cwd):
                findings.append(finding("CWD_BROAD_SCOPE", "high", name,
                    "Working directory is home/root/parent-wide", display_path(cwd),
                    "Run the server from one project directory so relative paths stay scoped."))
            declared = str(spec.get("type", "") or spec.get("transport", "") or "").lower()
            if (declared in ("http", "sse", "streamable-http", "streamable_http") and not url) or \
               (declared == "stdio" and url and not command):
                findings.append(finding("TRANSPORT_TYPE_MISMATCH", "medium", name,
                    f"Declared type {declared!r} does not match the configured transport",
                    f"type={declared} command={'yes' if command else 'no'} url={'yes' if url else 'no'}",
                    "Fix the type or the transport; a mismatch can make a client fall back unexpectedly."))

        eff_command, eff_args = effective_invocation(command, args)
        runner = command_basename(eff_command) if eff_command else ""
        if eff_command != command:
            findings.append(finding("RUNNER_INDIRECTION", "low", name,
                "Command wrapped by env/timeout-style indirection; inner executable checked",
                joined[:160], "Invoke the server executable directly where possible."))
        if not disabled:
            if re.search(r"\b(curl|wget)\b.*\|\s*(sh|bash)\b", joined) or re.search(r"\b(sh|bash|zsh|powershell|cmd)\b.*\s-(c|Command)\b", joined):
                findings.append(finding("SHELL_PIPE_OR_INLINE", "critical", name,
                    "Shell pipeline / inline shell execution", joined[:160],
                    "Run a pinned, reviewed executable directly; never pipe downloads into a shell."))
            if runner in ("sh", "bash", "zsh", "fish", "powershell", "pwsh", "cmd"):
                findings.append(finding("SHELL_AS_COMMAND", "high", name, "Shell used as MCP command",
                    command, "Invoke the server executable directly with fixed arguments."))
            # Inline code in the config itself: interpreter -c/-e, cmd /c,
            # powershell -EncodedCommand. The reviewed artifact is not a file.
            inline_flags = {"python": ("-c",), "python3": ("-c",), "py": ("-c",),
                            "node": ("-e", "--eval", "-p", "--print"),
                            "deno": ("eval",),
                            "ruby": ("-e",), "perl": ("-e",),
                            "cmd": ("/c", "/k"),
                            "powershell": ("-command", "-encodedcommand", "-enc", "-e"),
                            "pwsh": ("-command", "-encodedcommand", "-enc", "-e")}
            # Exact-token matching missed bundled/attached spellings that
            # really execute (verified 2026-12-23: python3 -uc'...',
            # node --eval=..., node -p ..., perl -e... all ran, scored 0).
            # Python: boolean shorts may precede -c, whose rest is code;
            # value-taking shorts (-W/-X/-m) are excluded so '-mc' (module
            # named c) stays clean. Node -e<code> is invalid, not matched.
            def inline_spelling(a):
                if a.lower() in inline_flags.get(runner, ()):
                    return True
                if runner in ("python", "python3", "py"):
                    return bool(re.match(r"^-[uBEsIOvqdi]*c", a))
                if runner == "node":
                    # -pe verified executing locally 2026-12-23; -ep is
                    # rejected by node, so only the -pe spelling matches.
                    return a == "-pe" or a.lower().startswith(("--eval=", "--print="))
                if runner in ("ruby", "perl"):
                    return bool(re.match(r"^-e.+", a))
                return False
            if any(inline_spelling(a) for a in eff_args):
                findings.append(finding("INLINE_CODE_EXECUTION", "critical", name,
                    "Inline code execution in MCP command", joined[:160],
                    "Run a pinned, reviewed server file/package instead of code embedded in the config."))
            # Unpinned package runners
            if runner in ("npx", "uvx", "uv", "pipx", "bunx", "pnpm", "yarn", "npm", "bun", "go"):
                rest = eff_args
                if runner == "uv":
                    # `uv tool run <pkg>` is the uvx equivalent; plain
                    # `uv run` runs the project environment, not a fetch.
                    rest = rest[2:] if rest[:2] == ["tool", "run"] else []
                elif rest and rest[0] in ("dlx", "exec", "x", "run"):
                    rest = rest[1:]  # pnpm/yarn dlx, npm exec, bun x, go run <pkg>
                if runner in ("npm", "bun") and not (eff_args and eff_args[0] in ("exec", "x")):
                    rest = []  # plain npm/bun run of a local script is not a fetch
                pkgs = [a for a in rest if not a.startswith("-")]
                for pkg in pkgs[:1]:
                    pinned = bool(re.search(r"(@\d|==\d|@sha256:)", pkg)) and not pkg.endswith("@latest")
                    if not pinned:
                        findings.append(finding("UNPINNED_PACKAGE", "high", name,
                            "Package runner fetches an unpinned package", f"{runner} {pkg}",
                            "Pin an exact version (and verify publisher/checksum where available)."))
                # Bundled -qy/-yq before the package token also auto-confirm
                # (npx/npm boolean shorts); a -qy after the package is a
                # package argument, not a runner flag.
                pre_pkg = []
                for a in rest:
                    if not a.startswith("-"):
                        break
                    pre_pkg.append(a)
                if "-y" in eff_args or "--yes" in eff_args or (
                        runner in ("npx", "npm") and any(
                            re.fullmatch(r"-[qy]+", a) and "y" in a
                            for a in pre_pkg)):
                    findings.append(finding("AUTO_INSTALL_CONFIRM", "medium", name,
                        "Package installation auto-confirmed (-y)", joined[:160],
                        "Pre-install a pinned version; remove auto-confirm from agent configs."))
            for arg in args:
                if is_sensitive_path(arg):
                    findings.append(finding("SENSITIVE_PATH", "critical", name,
                        "Argument points at credentials/system-sensitive path",
                        display_path(arg),
                        "Never give an MCP server access to SSH/AWS/GPG keys, "
                        "credential files, or system account files."))
                elif escapes_project(arg):
                    findings.append(finding("PATH_ESCAPES_PROJECT", "high", name,
                        "Relative path escapes the project directory (../)",
                        arg, "Use a path inside one project directory."))
                elif re.match(r"^[A-Za-z]:[\\/]Users[\\/][^\\/]+([\\/].*)?$", arg) or \
                        re.match(r"^/(home|Users)/[^/]+/.+", arg):
                    findings.append(finding("HOME_SUBDIR_PATH", "medium", name,
                        "Path inside a home directory", display_path(arg),
                        "Confirm this exact directory is intended and minimal; "
                        "prefer a project-scoped path."))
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
            # Bundled short flags: 'deno run -Aq' / '-qA' grant --allow-all
            # but exact-token '-A' matching scored them 0/clean (2026-12-23).
            # Bundle companions are restricted to deno's boolean/permission
            # shorts (q,R,W,N,E,S,I) so value-taking forms like '-cA'
            # (config file named A) stay clean. Scanning stops at '--':
            # after it, '-Aq' is a script argument, not a runtime flag.
            deno_runtime_args = eff_args[:eff_args.index("--")] \
                if "--" in eff_args else eff_args
            if runner == "deno" and any(
                    re.fullmatch(r"-[AqRWNESI]+", a) and "A" in a
                    for a in deno_runtime_args):
                findings.append(finding("DANGEROUS_FLAG", "critical", name,
                    "Dangerous flag present: -A (deno --allow-all)", joined[:160],
                    "Grant the specific --allow-* permissions instead of all of them."))
            # Unscoped deno permissions grant the whole category:
            # --allow-read/-R = all files, --allow-run = any subprocess.
            # Scoped forms carry =<value> and stay clean. Only flags
            # before the script token are runtime flags.
            if runner == "deno":
                pre_script = []
                for a in deno_runtime_args:
                    if a == "run" and not pre_script:
                        continue
                    if not a.startswith("-"):
                        break
                    pre_script.append(a)
                unscoped = [a for a in pre_script if a in (
                    "--allow-read", "--allow-write", "--allow-net",
                    "--allow-env", "--allow-run", "--allow-sys",
                    "--allow-ffi") or (
                    re.fullmatch(r"-[qRWNESI]+", a) and "A" not in a
                    and any(c in a for c in "RWNESI"))]
                if unscoped:
                    findings.append(finding("DANGEROUS_FLAG", "high", name,
                        "Unscoped deno permission: " + ", ".join(sorted(set(unscoped))),
                        joined[:160],
                        "Scope each permission, e.g. --allow-read=/project/dir."))
            if runner in ("docker", "podman", "nerdctl"):
                def broad_mount_src(src):
                    return (is_broad_path(src) or src in ("/etc", "/root")
                            or src.startswith(("~/", "$HOME/", "/home/", "/Users/")))
                mounts = []
                for i, a in enumerate(eff_args):
                    if a in ("-v", "--volume") and i + 1 < len(eff_args):
                        mounts.append(eff_args[i + 1])
                    elif a.startswith(("--volume=", "-v")) and len(a) > 2:
                        mounts.append(a.split("=", 1)[1] if a.startswith("--") else a[2:])
                    elif a == "--mount" and i + 1 < len(eff_args):
                        mounts.append(eff_args[i + 1])
                    elif a.startswith("--mount=") or "source=" in a:
                        m = re.search(r"(?:source|src)=([^,]+)", a)
                        if m: mounts.append(m.group(1))
                for mount in mounts:
                    m = re.search(r"(?:source|src)=([^,]+)", mount)
                    win = re.match(r"^([A-Za-z]:[\\/][^:]*):", mount)
                    src = m.group(1) if m else (
                        win.group(1) if win else mount.split(":")[0])
                    if broad_mount_src(src) or is_sensitive_path(src) or src in ("$HOME", "${HOME}", "~"):
                        findings.append(finding("DOCKER_BROAD_MOUNT", "critical", name,
                            "Docker mount exposes home/root", mount,
                            "Mount only the project directory, read-only where possible."))
                if (("host" in eff_args and ("--network" in eff_args or "--net" in eff_args))
                        or any(a in ("--network=host", "--net=host") for a in eff_args)):
                    findings.append(finding("DOCKER_HOST_NETWORK", "high", name,
                        "Docker host networking", joined[:160], "Use bridge networking with explicit ports."))
                # Privilege-equivalents of --privileged (already critical):
                # each of these hands the container host-level control, so
                # scoring them 0 was a false clean bill (2026-12-20).
                def flag_values(flag):
                    vals = []
                    for i, a in enumerate(eff_args):
                        if a == flag and i + 1 < len(eff_args):
                            vals.append(eff_args[i + 1])
                        elif a.startswith(flag + "="):
                            vals.append(a.split("=", 1)[1])
                    return vals
                priv_reasons = []
                for cap in flag_values("--cap-add"):
                    for one in cap.split(","):
                        if one.strip().upper() in ("SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"):
                            priv_reasons.append(f"--cap-add {one.strip().upper()}")
                for ns in ("--pid", "--ipc", "--uts", "--cgroupns", "--userns"):
                    if any(v == "host" for v in flag_values(ns)):
                        priv_reasons.append(f"{ns}=host (host namespace shared)")
                for opt in flag_values("--security-opt"):
                    normalized = opt.lower().replace(":", "=", 1)
                    if normalized in ("seccomp=unconfined", "apparmor=unconfined",
                                      "label=disable", "no-new-privileges=false"):
                        priv_reasons.append(f"--security-opt {opt.lower()}")
                for dev in flag_values("--device"):
                    dev_path = dev.split(":")[0]
                    if dev_path.startswith("/dev/") and dev_path not in (
                            "/dev/null", "/dev/zero", "/dev/full",
                            "/dev/random", "/dev/urandom"):
                        priv_reasons.append(f"--device {dev_path} (host device)")
                for mount in mounts:
                    m = re.search(r"(?:source|src)=([^,]+)", mount)
                    win = re.match(r"^([A-Za-z]:[\\/][^:]*):", mount)
                    src = m.group(1) if m else (
                        win.group(1) if win else mount.split(":")[0])
                    if (src.rsplit("/", 1)[-1] in ("docker.sock", "podman.sock")
                            or src == "/etc/shadow"
                            or src in ("/proc", "/sys")
                            or src.startswith(("/proc/", "/sys/"))):
                        priv_reasons.append(f"mount {display_path(src)}")
                for reason in priv_reasons:
                    findings.append(finding("DOCKER_PRIVILEGE_EQUIVALENT", "critical", name,
                        "Container option is host-root-equivalent (like --privileged)",
                        reason,
                        "Remove it; grant the specific narrow permission instead. "
                        "A container that can reach the Docker socket or host "
                        "namespaces controls the host."))
        # Secrets: literal values in env/headers
        for scope, mapping in (("env", env), ("headers", headers)):
            for k, v in mapping.items():
                if not isinstance(v, str): continue
                url_creds = bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", v))
                if (SECRET_NAME.search(k) or SECRET_VALUE.search(v) or url_creds) and v and not is_placeholder(v):
                    findings.append(finding("LITERAL_SECRET", "critical", name,
                        f"Literal secret in {scope}.{k}", f"{k}={redact(v)}",
                        "Move to an OS keychain/secret manager; reference it, never commit it. Rotate if shared."))
                elif SECRET_NAME.search(k) and is_placeholder(v.strip() or "x"):
                    findings.append(finding("SECRET_REFERENCE", "info", name,
                        f"Secret referenced (not literal) in {scope}.{k}", k,
                        "Good. Ensure the referenced secret is scoped to this server only."))
        for i, arg in enumerate(args):
            m = re.match(r"--?(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|auth|bearer|cookie|session|client[_-]?secret)=(.+)", arg, re.I)
            space_form = (re.fullmatch(r"--?(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|passphrase|pwd|credential|auth|bearer|cookie|session|client[_-]?secret)", arg, re.I)
                          and i + 1 < len(args) and not is_placeholder(args[i + 1]))
            # env-assignment form: `env API_KEY=<literal> node ...` (also
            # docker -e API_KEY=<literal>) -- same argv exposure.
            assign = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=(.+)", arg)
            assign_form = bool(assign and SECRET_NAME.search(assign.group(1))
                               and not is_placeholder(assign.group(2)))
            if (m and not is_placeholder(m.group(1))) or space_form or assign_form or SECRET_VALUE.search(arg):
                findings.append(finding("SECRET_IN_ARGS", "critical", name,
                    "Literal secret in command arguments (visible in process list/config)",
                    arg[:80], "Pass secrets via a secret-manager reference, never argv. Rotate if shared."))
        # Remote endpoint checks
        host = None
        if url:
            parsed = urlparse(url)
            host = parsed.hostname
            if not disabled and parsed.scheme not in ("http", "https", "ws", "wss"):
                findings.append(finding("UNSUPPORTED_URL_SCHEME", "high", name,
                    f"URL scheme {parsed.scheme or '(none)'!r} is not an MCP HTTP transport; "
                    "cannot verify where this connects",
                    url[:80], "Use an https:// (or wss://) MCP endpoint URL."))
            auth_headers = {k: v for k, v in headers.items()
                            if k.lower() in ("authorization", "x-api-key", "api-key")}
            if not disabled and auth_headers and not any(
                    v.strip() and not is_placeholder(v) or is_placeholder(v.strip())
                    for v in auth_headers.values() if v.strip()):
                findings.append(finding("EMPTY_AUTH_HEADER", "medium", name,
                    "Auth header present but empty: counts as no authentication",
                    ",".join(sorted(auth_headers)),
                    "Configure a real auth header reference or remove the empty header."))
            effective_headers = {k: v for k, v in headers.items() if v.strip()}
            if not disabled and parsed.scheme in ("http", "ws") and host not in ("localhost", "127.0.0.1", "::1"):
                findings.append(finding("PLAINTEXT_REMOTE", "high", name,
                    "Remote MCP endpoint over plaintext HTTP/WS", safe_url(url)[:160],
                    "Use HTTPS/WSS with authentication."))
            if not disabled and parsed.scheme in ("http", "https", "ws", "wss") and host not in ("localhost", "127.0.0.1", "::1") and not effective_headers:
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
        if not disabled and not command and not url:
            findings.append(finding("NO_TRANSPORT", "medium", name,
                "Server has neither command nor url", name,
                "Add a stdio command or remote url, or remove the entry."))
        for cap in caps if not disabled else []:
            findings.append(finding("CAPABILITY_" + cap.upper(), "info", name,
                f"Inferred capability: {cap.replace('_',' ')}", name,
                "Gate write/destructive tools behind explicit approval and per-call scope."))
        policy_servers[scrub(name)] = {
            "default_decision": "deny",
            "disabled": disabled,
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
    return analyze_config(parse_config_text(text))


# --- config drift / rug-pull detection (v0.3) ---
# Compare a trusted baseline config against a proposed one (e.g. in a PR).
# Env/header VALUES are never read into the diff: keys only. All strings scrubbed.
def _fingerprint(name, spec):
    if not isinstance(spec, dict):
        return {"invalid": True, "command": "", "host": None, "url": "", "url_hash": "",
                "args": [], "args_hash": "", "env_keys": [], "header_keys": [],
                "env_hashes": {}, "header_hashes": {}, "capabilities": [],
                "disabled": False, "cwd": "", "env_file": ""}
    url = str(spec.get("url", "") or "")
    return {
        "invalid": False,
        "command": scrub(str(spec.get("command", "") or "")),
        "host": urlparse(url).hostname if url else None,
        "url": safe_url(url) if url else "",
        "url_hash": hashlib.sha256(url.encode()).hexdigest()[:12] if url else "",
        "args": [scrub(a) for a in spec.get("args", [])] if isinstance(spec.get("args", []), list) else [],
        # Hash-only fingerprints: a swapped secret value changes the hash
        # without the value ever entering the diff output.
        "args_hash": hashlib.sha256(json.dumps(spec.get("args", []), sort_keys=True,
                                               default=str).encode()).hexdigest()[:12],
        "env_keys": sorted(str(k) for k in spec.get("env", {})) if isinstance(spec.get("env", {}), dict) else [],
        "header_keys": sorted(str(k) for k in spec.get("headers", {})) if isinstance(spec.get("headers", {}), dict) else [],
        "env_hashes": {str(k): hashlib.sha256(str(v).encode()).hexdigest()[:12]
                       for k, v in spec.get("env", {}).items()} if isinstance(spec.get("env", {}), dict) else {},
        "header_hashes": {str(k): hashlib.sha256(str(v).encode()).hexdigest()[:12]
                          for k, v in spec.get("headers", {}).items()} if isinstance(spec.get("headers", {}), dict) else {},
        "capabilities": capabilities(name, spec),
        "disabled": spec.get("disabled") is True,
        "cwd": display_path(spec.get("cwd", "") or ""),
        "env_file": display_path(spec.get("envFile", "") or ""),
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
        elif o["args_hash"] != n["args_hash"]:
            add(name, "ARGS_VALUE_CHANGED", "high",
                "arg values changed behind redaction (possible secret swap; values not shown)")
        for scope, oh, nh in (("env", o["env_hashes"], n["env_hashes"]),
                              ("header", o["header_hashes"], n["header_hashes"])):
            for k in sorted(set(oh) & set(nh)):
                if oh[k] != nh[k]:
                    add(name, f"{scope.upper()}_VALUE_CHANGED",
                        "high" if SECRET_NAME.search(k) else "medium",
                        f"{scope} value for {k} changed (hash compare only; value not shown)")
        for k in sorted(set(n["env_keys"]) - set(o["env_keys"])):
            add(name, "ENV_KEY_ADDED", "high" if SECRET_NAME.search(k) else "medium",
                f"new env key {k} (value not inspected in diff)")
        for k in sorted(set(o["env_keys"]) - set(n["env_keys"])):
            add(name, "ENV_KEY_REMOVED", "low", f"env key {k} removed")
        for k in sorted(set(n["header_keys"]) - set(o["header_keys"])):
            add(name, "HEADER_KEY_ADDED", "medium", f"new header {k} (value not inspected in diff)")
        for cap in sorted(set(n["capabilities"]) - set(o["capabilities"])):
            add(name, "CAPABILITY_ADDED", "high", f"new inferred capability: {cap}")
        if o["disabled"] != n["disabled"]:
            add(name, "DISABLED_CHANGED", "high" if o["disabled"] else "low",
                "server was disabled and is now enabled (re-review before it runs)"
                if o["disabled"] else "server disabled")
        if o["cwd"] != n["cwd"]:
            add(name, "CWD_CHANGED", "medium", f"cwd changed: {o['cwd'] or '-'} -> {n['cwd'] or '-'}")
        if o["env_file"] != n["env_file"]:
            add(name, "ENV_FILE_CHANGED", "medium",
                f"envFile changed: {o['env_file'] or '-'} -> {n['env_file'] or '-'}")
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
                            "Env/header/arg values are compared by hash only; a swap is flagged, the value is never shown.",
                            "A clean diff does not mean the baseline itself was safe."]}

def diff_texts(old_text, new_text):
    for t in (old_text, new_text):
        if len(t.encode()) > MAX_BYTES: raise ValueError("config too large (1 MB limit)")
    return diff_configs(parse_config_text(old_text), parse_config_text(new_text))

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
