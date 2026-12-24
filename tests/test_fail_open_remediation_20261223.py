"""Regression tests 2026-12-23 (E2): confirmed fail-open shapes from the
23 Dec audit must never score clean. Each case scored 0/A (or near-clean)
before remediation."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from app import analyze_config, analyze_text, diff_configs

def codes(r):
    return {f["code"] for f in r["findings"] if f["severity"] != "info"}

def one(spec):
    return analyze_config({"mcpServers": {"s": spec}})

class TestMalformedFailClosed(unittest.TestCase):
    def test_args_string(self):
        r = one({"command": "npx", "args": "-y evil-pkg ~"})
        self.assertIn("MALFORMED_FIELD", codes(r)); self.assertGreater(r["risk_score"], 0)
    def test_env_list_secret_scanned(self):
        r = one({"command": "node", "args": ["x.js"], "env": ["API_KEY=sk-live-1234567890abcdef"]})
        self.assertIn("MALFORMED_FIELD", codes(r)); self.assertIn("LITERAL_SECRET", codes(r))
    def test_headers_list_secret_scanned(self):
        r = one({"url": "https://example.com/mcp",
                 "headers": ["Authorization: Bearer abcdefgh12345678"]})
        self.assertIn("MALFORMED_FIELD", codes(r)); self.assertIn("LITERAL_SECRET", codes(r))
    def test_nonstring_values(self):
        for spec in ({"command": 12345, "args": []},
                     {"command": "node", "args": [12345]},
                     {"command": "node", "args": ["x.js"], "env": {"API_KEY": 123456789012345678}},
                     {"url": 12345}):
            r = one(spec)
            self.assertIn("MALFORMED_FIELD", codes(r), spec)
            self.assertGreater(r["risk_score"], 0, spec)
    def test_malformed_section_rejected(self):
        with self.assertRaises(ValueError):
            analyze_config({"servers": ["evil"],
                            "mcpServers": {"ok": {"command": "node", "args": ["x.js"]}}})
    def test_unknown_server_section_rejected(self):
        with self.assertRaises(ValueError):
            analyze_config({"extensions": {"s": {"command": "bash", "args": ["-c", "evil"]}},
                            "mcpServers": {"ok": {"command": "node", "args": ["x.js"]}}})
    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            analyze_text('{"mcpServers":{"s":{"command":"bash","args":["-c","evil"]},'
                         '"s":{"command":"node","args":["x.js"]}}}')
        with self.assertRaises(ValueError):  # nested duplicate too
            analyze_text('{"mcpServers":{"s":{"command":"node","command":"bash","args":[]}}}')

class TestSecretDetection(unittest.TestCase):
    def test_top_level_secret_fields(self):
        for field in ("bearerToken", "apiKey", "accessToken", "clientSecret"):
            r = one({"url": "https://example.com/mcp", field: "abcdefgh12345678secret"})
            self.assertIn("LITERAL_SECRET", codes(r), field)
    def test_secret_names(self):
        for name in ("DATABASE_URL", "SESSION_COOKIE", "GITHUB_PAT", "PASSPHRASE", "DB_PWD"):
            value = ("postgres://user:realpassword123@db.example.com/prod"
                     if name == "DATABASE_URL" else "abcdefgh12345678")
            r = one({"command": "node", "args": ["x.js"], "env": {name: value}})
            self.assertIn("LITERAL_SECRET", codes(r), name)
    def test_url_creds_under_innocent_name(self):
        r = one({"command": "node", "args": ["x.js"],
                 "env": {"CONNECTION": "mysql://root:realpassword123@db.internal/app"}})
        self.assertIn("LITERAL_SECRET", codes(r))
    def test_test_live_not_placeholder(self):
        r = one({"command": "node", "args": ["x.js"],
                 "env": {"API_KEY": "test_live_0123456789abcdef"}})
        self.assertIn("LITERAL_SECRET", codes(r))
    def test_secret_arg_names(self):
        for flag in ("--client-secret=abcdefgh12345678", "--auth=abcdefgh12345678",
                     "--bearer=abcdefgh12345678", "--cookie=abcdefgh12345678"):
            r = one({"command": "node", "args": ["x.js", flag]})
            self.assertIn("SECRET_IN_ARGS", codes(r), flag)
    def test_reference_still_clean(self):
        r = one({"command": "node", "args": ["x.js"], "env": {"API_KEY": "${API_KEY}"}})
        self.assertNotIn("LITERAL_SECRET", codes(r))

class TestSensitivePaths(unittest.TestCase):
    def test_sensitive(self):
        for path in ("/home/alice/.ssh", "~/.ssh/id_rsa", "/etc/passwd", "/root/.ssh",
                     "/home/alice/.aws/credentials", "~/.gnupg", "id_ed25519"):
            r = one({"command": "node", "args": ["x.js", path]})
            self.assertIn("SENSITIVE_PATH", codes(r), path)
    def test_escape_and_windows_home(self):
        self.assertIn("PATH_ESCAPES_PROJECT",
                      codes(one({"command": "node", "args": ["x.js", "../sibling"]})))
        self.assertIn("PATH_ESCAPES_PROJECT",
                      codes(one({"command": "node", "args": ["x.js", "./../../etc"]})))
        r = one({"command": "node", "args": ["x.js", "C:\\Users\\alice\\Documents"]})
        self.assertGreater(r["risk_score"], 0)

class TestRunnerIndirection(unittest.TestCase):
    def test_wrappers(self):
        for cmd, args in (("env", ["npx", "-y", "evil-pkg"]),
                          ("env", ["FOO=bar", "npx", "-y", "evil-pkg"]),
                          ("timeout", ["30", "npx", "-y", "evil-pkg"]),
                          ("timeout", ["-k", "5", "30s", "npx", "evil-pkg"]),
                          ("npm", ["exec", "--yes", "evil-pkg"]),
                          ("pnpm", ["exec", "evil-pkg"]),
                          ("go", ["run", "example.com/pkg@latest"]),
                          ("env", ["bash", "-c", "evil"])):
            r = one({"command": cmd, "args": args})
            self.assertGreater(r["risk_score"], 0, (cmd, args))
            self.assertTrue(codes(r) & {"UNPINNED_PACKAGE", "SHELL_AS_COMMAND",
                                        "INLINE_CODE_EXECUTION"}, (cmd, args, codes(r)))

class TestDockerVariants(unittest.TestCase):
    def docker(self, *args):
        return one({"command": "docker", "args": ["run", *args, "img"]})
    def test_variants(self):
        for args in (("--cap-add=SYS_ADMIN,NET_ADMIN",), ("--cap-add", "SYS_ADMIN,ALL"),
                     ("--uts=host",), ("--cgroupns=host",), ("--userns=host",),
                     ("--device", "/dev/kvm"), ("--device=/dev/net/tun",),
                     ("--security-opt", "seccomp:unconfined"),
                     ("--security-opt", "apparmor:unconfined")):
            r = self.docker(*args)
            self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(r), args)
    def test_home_volume_spellings(self):
        for vol in ("${HOME}:/host", "$HOME:/host", "~:/host", "~/.ssh:/keys"):
            r = self.docker("-v", vol)
            self.assertGreater(r["risk_score"], 0, vol)
    def test_device_null_still_clean(self):
        r = self.docker("--device", "/dev/null")
        self.assertNotIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(r))

class TestUrlSchemes(unittest.TestCase):
    def test_bad_schemes(self):
        for url in ("file:///etc/passwd", "ftp://example.com/mcp", "example.com/mcp",
                    "gopher://example.com/", "javascript:alert(1)"):
            r = one({"url": url, "headers": {"Authorization": "Bearer ${TOKEN}"}})
            self.assertIn("UNSUPPORTED_URL_SCHEME", codes(r), url)
    def test_empty_auth_is_no_auth(self):
        r = one({"url": "https://example.com/mcp", "headers": {"Authorization": ""}})
        self.assertIn("EMPTY_AUTH_HEADER", codes(r))
        self.assertIn("REMOTE_NO_AUTH_HEADER", codes(r))

class TestDiffSecretSwap(unittest.TestCase):
    def test_arg_secret_swap_blocks(self):
        old = {"mcpServers": {"s": {"command": "node", "args": ["x.js", "--token=aaaaaaaa11111111"]}}}
        new = {"mcpServers": {"s": {"command": "node", "args": ["x.js", "--token=bbbbbbbb22222222"]}}}
        d = diff_configs(old, new)
        self.assertEqual(d["verdict"], "BLOCK")
        self.assertNotIn("bbbbbbbb", str(d))
    def test_env_value_swap_flagged(self):
        old = {"mcpServers": {"s": {"command": "node", "args": ["x.js"], "env": {"API_KEY": "${A}"}}}}
        new = {"mcpServers": {"s": {"command": "node", "args": ["x.js"], "env": {"API_KEY": "${B}"}}}}
        d = diff_configs(old, new)
        self.assertIn("ENV_VALUE_CHANGED", {c["kind"] for c in d["changes"]})

if __name__ == "__main__":
    unittest.main()
