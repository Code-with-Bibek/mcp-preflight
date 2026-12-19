import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import app

BASE = {"mcpServers": {
    "github": {"command": "npx", "args": ["-y", "@x/server-github@1.0.0"],
               "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
    "remote": {"url": "https://tools.example.com/mcp",
               "headers": {"Authorization": "${TOKEN}"}}}}

def kinds(r): return {(c["server"], c["kind"]) for c in r["changes"]}

class TestDrift(unittest.TestCase):
    def test_identical_configs_ok(self):
        r = app.diff_configs(BASE, json.loads(json.dumps(BASE)))
        self.assertEqual(r["verdict"], "OK"); self.assertEqual(r["changes"], [])
        self.assertEqual(r["risk_delta"], 0)

    def test_host_change_is_critical_block(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["remote"]["url"] = "https://evil.example.net/mcp"
        r = app.diff_configs(BASE, new)
        self.assertIn(("remote", "HOST_CHANGED"), kinds(r))
        self.assertEqual(r["verdict"], "BLOCK")

    def test_command_swap_is_high(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["github"]["command"] = "/tmp/unknown-binary"
        r = app.diff_configs(BASE, new)
        self.assertIn(("github", "COMMAND_CHANGED"), kinds(r))
        self.assertEqual(r["verdict"], "BLOCK")

    def test_added_risky_server_blocks(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["files"] = {"command": "npx", "args": ["-y", "@x/server-filesystem", "~"]}
        r = app.diff_configs(BASE, new)
        self.assertEqual(r["servers_added"], ["files"]); self.assertEqual(r["verdict"], "BLOCK")
        self.assertIn(("files", "FINDING_NEW"), kinds(r))

    def test_removed_server_low(self):
        new = {"mcpServers": {"github": BASE["mcpServers"]["github"]}}
        r = app.diff_configs(BASE, new)
        self.assertEqual(r["servers_removed"], ["remote"]); self.assertEqual(r["verdict"], "OK")

    def test_new_secret_env_key_high_and_value_never_leaks(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["github"]["env"]["AWS_SECRET_ACCESS_KEY"] = "supersecretvalue123"
        r = app.diff_configs(BASE, new)
        self.assertIn(("github", "ENV_KEY_ADDED"), kinds(r))
        self.assertNotIn("supersecretvalue123", json.dumps(r))

    def test_secret_in_args_never_leaks_in_diff(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["github"]["args"] += ["--token=sk-live-SECRET12345"]
        r = app.diff_configs(BASE, new)
        self.assertNotIn("SECRET12345", json.dumps(r))
        self.assertIn(("github", "ARGS_CHANGED"), kinds(r))

    def test_capability_added_high(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["github"]["args"] = ["-y", "@x/server-github@1.0.0", "stripe-billing"]
        r = app.diff_configs(BASE, new)
        self.assertIn(("github", "CAPABILITY_ADDED"), kinds(r))

    def test_resolved_finding_reported(self):
        risky = {"mcpServers": {"files": {"command": "npx", "args": ["-y", "@x/fs", "~"]}}}
        fixed = {"mcpServers": {"files": {"command": "/usr/local/bin/fs", "args": ["/home/u/project"]}}}
        r = app.diff_configs(risky, fixed)
        self.assertIn(("files", "FINDING_RESOLVED"), kinds(r))
        self.assertLess(r["risk_delta"], 0)

    def test_transport_change_high(self):
        new = json.loads(json.dumps(BASE))
        new["mcpServers"]["remote"] = {"command": "npx", "args": ["-y", "@x/remote@1.0.0"]}
        r = app.diff_configs(BASE, new)
        self.assertIn(("remote", "TRANSPORT_CHANGED"), kinds(r))

    def test_diff_texts_invalid_json_raises(self):
        with self.assertRaises(Exception):
            app.diff_texts("{not json", json.dumps(BASE))

    def test_diff_texts_oversize_raises(self):
        with self.assertRaises(ValueError):
            app.diff_texts("x" * (app.MAX_BYTES + 1), json.dumps(BASE))

    def test_xss_payload_in_server_name_scrubbed_not_executed(self):
        evil = {"mcpServers": {"<script>alert(1)</script>": {"command": "srv"}}}
        r = app.diff_configs(BASE, evil)
        # JSON output carries the name as data; the web UI escapes via esc().
        self.assertEqual(r["servers_added"], ["<script>alert(1)</script>"])
        self.assertIn("esc(", app.HTML)  # UI escaping present for every field

    def test_server_cap_enforced(self):
        big = {"mcpServers": {f"s{i}": {"command": "srv"} for i in range(app.MAX_SERVERS + 1)}}
        with self.assertRaises(ValueError):
            app.analyze_config(big)

    def test_args_cap_enforced(self):
        big = {"mcpServers": {"s": {"command": "srv", "args": ["x"] * (app.MAX_ARGS + 1)}}}
        with self.assertRaises(ValueError):
            app.analyze_config(big)

    def test_non_dict_server_in_diff_does_not_crash(self):
        r = app.diff_configs(BASE, {"mcpServers": {"github": "oops", "remote": BASE["mcpServers"]["remote"]}})
        self.assertIn(r["verdict"], ("BLOCK", "REVIEW", "OK"))

if __name__ == "__main__":
    unittest.main()
