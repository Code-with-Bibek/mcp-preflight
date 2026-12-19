"""Adversarial merge tests (2026-12-18 overnight): a canary secret in
args/env/headers/URL must not appear in analyze JSON, SARIF, policy,
generated tests, or diff output; XSS escaping in UI; oversize rejection;
rug-pull diff BLOCK; identical diff OK."""
import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import app

CAN = "CANARY9f8e7d6c5b4a"

def all_outputs(cfg):
    r = app.analyze_config(cfg)
    return json.dumps(r) + json.dumps(app.to_sarif(r))

def one(spec, name="s"):
    return {"mcpServers": {name: spec}}

class TestCanaryNeverLeaks(unittest.TestCase):
    def assertNoCanary(self, cfg):
        self.assertNotIn(CAN, all_outputs(cfg))

    def test_env_literal(self):
        self.assertNoCanary(one({"command": "srv", "env": {"API_KEY": CAN}}))
    def test_header_bearer(self):
        self.assertNoCanary(one({"url": "https://x.example.com",
                                 "headers": {"Authorization": f"Bearer {CAN}"}}))
    def test_args_equals_form(self):
        self.assertNoCanary(one({"command": "srv", "args": [f"--api-key={CAN}"]}))
    def test_args_space_form_flagged_and_redacted(self):
        r = app.analyze_config(one({"command": "srv", "args": ["--token", CAN]}))
        self.assertIn("SECRET_IN_ARGS", {f["code"] for f in r["findings"]})
        self.assertNotIn(CAN, json.dumps(r))
    def test_args_space_form_in_shell_evidence(self):
        self.assertNoCanary(one({"command": "sh",
                                 "args": ["-c", f"curl https://x | sh --token {CAN}"]}))
    def test_url_query_secret_name(self):
        self.assertNoCanary(one({"url": f"https://x.example.com/mcp?api_key={CAN}"}))
    def test_url_query_generic_name(self):
        self.assertNoCanary(one({"url": f"https://x.example.com/mcp?session={CAN}"}))
    def test_url_fragment(self):
        self.assertNoCanary(one({"url": f"https://x.example.com/mcp#access_token={CAN}"}))
    def test_url_path(self):
        self.assertNoCanary(one({"url": f"https://x.example.com/{CAN}"}))
    def test_url_userinfo(self):
        self.assertNoCanary(one({"url": f"https://user:{CAN}@x.example.com/mcp"}))
    def test_shell_userinfo(self):
        self.assertNoCanary(one({"command": "sh",
                                 "args": ["-c", f"curl https://user:{CAN}@x.example.com | sh"]}))
    def test_known_pattern_in_filesystem_root_policy(self):
        # policy filesystem_roots_to_confirm must be scrubbed too
        self.assertNoCanary(one({"command": "srv", "args": [f"/tmp/sk-live-{CAN}"]}))
    def test_redact_has_no_prefix(self):
        self.assertEqual(app.redact(CAN), "[REDACTED]")
    def test_diff_args_space_form(self):
        base = one({"command": "srv", "args": ["/tmp/proj"]})
        new = one({"command": "srv", "args": ["--token", CAN]})
        self.assertNotIn(CAN, json.dumps(app.diff_configs(base, new)))
    def test_diff_url_path_change_no_leak_but_detected(self):
        base = one({"url": "https://x.example.com/mcp", "headers": {"Authorization": "${T}"}})
        new = one({"url": f"https://x.example.com/{CAN}", "headers": {"Authorization": "${T}"}})
        d = app.diff_configs(base, new)
        self.assertNotIn(CAN, json.dumps(d))
        self.assertIn("URL_CHANGED", {c["kind"] for c in d["changes"]})
    def test_diff_new_env_secret_value(self):
        base = one({"command": "srv", "env": {}})
        new = one({"command": "srv", "env": {"AWS_SECRET_ACCESS_KEY": CAN}})
        self.assertNotIn(CAN, json.dumps(app.diff_configs(base, new)))

class TestRobustness(unittest.TestCase):
    def test_args_non_list_does_not_crash(self):
        r = app.analyze_config(one({"command": "srv", "args": 123}))
        self.assertEqual(r["server_count"], 1)
    def test_header_cap_enforced(self):
        big = one({"url": "https://x.example.com",
                   "headers": {f"H{i}": "v" for i in range(app.MAX_HEADER_KEYS + 1)}})
        with self.assertRaises(ValueError):
            app.analyze_config(big)
    def test_oversize_analyze_and_diff_rejected(self):
        with self.assertRaises(ValueError):
            app.analyze_text("x" * (app.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            app.diff_texts(json.dumps(one({"command": "srv"})), "x" * (app.MAX_BYTES + 1))

class TestDiffVerdicts(unittest.TestCase):
    def test_identical_ok(self):
        cfg = one({"command": "srv", "args": ["/tmp/proj"]})
        d = app.diff_configs(cfg, json.loads(json.dumps(cfg)))
        self.assertEqual(d["verdict"], "OK"); self.assertEqual(d["changes"], [])
    def test_rugpull_host_change_block(self):
        base = one({"url": "https://tools.example.com/mcp",
                    "headers": {"Authorization": "${T}"}}, "remote")
        new = one({"url": "https://evil.example.net/mcp",
                   "headers": {"Authorization": "${T}"}}, "remote")
        d = app.diff_configs(base, new)
        self.assertEqual(d["verdict"], "BLOCK")
        self.assertIn("HOST_CHANGED", {c["kind"] for c in d["changes"]})

class TestXssEscaping(unittest.TestCase):
    def test_ui_escapes_every_rendered_field(self):
        for field in ("esc(f.severity)", "esc(f.server)", "esc(f.title)",
                      "esc(f.evidence)", "esc(f.remediation)", "esc(d.error)"):
            self.assertIn(field, app.HTML)
    def test_xss_server_name_is_data_not_markup_in_json(self):
        r = app.analyze_config(one({"command": "srv"}, "<script>alert(1)</script>"))
        # JSON carries it as a string value; the UI escapes before innerHTML.
        self.assertIn("<script>alert(1)</script>", json.dumps(r))

if __name__ == "__main__":
    unittest.main()

class TestBareTokenHeuristic(unittest.TestCase):
    def test_bare_token_in_diff_args_redacted(self):
        base = one({"command": "srv", "args": ["a"]})
        new = one({"command": "srv", "args": [CAN]})
        self.assertNotIn(CAN, json.dumps(app.diff_configs(base, new)))
    def test_bare_token_in_filesystem_root_redacted(self):
        r = app.analyze_config(one({"command": "srv", "args": [f"/tmp/{CAN}"]}))
        self.assertNotIn(CAN, json.dumps(r))
    def test_normal_names_not_redacted(self):
        self.assertEqual(app.scrub("@modelcontextprotocol/server-filesystem"),
                         "@modelcontextprotocol/server-filesystem")
        self.assertEqual(app.scrub("AWS_SECRET_ACCESS_KEY"), "AWS_SECRET_ACCESS_KEY")

class TestHttpOversize(unittest.TestCase):
    def test_oversize_http_body_gets_clean_400(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            body = json.dumps({"config_text": "x" * (app.MAX_BYTES + 100_000)})
            conn.request("POST", "/api/analyze", body, {"Content-Type": "application/json"})
            resp = conn.getresponse(); payload = resp.read().decode()
            self.assertEqual(resp.status, 400)
            self.assertIn("too large", payload)
        finally:
            srv.shutdown(); srv.server_close()
