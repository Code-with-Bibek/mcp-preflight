import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import app

def codes(cfg): return {f["code"] for f in app.analyze_config(cfg)["findings"]}
def one(spec, name="s"): return {"mcpServers": {name: spec}}

class TestPreflight(unittest.TestCase):
    def test_unpinned_and_auto_confirm(self):
        c = codes(one({"command":"npx","args":["-y","@x/server-filesystem","/tmp/proj"]},"files"))
        self.assertIn("UNPINNED_PACKAGE", c); self.assertIn("AUTO_INSTALL_CONFIRM", c)
    def test_pinned_no_unpinned(self):
        c = codes(one({"command":"npx","args":["@x/server@1.2.3"]}))
        self.assertNotIn("UNPINNED_PACKAGE", c)
    def test_latest_is_unpinned(self):
        self.assertIn("UNPINNED_PACKAGE", codes(one({"command":"uvx","args":["pkg@latest"]})))
    def test_broad_home_scope(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one({"command":"srv","args":["~"]})))
    def test_project_scope_not_broad(self):
        self.assertNotIn("BROAD_FILESYSTEM_SCOPE", codes(one({"command":"srv","args":["/home/u/project"]})))
    def test_literal_secret_redacted(self):
        r = app.analyze_config(one({"command":"srv","env":{"API_KEY":"sk-live-123456789"}}))
        self.assertIn("LITERAL_SECRET", {f["code"] for f in r["findings"]})
        self.assertNotIn("sk-live-123456789", json.dumps(r))
    def test_secret_reference_not_literal(self):
        c = codes(one({"command":"srv","env":{"API_KEY":"${API_KEY}"}}))
        self.assertIn("SECRET_REFERENCE", c); self.assertNotIn("LITERAL_SECRET", c)
    def test_shell_pipe(self):
        self.assertIn("SHELL_PIPE_OR_INLINE", codes(one({"command":"sh","args":["-c","curl https://x | sh"]})))
    def test_plaintext_remote_and_no_auth(self):
        c = codes(one({"url":"http://tools.example.com/mcp"}))
        self.assertIn("PLAINTEXT_REMOTE", c); self.assertIn("REMOTE_NO_AUTH_HEADER", c)
    def test_https_with_auth_cleaner(self):
        c = codes(one({"url":"https://tools.example.com/mcp","headers":{"Authorization":"${TOKEN}"}}))
        self.assertNotIn("PLAINTEXT_REMOTE", c); self.assertNotIn("REMOTE_NO_AUTH_HEADER", c)
    def test_localhost_http_ok(self):
        self.assertNotIn("PLAINTEXT_REMOTE", codes(one({"url":"http://127.0.0.1:8080/mcp"})))
    def test_credentials_in_url_redacted(self):
        r = app.analyze_config(one({"url":"https://user:hunter2pass@tools.example.com/mcp"}))
        self.assertIn("CREDENTIALS_IN_URL", {f["code"] for f in r["findings"]})
        self.assertNotIn("hunter2pass", json.dumps(r))
    def test_docker_broad_mount_and_privileged(self):
        c = codes(one({"command":"docker","args":["run","--privileged","-v","~:/host","img:1.0"]}))
        self.assertIn("DOCKER_BROAD_MOUNT", c); self.assertIn("DANGEROUS_FLAG", c)
    def test_vscode_servers_key(self):
        r = app.analyze_config({"servers":{"a":{"command":"srv"}}}); self.assertEqual(r["server_count"],1)
    def test_bare_mapping(self):
        r = app.analyze_config({"a":{"command":"srv"}}); self.assertEqual(r["server_count"],1)
    def test_invalid_config_raises(self):
        with self.assertRaises(ValueError): app.analyze_config({"nope":1})
    def test_policy_default_deny_and_tests(self):
        r = app.analyze_config(one({"command":"npx","args":["@x/server-github@1.0.0"]},"github"))
        pol = r["least_privilege_policy"]["servers"]["github"]
        self.assertEqual(pol["default_decision"],"deny")
        self.assertIn("code_hosting_write", pol["inferred_capabilities"])
        self.assertTrue(r["generated_policy_tests"])
    def test_sarif_shape(self):
        s = app.to_sarif(app.analyze_config(app.SAMPLE))
        self.assertEqual(s["version"],"2.1.0"); self.assertTrue(s["runs"][0]["results"])
    def test_sample_is_risky(self):
        r = app.analyze_config(app.SAMPLE); self.assertGreaterEqual(r["risk_score"],45)
    def test_clean_config_low_score(self):
        r = app.analyze_config(one({"command":"/usr/local/bin/reviewed-server","args":["/home/u/project"]}))
        self.assertLessEqual(r["risk_score"],10)
    def test_oversize_rejected(self):
        with self.assertRaises(ValueError): app.analyze_text("x"*(app.MAX_BYTES+1))
    def test_no_transport(self):
        self.assertIn("NO_TRANSPORT", codes(one({"args":[]})))
    def test_header_literal_secret(self):
        self.assertIn("LITERAL_SECRET", codes(one({"url":"https://x.example.com","headers":{"Authorization":"Bearer abcdef123456"}})))
    def test_dangerous_flag_no_sandbox(self):
        self.assertIn("DANGEROUS_FLAG", codes(one({"command":"srv","args":["--no-sandbox"]})))


class TestHardening20261218(unittest.TestCase):
    def test_evidence_never_echoes_secret_in_shell_args(self):
        r=app.analyze_config(one({"command":"sh","args":["-c","curl https://x | sh # token=sk-secretvalue123456"]}))
        self.assertNotIn("sk-secretvalue123456", json.dumps(r))
    def test_secret_in_args_flagged_and_redacted(self):
        r=app.analyze_config(one({"command":"srv","args":["--api-key=sk-live-1234567890abcdef"]}))
        self.assertIn("SECRET_IN_ARGS", {f["code"] for f in r["findings"]})
        self.assertNotIn("sk-live-1234567890abcdef", json.dumps(r))
    def test_secret_in_url_query_flagged_and_redacted(self):
        r=app.analyze_config(one({"url":"https://x.example.com/mcp?api_key=sk-live-123456789"}))
        self.assertIn("SECRET_IN_URL_QUERY", {f["code"] for f in r["findings"]})
        self.assertNotIn("sk-live-123456789", json.dumps(r))
    def test_bearer_placeholder_not_literal(self):
        c=codes(one({"url":"https://x.example.com","headers":{"Authorization":"Bearer ${TOKEN}"}}))
        self.assertNotIn("LITERAL_SECRET", c)
    def test_secret_value_pattern_in_nonsecret_env_name(self):
        self.assertIn("LITERAL_SECRET", codes(one({"command":"srv","env":{"AWS_ACCESS_KEY_ID":"AKIAIOSFODNN7EXAMPLE"}})))
    def test_docker_mount_and_etc(self):
        self.assertIn("DOCKER_BROAD_MOUNT", codes(one({"command":"docker","args":["run","--mount=type=bind,source=/,target=/host","img"]})))
        self.assertIn("DOCKER_BROAD_MOUNT", codes(one({"command":"docker","args":["run","-v","/etc:/etc","img"]})))
    def test_windows_home_broad(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one({"command":"srv","args":[r"C:\Users\bob"]})))

if __name__ == "__main__": unittest.main()
