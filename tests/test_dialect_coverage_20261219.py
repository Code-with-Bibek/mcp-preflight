"""Dialect coverage + envFile/cwd/disabled (backlog items 1+3, 2026-12-19).

Every case here scored 0 / errored / false-flagged on v0.3.2 before the fix:
servers in other clients' config dialects were silently unscanned, which is
the same false-clean defect class fixed for runner spellings in v0.3.2.
Synthetic author-built cases; no real config was used.
"""
import unittest
import app


def codes(result):
    return [f["code"] for f in result["findings"]]


class DialectTests(unittest.TestCase):
    def test_zed_context_servers_command_object(self):
        r = app.analyze_config({"context_servers": {
            "fs": {"command": {"path": "npx", "args": ["-y", "pkg", "~"]}}}})
        self.assertIn("UNPINNED_PACKAGE", codes(r))
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(r))

    def test_gemini_http_url_plaintext(self):
        r = app.analyze_config({"mcpServers": {
            "r": {"httpUrl": "http://tools.example.com/mcp"}}})
        self.assertIn("PLAINTEXT_REMOTE", codes(r))
        self.assertNotIn("NO_TRANSPORT", codes(r))

    def test_windsurf_server_url_plaintext(self):
        r = app.analyze_config({"mcpServers": {
            "r": {"serverUrl": "http://tools.example.com/mcp"}}})
        self.assertIn("PLAINTEXT_REMOTE", codes(r))

    def test_http_headers_literal_secret(self):
        r = app.analyze_config({"mcpServers": {"r": {
            "url": "https://tools.example.com/mcp",
            "http_headers": {"Authorization": "Bearer abcdefgh12345678"}}}})
        self.assertIn("LITERAL_SECRET", codes(r))
        self.assertNotIn("REMOTE_NO_AUTH_HEADER", codes(r))
        self.assertNotIn("abcdefgh12345678", str(r))

    def test_bearer_token_env_var_is_reference_not_missing_auth(self):
        r = app.analyze_config({"mcpServers": {"r": {
            "url": "https://tools.example.com/mcp",
            "bearer_token_env_var": "MY_TOKEN"}}})
        self.assertNotIn("REMOTE_NO_AUTH_HEADER", codes(r))
        self.assertNotIn("LITERAL_SECRET", codes(r))

    def test_command_as_list(self):
        r = app.analyze_config({"mcpServers": {
            "a": {"command": ["npx", "-y", "pkg"]}}})
        self.assertIn("UNPINNED_PACKAGE", codes(r))

    def test_multiple_sections_merged_not_silently_dropped(self):
        r = app.analyze_config({
            "mcpServers": {"a": {"command": "node", "args": ["s.js"]}},
            "servers": {"b": {"command": "npx", "args": ["-y", "pkg"]}}})
        self.assertEqual(r["server_count"], 2)
        self.assertIn("UNPINNED_PACKAGE", codes(r))

    def test_duplicate_name_across_sections_rejected_loudly(self):
        with self.assertRaises(ValueError):
            app.analyze_config({
                "mcpServers": {"a": {"command": "node"}},
                "servers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}})

    def test_jsonc_comments_and_trailing_commas(self):
        text = ('{ // client config\n "mcpServers": {"a": {"command": "npx",'
                ' /* runner */ "args": ["-y", "pkg",],},},}')
        r = app.analyze_text(text)
        self.assertIn("UNPINNED_PACKAGE", codes(r))

    def test_jsonc_stripper_preserves_comment_like_strings(self):
        text = '{"mcpServers": {"a": {"command": "node", "args": ["https://x.example.com/a//b"]}}}'
        r = app.analyze_text(text)
        self.assertEqual(r["server_count"], 1)

    def test_codex_toml(self):
        text = ('[mcp_servers.a]\ncommand = "npx"\nargs = ["-y", "pkg", "~"]\n'
                '[mcp_servers.r]\nurl = "http://tools.example.com/mcp"\n')
        r = app.analyze_text(text)
        self.assertIn("UNPINNED_PACKAGE", codes(r))
        self.assertIn("PLAINTEXT_REMOTE", codes(r))

    def test_toml_env_table_literal_secret(self):
        text = ('[mcp_servers.a]\ncommand = "node"\nargs = ["s.js"]\n'
                '[mcp_servers.a.env]\nAPI_KEY = "literalvalue123456"\n')
        r = app.analyze_text(text)
        self.assertIn("LITERAL_SECRET", codes(r))
        self.assertNotIn("literalvalue123456", str(r))

    def test_garbage_still_rejected(self):
        with self.assertRaises(ValueError):
            app.analyze_text("not a config at all {{{")


class EnvFileCwdDisabledTests(unittest.TestCase):
    def test_envfile_home_wide_flagged_username_redacted(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "envFile": "/home/alice/.env"}}})
        self.assertIn("ENV_FILE_BROAD_SCOPE", codes(r))
        self.assertNotIn("alice", str(r["findings"]))

    def test_envfile_project_relative_is_info_only(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "envFile": ".env"}}})
        self.assertIn("ENV_FILE_REFERENCE", codes(r))
        self.assertEqual(r["risk_score"], 0)

    def test_cwd_root_flagged(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "cwd": "/"}}})
        self.assertIn("CWD_BROAD_SCOPE", codes(r))

    def test_cwd_project_dir_clean(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "cwd": "/work/project"}}})
        self.assertNotIn("CWD_BROAD_SCOPE", codes(r))

    def test_disabled_server_not_scored_as_live(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "npx", "args": ["-y", "pkg", "~"], "disabled": True}}})
        self.assertIn("SERVER_DISABLED", codes(r))
        self.assertNotIn("UNPINNED_PACKAGE", codes(r))
        self.assertEqual(r["risk_score"], 0)

    def test_enabled_false_same_as_disabled(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "npx", "args": ["-y", "pkg"], "enabled": False}}})
        self.assertIn("SERVER_DISABLED", codes(r))
        self.assertEqual(r["risk_score"], 0)

    def test_disabled_literal_secret_still_flagged(self):
        # A committed literal secret leaks whether or not the server runs.
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "disabled": True,
            "env": {"API_KEY": "literalvalue123456"}}}})
        self.assertIn("LITERAL_SECRET", codes(r))

    def test_envfile_windows_home_flagged_username_redacted(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "envFile": r"C:\Users\alice\.env"}}})
        self.assertIn("ENV_FILE_BROAD_SCOPE", codes(r))
        self.assertNotIn("alice", str(r["findings"]))

    def test_cwd_windows_home_username_redacted(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "command": "node", "args": ["s.js"], "cwd": r"C:\Users\alice"}}})
        self.assertIn("CWD_BROAD_SCOPE", codes(r))
        self.assertNotIn("alice", str(r["findings"]))

    def test_transport_type_mismatch(self):
        r = app.analyze_config({"mcpServers": {"a": {
            "type": "http", "command": "node", "args": ["s.js"]}}})
        self.assertIn("TRANSPORT_TYPE_MISMATCH", codes(r))


class DiffDialectTests(unittest.TestCase):
    def test_enabling_a_disabled_server_is_high(self):
        old = {"mcpServers": {"a": {"command": "node", "args": ["s.js"], "disabled": True}}}
        new = {"mcpServers": {"a": {"command": "node", "args": ["s.js"]}}}
        d = app.diff_configs(old, new)
        kinds = {(c["kind"], c["severity"]) for c in d["changes"]}
        self.assertIn(("DISABLED_CHANGED", "high"), kinds)
        self.assertEqual(d["verdict"], "BLOCK")

    def test_cwd_change_detected(self):
        old = {"mcpServers": {"a": {"command": "node", "args": ["s.js"], "cwd": "/work/p"}}}
        new = {"mcpServers": {"a": {"command": "node", "args": ["s.js"], "cwd": "/"}}}
        d = app.diff_configs(old, new)
        self.assertIn("CWD_CHANGED", [c["kind"] for c in d["changes"]])

    def test_diff_across_dialects_same_server_ok(self):
        old = {"mcpServers": {"r": {"url": "https://tools.example.com/mcp",
                                    "headers": {"Authorization": "${T}"}}}}
        new = {"mcpServers": {"r": {"httpUrl": "https://tools.example.com/mcp",
                                    "http_headers": {"Authorization": "${T}"}}}}
        d = app.diff_configs(old, new)
        self.assertEqual(d["verdict"], "OK")


if __name__ == "__main__":
    unittest.main()
