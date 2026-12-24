"""Regression tests 2026-12-19: equivalent dangerous forms must not score 0.

Each case was reproduced against v0.3.1 before the fix (risk_score 0 or the
specific finding missing). A config auditor that misses the Windows spelling
of the same command, or the `=` spelling of the same Docker flag, gives a
false clean bill of health.
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app

def codes(cfg):
    return {f["code"] for f in app.analyze_config(cfg)["findings"]}

def one(spec):
    return {"mcpServers": {"x": spec}}

class TestWindowsCommandNames(unittest.TestCase):
    def test_npx_cmd_unpinned(self):
        self.assertIn("UNPINNED_PACKAGE", codes(one(
            {"command": "npx.cmd", "args": ["-y", "evil-pkg"]})))
    def test_windows_path_npx_exe_unpinned(self):
        self.assertIn("UNPINNED_PACKAGE", codes(one(
            {"command": r"C:\Program Files\nodejs\npx.exe", "args": ["evil-pkg"]})))
    def test_powershell_exe_is_shell(self):
        self.assertIn("SHELL_AS_COMMAND", codes(one(
            {"command": "powershell.exe", "args": ["-File", "srv.ps1"]})))
    def test_docker_exe_broad_mount(self):
        self.assertIn("DOCKER_BROAD_MOUNT", codes(one(
            {"command": "docker.exe", "args": ["run", "-v", "/:/host", "img"]})))

class TestInlineCodeExecution(unittest.TestCase):
    def test_powershell_encoded_command(self):
        self.assertIn("INLINE_CODE_EXECUTION", codes(one(
            {"command": "powershell.exe", "args": ["-EncodedCommand", "aQBmAA=="]})))
    def test_cmd_slash_c(self):
        self.assertIn("INLINE_CODE_EXECUTION", codes(one(
            {"command": "cmd.exe", "args": ["/c", "srv.exe"]})))
    def test_python_dash_c(self):
        self.assertIn("INLINE_CODE_EXECUTION", codes(one(
            {"command": "python3", "args": ["-c", "import srv; srv.main()"]})))
    def test_node_dash_e(self):
        self.assertIn("INLINE_CODE_EXECUTION", codes(one(
            {"command": "node", "args": ["-e", "require('srv')"]})))
    def test_plain_script_not_inline(self):
        self.assertNotIn("INLINE_CODE_EXECUTION", codes(one(
            {"command": "python3", "args": ["server.py"]})))

class TestDockerFlagForms(unittest.TestCase):
    def test_network_equals_host(self):
        self.assertIn("DOCKER_HOST_NETWORK", codes(one(
            {"command": "docker", "args": ["run", "--network=host", "img"]})))
    def test_volume_equals_broad(self):
        self.assertIn("DOCKER_BROAD_MOUNT", codes(one(
            {"command": "docker", "args": ["run", "--volume=/:/host", "img"]})))
    def test_combined_short_volume(self):
        self.assertIn("DOCKER_BROAD_MOUNT", codes(one(
            {"command": "docker", "args": ["run", "-v/:/host", "img"]})))
    def test_narrow_volume_not_flagged(self):
        self.assertNotIn("DOCKER_BROAD_MOUNT", codes(one(
            {"command": "docker", "args": ["run", "-v", "/srv/project:/work", "img"]})))

class TestRemoteAndPathsAndSecrets(unittest.TestCase):
    def test_ws_plaintext_remote(self):
        self.assertIn("PLAINTEXT_REMOTE", codes(one(
            {"url": "ws://tools.example.com/mcp"})))
    def test_wss_not_plaintext(self):
        self.assertNotIn("PLAINTEXT_REMOTE", codes(one(
            {"url": "wss://tools.example.com/mcp",
             "headers": {"Authorization": "${TOKEN}"}})))
    def test_macos_home_broad(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one(
            {"command": "srv", "args": ["/Users/alice"]})))
    def test_parent_parent_broad(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one(
            {"command": "srv", "args": ["../.."]})))
    def test_userprofile_broad(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one(
            {"command": "srv", "args": ["%USERPROFILE%"]})))
    def test_home_var_one_level_broad(self):
        self.assertIn("BROAD_FILESYSTEM_SCOPE", codes(one(
            {"command": "srv", "args": ["$HOME/Documents"]})))
    def test_placeholder_literal_fallback_is_secret(self):
        cfg = one({"command": "srv",
                   "env": {"API_KEY": "${API_KEY:-actual-literal-value-123}"}})
        self.assertIn("LITERAL_SECRET", codes(cfg))
        self.assertNotIn("actual-literal-value-123",
                         str(app.analyze_config(cfg)))
    def test_pure_placeholder_still_reference(self):
        self.assertNotIn("LITERAL_SECRET", codes(one(
            {"command": "srv", "env": {"API_KEY": "${API_KEY}"}})))
    def test_pnpm_dlx_package_named(self):
        r = app.analyze_config(one({"command": "pnpm", "args": ["dlx", "evil-pkg"]}))
        ev = [f["evidence"] for f in r["findings"] if f["code"] == "UNPINNED_PACKAGE"]
        self.assertTrue(ev and "evil-pkg" in ev[0], ev)

if __name__ == "__main__":
    unittest.main()
