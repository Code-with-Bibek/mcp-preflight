"""Publish-readiness probes 2026-12-23: enumerated false negatives.

Each positive scored 0/A (or missed the named finding) before the fix.
node -pe was verified executing locally; -ep is rejected by node.
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from app import analyze_config


def codes(spec):
    r = analyze_config({"mcpServers": {"s": spec}})
    return {f["code"] for f in r["findings"] if f["severity"] != "info"}, r


class TestPublishReadinessProbes(unittest.TestCase):
    def test_node_pe_inline(self):
        c, r = codes({"command": "node", "args": ["-pe", "require('srv')"]})
        self.assertIn("INLINE_CODE_EXECUTION", c)
        self.assertGreater(r["risk_score"], 0)

    def test_node_ep_not_flagged(self):  # node rejects -ep as bad option
        c, _ = codes({"command": "node", "args": ["-ep", "server.js"]})
        self.assertNotIn("INLINE_CODE_EXECUTION", c)

    def test_bundled_auto_confirm_before_package(self):
        for args in (["-qy", "pkg"], ["-yq", "pkg"]):
            c, _ = codes({"command": "npx", "args": args})
            self.assertIn("AUTO_INSTALL_CONFIRM", c, args)
            self.assertIn("UNPINNED_PACKAGE", c, args)

    def test_bundled_qy_after_package_is_package_arg(self):
        c, _ = codes({"command": "npx", "args": ["pkg@1.0.0", "-qy"]})
        self.assertNotIn("AUTO_INSTALL_CONFIRM", c)

    def test_deno_unscoped_permissions(self):
        for args in (["run", "--allow-read", "srv.ts"],
                     ["run", "-R", "srv.ts"],
                     ["run", "--allow-run", "srv.ts"],
                     ["run", "-qW", "srv.ts"]):
            c, r = codes({"command": "deno", "args": args})
            self.assertIn("DANGEROUS_FLAG", c, args)
            self.assertGreater(r["risk_score"], 0, args)

    def test_deno_scoped_permissions_clean(self):
        for args in (["run", "--allow-read=/srv/project", "srv.ts"],
                     ["run", "-R=/srv/project", "srv.ts"],
                     ["run", "srv.ts", "--allow-read"]):  # script argument
            c, _ = codes({"command": "deno", "args": args})
            self.assertNotIn("DANGEROUS_FLAG", c, args)

    def test_docker_mount_space_form_src(self):
        c, r = codes({"command": "docker", "args": [
            "run", "--mount", "type=bind,src=/,dst=/host", "img"]})
        self.assertIn("DOCKER_BROAD_MOUNT", c)
        self.assertGreater(r["risk_score"], 0)

    def test_docker_mount_project_clean(self):
        c, _ = codes({"command": "docker", "args": [
            "run", "--mount", "type=bind,src=/srv/project,dst=/work", "img"]})
        self.assertNotIn("DOCKER_BROAD_MOUNT", c)

    def test_uv_tool_run_unpinned(self):
        c, _ = codes({"command": "uv", "args": ["tool", "run", "pkg"]})
        self.assertIn("UNPINNED_PACKAGE", c)

    def test_uv_run_project_not_a_fetch(self):
        c, _ = codes({"command": "uv", "args": ["run", "server.py"]})
        self.assertNotIn("UNPINNED_PACKAGE", c)


if __name__ == "__main__":
    unittest.main()
