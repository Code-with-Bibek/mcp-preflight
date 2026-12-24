"""Regression tests 2026-12-20: privilege-equivalent forms must not score 0.

Reproduced against local v0.3.3 before the fix: every dangerous case below
scored risk_score 0 with no non-info finding. Mounting the Docker socket,
adding SYS_ADMIN, sharing the host PID namespace, or disabling seccomp is
host-root-equivalent -- the same class --privileged (already critical)
belongs to. `deno -A` is the short spelling of --allow-all (already
critical). `env API_KEY=<literal> node ...` puts a literal secret in argv,
the same exposure SECRET_IN_ARGS already flags in --token= form.
Benign neighbours are asserted clean so the fix cannot overreach.
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app

def result(spec):
    return app.analyze_config({"mcpServers": {"x": spec}})

def codes(spec):
    return {f["code"] for f in result(spec)["findings"]}

def docker(*args):
    return {"command": "docker", "args": ["run", *args, "img"]}

class TestDockerPrivilegeEquivalents(unittest.TestCase):
    def test_docker_socket_mount(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("-v", "/var/run/docker.sock:/var/run/docker.sock")))
    def test_podman_socket_mount_via_podman(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            {"command": "podman", "args": ["run", "-v",
             "/run/podman/podman.sock:/run/podman/podman.sock", "img"]}))
    def test_cap_add_sys_admin_equals(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--cap-add=SYS_ADMIN")))
    def test_cap_add_all_space(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--cap-add", "ALL")))
    def test_pid_host(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(docker("--pid=host")))
    def test_ipc_host_space(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(docker("--ipc", "host")))
    def test_seccomp_unconfined(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--security-opt", "seccomp=unconfined")))
    def test_apparmor_unconfined_equals(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--security-opt=apparmor=unconfined")))
    def test_host_block_device(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--device=/dev/sda")))
    def test_shadow_mount(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("-v", "/etc/shadow:/shadow:ro")))
    def test_proc_mount(self):
        self.assertIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("-v", "/proc:/hostproc:ro")))
    # Benign neighbours: narrow capability / device / mount stay clean.
    def test_cap_add_net_bind_service_clean(self):
        self.assertNotIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--cap-add=NET_BIND_SERVICE")))
    def test_device_null_clean(self):
        self.assertNotIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--device=/dev/null")))
    def test_project_mount_clean(self):
        self.assertNotIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("-v", "/srv/project:/work:ro")))
    def test_pid_container_clean(self):
        self.assertNotIn("DOCKER_PRIVILEGE_EQUIVALENT", codes(
            docker("--pid=container:other")))

class TestDenoAllowAllShortForm(unittest.TestCase):
    def test_deno_dash_a(self):
        self.assertIn("DANGEROUS_FLAG", codes(
            {"command": "deno", "args": ["run", "-A", "server.ts"]}))
    def test_deno_scoped_permissions_clean(self):
        self.assertNotIn("DANGEROUS_FLAG", codes(
            {"command": "deno", "args": ["run", "--allow-read=/srv/project",
                                         "server.ts"]}))
    def test_dash_a_other_runner_clean(self):
        # -A means other things elsewhere (e.g. grep); only deno spells
        # --allow-all this way.
        self.assertNotIn("DANGEROUS_FLAG", codes(
            {"command": "node", "args": ["-A", "server.js"]}))

class TestEnvAssignmentSecretInArgs(unittest.TestCase):
    def test_env_assignment_literal(self):
        r = result({"command": "env",
                    "args": ["API_KEY=supersecretvalue", "node", "s.js"]})
        self.assertIn("SECRET_IN_ARGS", {f["code"] for f in r["findings"]})
        self.assertNotIn("supersecretvalue", str(r))
    def test_env_assignment_reference_clean(self):
        self.assertNotIn("SECRET_IN_ARGS", codes(
            {"command": "env", "args": ["API_KEY=${API_KEY}", "node", "s.js"]}))
    def test_non_secret_assignment_clean(self):
        self.assertNotIn("SECRET_IN_ARGS", codes(
            {"command": "env", "args": ["NODE_ENV=production", "node", "s.js"]}))

if __name__ == "__main__":
    unittest.main()
