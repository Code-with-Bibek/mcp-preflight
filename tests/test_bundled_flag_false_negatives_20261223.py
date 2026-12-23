"""Regression tests 2026-12-23: bundled/attached flag spellings.

Exact-token matching scored each positive case 0/clean before the fix,
although the spelling really grants the permission / executes the code
(python3 -uc, node --eval=/--print/-p, perl -e<code> verified by running
them locally; deno is not installed here, -Aq/-qA bundle semantics are
clap short-flag bundling of two boolean flags, -A and -q).
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from app import analyze_config


def codes(spec):
    r = analyze_config({"mcpServers": {"s": spec}})
    return {f["code"] for f in r["findings"] if f["severity"] != "info"}, r


class TestDenoBundledAllowAll(unittest.TestCase):
    def test_bundled_spellings_flagged(self):
        for args in (["run", "-Aq", "server.ts"], ["run", "-qA", "server.ts"],
                     ["run", "-A", "server.ts"], ["run", "-AR", "server.ts"]):
            c, r = codes({"command": "deno", "args": args})
            self.assertIn("DANGEROUS_FLAG", c, args)
            self.assertGreater(r["risk_score"], 0, args)

    def test_clean_spellings_not_flagged(self):
        for args in (["run", "-q", "server.ts"],
                     ["run", "--allow-read=/srv/project", "server.ts"],
                     ["run", "-R=/srv/project", "server.ts"],
                     ["run", "-cA", "server.ts"],        # config file "A"
                     ["run", "server.ts", "--", "-Aq"]):  # script argument
            c, _ = codes({"command": "deno", "args": args})
            self.assertNotIn("DANGEROUS_FLAG", c, args)


class TestInlineBundledSpellings(unittest.TestCase):
    def test_bundled_spellings_flagged(self):
        for cmd, args in (("python3", ["-uc", "import srv"]),
                          ("python3", ["-cimport srv"]),
                          ("node", ["--eval=require('srv')"]),
                          ("node", ["-p", "require('srv')"]),
                          ("node", ["--print=require('srv')"]),
                          ("perl", ["-eprint(1)"]),
                          ("ruby", ["-eputs(1)"])):
            c, r = codes({"command": cmd, "args": args})
            self.assertIn("INLINE_CODE_EXECUTION", c, (cmd, args))
            self.assertGreater(r["risk_score"], 0, (cmd, args))

    def test_clean_spellings_not_flagged(self):
        for cmd, args in (("python3", ["-u", "server.py"]),
                          ("python3", ["-m", "pytest"]),   # module, not -c
                          ("python3", ["-mc"]),            # module named c
                          ("node", ["server.js"]),
                          ("node", ["-A", "server.js"])):  # -A is deno-only
            c, _ = codes({"command": cmd, "args": args})
            self.assertNotIn("INLINE_CODE_EXECUTION", c, (cmd, args))
            self.assertNotIn("DANGEROUS_FLAG", c, (cmd, args))


if __name__ == "__main__":
    unittest.main()
