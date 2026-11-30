"""eval/policy_identity.py: the tool a change to the policy engine uses to show its decisions did not move."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "eval", "policy_identity.py")


class PolicyIdentity(unittest.TestCase):
    def test_two_runs_write_the_same_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, f"{n}.json") for n in "ab"]
            for p in paths:
                subprocess.run([sys.executable, TOOL, p], check=True, capture_output=True, env={**os.environ, "PYTHONPATH": ROOT})
            first, second = (open(p, "rb").read() for p in paths)
        self.assertEqual(first, second)
        out = json.loads(first)
        self.assertGreater(len(out["calls"]), 1000)
        self.assertEqual({len(v) for v in out["decisions"].values()}, {len(out["calls"])})
        self.assertIn("server.yaml/re2", out["decisions"])
        self.assertIn("server.yaml/regex", out["decisions"])


if __name__ == "__main__":
    unittest.main()
