"""eval/policy_identity.py: the tool a change to the policy engine uses to show its decisions did not move."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

import test_hostile_twins as th

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "eval", "policy_identity.py")


class PolicyIdentity(unittest.TestCase):
    def test_two_runs_write_the_same_bytes(self):
        """On a sample of 200 calls (the whole corpus takes minutes), under two hash seeds."""
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, f"{n}.json") for n in "ab"]
            for seed, p in enumerate(paths):
                subprocess.run([sys.executable, TOOL, p, "--sample", "200"], check=True, capture_output=True,
                               env={**os.environ, "PYTHONPATH": ROOT, "PYTHONHASHSEED": str(seed)})
            first, second = (open(p, "rb").read() for p in paths)
        self.assertEqual(first, second)
        out = json.loads(first)
        self.assertTrue(150 <= len(out["calls"]) <= 400)
        self.assertEqual({len(v) for v in out["decisions"].values()}, {len(out["calls"])})
        self.assertEqual({k.split("/")[1] for k in out["decisions"]}, set(th.BACKENDS))
        self.assertIn("server.yaml/regex", out["decisions"])


if __name__ == "__main__":
    unittest.main()
