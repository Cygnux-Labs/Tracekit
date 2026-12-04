"""Equivalence and in-process cache tests for `policy_compile.build_cached` (#1301)."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit.policy2 import compile as policy_compile  # noqa: E402

PACKS_DIR = os.path.join(ROOT, "tracekit", "policy2", "packs")


class PolicyReasonsCache(unittest.TestCase):
    def setUp(self):
        policy_compile.reset_build_cache()
        self.addCleanup(policy_compile.reset_build_cache)

    def test_matches_uncached_over_every_shipped_pack(self):
        for name in sorted(os.listdir(PACKS_DIR)):
            if name.endswith((".yaml", ".yml")):
                path = os.path.join(PACKS_DIR, name)
                with self.subTest(pack=name):
                    self.assertEqual(policy_compile.build_cached(path), policy_compile.build(path))

    def test_matches_uncached_on_a_policy_with_lint_errors(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: X, tool: rm, pattern: '(', reason: r}\n")
            self.assertEqual(policy_compile.build_cached(path), policy_compile.build(path))

    def test_a_shared_parent_is_parsed_once_across_several_children(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.yaml")
            with open(base, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: T-RM, tool: rm, pattern: '^', reason: deleting files}\n")
            children = []
            for i in range(3):
                child = os.path.join(d, f"child{i}.yaml")
                with open(child, "w", encoding="utf-8") as f:
                    f.write("extends: base.yaml\n")
                children.append(child)

            calls = []
            real_read = policy_compile._read
            policy_compile._read = lambda p: (calls.append(p), real_read(p))[1]
            try:
                for child in children:
                    policy_compile.build_cached(child)
            finally:
                policy_compile._read = real_read

            self.assertEqual(calls.count(base), 1, "base.yaml should be read once across all three children")

    def test_reset_build_cache_empties_it(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: T-RM, tool: rm, pattern: '^', reason: deleting files}\n")
            policy_compile.build_cached(path)
            self.assertGreater(len(policy_compile._MEMO_BUILD), 0)
            policy_compile.reset_build_cache()
            self.assertEqual(len(policy_compile._MEMO_BUILD), 0)

    def test_a_loop_is_still_caught_through_the_cache(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a.yaml"), os.path.join(d, "b.yaml")
            with open(a, "w", encoding="utf-8") as f:
                f.write("extends: b.yaml\n")
            with open(b, "w", encoding="utf-8") as f:
                f.write("extends: a.yaml\n")
            _, errors = policy_compile.build_cached(a)
            self.assertTrue(any("loop" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
