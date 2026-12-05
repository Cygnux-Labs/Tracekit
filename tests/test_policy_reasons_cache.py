"""Equivalence and call-local cache tests for `policy_compile.build_cached` (#1301)."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit.policy2 import compile as policy_compile  # noqa: E402

PACKS_DIR = os.path.join(ROOT, "tracekit", "policy2", "packs")


class PolicyReasonsCache(unittest.TestCase):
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

    def test_a_shared_parent_reached_the_same_way_is_read_once_across_children(self):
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
                memo = {}
                for child in children:
                    policy_compile.build_cached(child, memo)
            finally:
                policy_compile._read = real_read

            self.assertEqual(calls.count(base), 1, "base.yaml should be read once across all three children")

    def test_two_symlinks_to_one_shared_file_each_keep_their_own_extends_target(self):
        """Regression for the bug @LoopGlitch26 found: keying the memo by real path, not the path reached, let
        B's child inherit A's leaf.yaml when mid.yaml was one file reached through two symlinked directories."""
        with tempfile.TemporaryDirectory() as d:
            shared = os.path.join(d, "shared.yaml")
            with open(shared, "w", encoding="utf-8") as f:
                f.write("extends: leaf.yaml\n")

            for name in ("A", "B"):
                os.makedirs(os.path.join(d, name))
                os.symlink(shared, os.path.join(d, name, "mid.yaml"))
                leaf = os.path.join(d, name, "leaf.yaml")
                with open(leaf, "w", encoding="utf-8") as f:
                    f.write(f"deny:\n- {{id: T-{name}, tool: rm, pattern: '^', reason: {name}'s own rule}}\n")

            memo = {}
            pol_a, err_a = policy_compile.build_cached(os.path.join(d, "A", "mid.yaml"), memo)
            pol_b, err_b = policy_compile.build_cached(os.path.join(d, "B", "mid.yaml"), memo)

            self.assertEqual(err_a, [])
            self.assertEqual(err_b, [])
            ids_a = {r["id"] for r in pol_a.get("deny", [])}
            ids_b = {r["id"] for r in pol_b.get("deny", [])}
            self.assertIn("T-A", ids_a)
            self.assertNotIn("T-B", ids_a)
            self.assertIn("T-B", ids_b)
            self.assertNotIn("T-A", ids_b)

    def test_an_extends_loop_is_still_caught_through_the_cache(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a.yaml"), os.path.join(d, "b.yaml")
            with open(a, "w", encoding="utf-8") as f:
                f.write("extends: b.yaml\n")
            with open(b, "w", encoding="utf-8") as f:
                f.write("extends: a.yaml\n")
            _, errors = policy_compile.build_cached(a)
            self.assertTrue(any("loop" in e for e in errors))

    def test_no_memo_and_an_explicit_empty_memo_agree(self):
        path = os.path.join(PACKS_DIR, sorted(os.listdir(PACKS_DIR))[0])
        self.assertEqual(policy_compile.build_cached(path), policy_compile.build_cached(path, {}))


if __name__ == "__main__":
    unittest.main()
