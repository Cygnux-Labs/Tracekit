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


class PolicyReasonsEquivalence(unittest.TestCase):
    """policy_reasons() itself, not just build_cached(), matches what an uncached pipeline would give."""

    def _uncached_policy_reasons(self, *args, **kwargs):
        from tracekit import view
        orig = policy_compile.build_cached
        policy_compile.build_cached = lambda p, memo=None: policy_compile.build(p)
        try:
            return view.policy_reasons(*args, **kwargs)
        finally:
            policy_compile.build_cached = orig

    def test_matches_uncached_over_own_policy_lint_error_and_kept_folder(self):
        from tracekit import view
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.yaml")
            with open(base, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: T-RM, tool: rm, pattern: '^', reason: deleting files}\n")
            own = os.path.join(d, "own.yaml")
            with open(own, "w", encoding="utf-8") as f:
                f.write("extends: base.yaml\n")
            bad = os.path.join(d, "bad.yaml")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: X, tool: rm, pattern: '(', reason: r}\n")

            kept_dir = os.path.join(d, "kept")
            os.makedirs(kept_dir)
            kept_pol = {"deny": [{"id": "T-KEPT", "tool": "rm", "pattern": "^", "reason": "kept policy rule"}]}
            kept_bytes = json.dumps(kept_pol).encode("utf-8")
            kept_name = hashlib.sha256(kept_bytes).hexdigest() + ".json"
            with open(os.path.join(kept_dir, kept_name), "wb") as f:
                f.write(kept_bytes)

            paths = (own, bad)
            cached = view.policy_reasons(paths=paths, kept=kept_dir)
            uncached = self._uncached_policy_reasons(paths=paths, kept=kept_dir)

            self.assertEqual(cached.policies, uncached.policies)
            self.assertEqual(dict(cached), dict(uncached))

    @staticmethod
    def _reason_for(reasons, rule_id):
        """The reason `policy_reasons()` (a Reasons: policy_hash -> {rule id: {reason, ...}}) records for `rule_id`,
        searching every policy it kept rather than assuming where in the dict the caller's own policy landed: shipped
        packs are also in there, in path order, not ours."""
        for h in reasons.policies:
            if rule_id in reasons.get(h, {}):
                return reasons[h][rule_id]["reason"]
        return None

    def test_a_parent_edited_between_two_policy_reasons_calls_shows_the_new_reason(self):
        from tracekit import view
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.yaml")
            with open(base, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: TEST-PARENT-EDIT, tool: rm, pattern: '^', reason: first reason}\n")
            child = os.path.join(d, "child.yaml")
            with open(child, "w", encoding="utf-8") as f:
                f.write("extends: base.yaml\n")

            first = view.policy_reasons(paths=(child,))
            self.assertEqual(self._reason_for(first, "TEST-PARENT-EDIT"), "first reason")

            with open(base, "w", encoding="utf-8") as f:
                f.write("deny:\n- {id: TEST-PARENT-EDIT, tool: rm, pattern: '^', reason: second reason}\n")

            second = view.policy_reasons(paths=(child,))
            self.assertEqual(self._reason_for(second, "TEST-PARENT-EDIT"), "second reason")


if __name__ == "__main__":
    unittest.main()
