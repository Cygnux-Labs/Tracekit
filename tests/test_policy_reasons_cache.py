"""Equivalence and cache-safety tests for cached `view.policy_reasons` (#1301)."""
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import patch_env  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import __version__, view  # noqa: E402
from tracekit.policy2 import compile as policy_compile  # noqa: E402


def _uncached_policy_reasons(paths=(), kept=None):
    """Reference implementation matching uncached `policy_compile.build`."""
    with mock.patch.object(policy_compile, "build_cached", side_effect=policy_compile.build):
        return view.policy_reasons(paths=paths, kept=kept)


class PolicyReasonsCache(unittest.TestCase):
    def setUp(self):
        self.cache_dir = os.path.join(tmpdir(self), "cache")
        patch_env(self, TRACEKIT_CACHE_DIR=self.cache_dir)
        policy_compile._MEMO_BUILD.clear()

    def tearDown(self):
        policy_compile._MEMO_BUILD.clear()

    def _assert_reasons_equal(self, actual, expected):
        self.assertIsInstance(actual, view.Reasons)
        self.assertEqual(dict(actual), dict(expected))
        self.assertEqual(actual.policies, expected.policies)

    def test_matches_uncached_across_shipped_own_lint_error_and_kept(self):
        d = tmpdir(self)

        # 1) A person's own policy file extending a local base policy
        base_path = os.path.join(d, "base.yaml")
        with open(base_path, "w", encoding="utf-8") as f:
            f.write(
                "deny:\n"
                "  - id: OWN-BASE-1\n"
                "    pattern: 'rm -rf'\n"
                "    reason: recursive delete\n"
                "    remedy: Remove files individually.\n"
            )
        own_path = os.path.join(d, "own.yaml")
        with open(own_path, "w", encoding="utf-8") as f:
            f.write(
                "extends: base.yaml\n"
                "ask:\n"
                "  - id: OWN-ASK-1\n"
                "    pattern: 'curl'\n"
                "    mode: shadow\n"
                "    reason: outbound curl\n"
                "flag:\n"
                "  - id: OWN-FLAG-1\n"
                "    pattern: 'git push'\n"
                "    label: side_effect\n"
            )

        # 2) A policy with lint errors (must be omitted from Reasons and Reasons.policies)
        bad_path = os.path.join(d, "bad.yaml")
        with open(bad_path, "w", encoding="utf-8") as f:
            f.write(
                "unknown_top_level_key: true\n"
                "deny:\n"
                "  - id: BAD-1\n"
                "    pattern: '['\n"
                "    reason: broken regex\n"
            )

        # 3) A signer's kept-policies folder (valid hash-named file + mismatched hash file)
        kept_dir = os.path.join(d, "kept")
        os.makedirs(kept_dir)
        kept_pol = {
            "deny": [{"id": "KEPT-1", "pattern": "sudo", "reason": "privilege escalation", "remedy": "Drop sudo."}]
        }
        kept_raw = json.dumps(kept_pol).encode("utf-8")
        kept_hex = hashlib.sha256(kept_raw).hexdigest()
        with open(os.path.join(kept_dir, kept_hex + ".json"), "wb") as f:
            f.write(kept_raw)
        with open(os.path.join(kept_dir, "0" * 64 + ".json"), "wb") as f:
            f.write(b'{"deny": [{"id": "TAMPERED-1", "pattern": "x", "reason": "bad"}]}')

        expected = _uncached_policy_reasons(paths=[own_path, bad_path], kept=kept_dir)

        # Cold cache run
        cold = view.policy_reasons(paths=[own_path, bad_path], kept=kept_dir)
        self._assert_reasons_equal(cold, expected)

        # Warm in-process memoized run
        warm_mem = view.policy_reasons(paths=[own_path, bad_path], kept=kept_dir)
        self._assert_reasons_equal(warm_mem, expected)

        # Warm disk-cache run (clear in-process memo so disk cache must serve it)
        policy_compile._MEMO_BUILD.clear()
        with mock.patch.object(policy_compile, "build", side_effect=AssertionError("recompiled on disk cache hit")):
            warm_disk = view.policy_reasons(paths=[own_path, bad_path], kept=kept_dir)
        self._assert_reasons_equal(warm_disk, expected)

        # Verify bad policy is absent and own/kept policies are present
        bad_pol_raw, bad_errs = policy_compile.build(bad_path)
        self.assertTrue(bad_errs)
        self.assertNotIn(policy_compile.policy_hash(bad_pol_raw), warm_disk)
        self.assertIn("sha256:" + kept_hex, warm_disk)

    def test_invalidation_on_root_or_parent_edit_and_version_change(self):
        d = tmpdir(self)
        parent = os.path.join(d, "parent.yaml")
        child = os.path.join(d, "child.yaml")
        with open(parent, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: P-1\n    pattern: 'alpha'\n    reason: v1 parent\n")
        with open(child, "w", encoding="utf-8") as f:
            f.write("extends: parent.yaml\nflag:\n  - id: C-1\n    pattern: 'beta'\n    reason: v1 child\n")

        r1 = view.policy_reasons([child])
        h1 = policy_compile.policy_hash(policy_compile.build(child)[0])
        self.assertEqual(r1[h1]["P-1"]["reason"], "v1 parent")

        # Edit transitive extends parent -> must invalidate cache and update hash + reason
        with open(parent, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: P-1\n    pattern: 'alpha'\n    reason: v2 parent\n")
        r2 = view.policy_reasons([child])
        h2 = policy_compile.policy_hash(policy_compile.build(child)[0])
        self.assertNotEqual(h1, h2)
        self.assertNotIn(h1, r2)
        self.assertEqual(r2[h2]["P-1"]["reason"], "v2 parent")

        # Version bump -> must ignore old cache entry and recompile
        policy_compile._MEMO_BUILD.clear()
        with mock.patch("tracekit.__version__", __version__ + "+test"):
            with mock.patch.object(policy_compile, "build", wraps=policy_compile.build) as spy:
                r3 = view.policy_reasons([child])
                self.assertGreaterEqual(spy.call_count, 1)
                self.assertEqual(r3[h2]["P-1"]["reason"], "v2 parent")

    def test_corrupt_or_unreadable_cache_is_ignored(self):
        d = tmpdir(self)
        pol = os.path.join(d, "p.yaml")
        with open(pol, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: R-1\n    pattern: 'rm'\n    reason: deleting\n")

        expected = _uncached_policy_reasons([pol])
        view.policy_reasons([pol])

        # Corrupt every JSON file in the cache directory
        for name in os.listdir(self.cache_dir):
            with open(os.path.join(self.cache_dir, name), "w", encoding="utf-8") as f:
                f.write("{corrupt json")

        policy_compile._MEMO_BUILD.clear()
        recovered = view.policy_reasons([pol])
        self._assert_reasons_equal(recovered, expected)

    def test_policy_hash_isolation_for_shared_rule_ids(self):
        d = tmpdir(self)
        p1 = os.path.join(d, "p1.yaml")
        p2 = os.path.join(d, "p2.yaml")
        with open(p1, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: SHARED-1\n    pattern: 'rm'\n    reason: policy one reason\n")
        with open(p2, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: SHARED-1\n    pattern: 'rm'\n    reason: policy two reason\n")

        reasons = view.policy_reasons([p1, p2])
        h1 = policy_compile.policy_hash(policy_compile.build(p1)[0])
        h2 = policy_compile.policy_hash(policy_compile.build(p2)[0])
        self.assertNotEqual(h1, h2)
        self.assertEqual(reasons[h1]["SHARED-1"]["reason"], "policy one reason")
        self.assertEqual(reasons[h2]["SHARED-1"]["reason"], "policy two reason")


if __name__ == "__main__":
    unittest.main()
