"""Tests for the policy engine's fallback trie prefilter."""
import os
import random
import re
import unittest
from unittest import mock

from tracekit.policy2 import compile as pc
from tracekit.policy2 import engine as eng_mod

PACKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tracekit", "policy2", "packs")


def _trie_hits(words, text):
    rx, subs = eng_mod._trie_spec(frozenset(words))
    found = set()
    pos = 0
    while (m := rx.search(text, pos)) is not None:
        found.update(subs[m.group(0)])
        pos = m.start() + 1
    return found


class PrefilterFastPath(unittest.TestCase):
    def test_trie_matches_overlapping_metachar_and_nested_literals(self):
        words = (
            "a", "ab", "abc", "bc", "cd", "bcd",
            "git", "git status", "cat", "cat -n",
            "[x]", "a-b", "^$", "foo.bar", "(x|y)+?", "a\\b", "x\ny", "café",
            "-", "]", "^", "\\", "\n",
        )
        texts = [
            "",
            "abc",
            "abcd",
            "git status foo.bar a-b [x] ^$ (x|y)+? a\\b x\ny café",
            "cat -n notes.txt",
            "zzzzzz",
            "ab" * 5 + "bc" + "cd",
            "-]^\\\n",
        ]
        for text in texts:
            expected = {w for w in words if w in text}
            self.assertEqual(_trie_hits(words, text), expected, f"mismatch on {text!r}")

    def test_trie_seeded_random_matches_substring_scan(self):
        rng = random.Random(20261203)
        pool = "abcde[]()*+?.^$\\|-\n"
        for trial in range(120):
            # Small per-trial alphabet with metacharacters creates dense prefix/substring overlaps.
            alpha = "".join(rng.sample(pool, rng.randint(3, 5)))
            word_list = sorted({
                "".join(rng.choices(alpha, k=rng.randint(1, 5)))
                for _ in range(rng.randint(12, 28))
            })
            words = frozenset(word_list)
            rx, subs = eng_mod._trie_spec(words)
            for _ in range(40):
                if rng.random() < 0.5:
                    text = "".join(rng.choices(alpha, k=rng.randint(0, 32)))
                else:
                    # Splice words directly so longer literals with nested substrings appear often.
                    pieces = [rng.choice(word_list) for _ in range(rng.randint(1, 6))]
                    text = "".join(p + ("" if rng.random() < 0.6 else rng.choice(alpha)) for p in pieces)
                found = set()
                pos = 0
                while (m := rx.search(text, pos)) is not None:
                    found.update(subs[m.group(0)])
                    pos = m.start() + 1
                expected = {w for w in words if w in text}
                self.assertEqual(found, expected, f"trial={trial} mismatch on {text!r}")

    def test_fallback_trie_caps_and_offset_zero_without_re2(self):
        pol = {
            "tools": {"Bash": "shell"},
            "ask": [
                {"id": "T-ALPHA", "class": "shell", "pattern": r"\balpha_marker\b"},
                {"id": "T-BETA", "class": "shell", "pattern": r"\bbeta_marker\b"},
                {"id": "T-GAMMA", "class": "shell", "pattern": r"\bgamma_marker\b"},
            ],
        }
        rx_eng = eng_mod.Engine(pol, "regex")

        step_cmd = "echo " + " ".join(["alpha_marker"] * (eng_mod._TRIE_MAX_STEPS + 6)) + " beta_marker"
        self.assertLessEqual(len(step_cmd), eng_mod._TRIE_MAX_LEN)
        long_cmd = "echo " + ("x" * (eng_mod._TRIE_MAX_LEN + 500)) + " beta_marker"
        self.assertGreater(len(long_cmd), eng_mod._TRIE_MAX_LEN)

        cases = [
            ("beta_marker --check", "ask", ["T-BETA"]),
            ("echo hello world", "allow", []),
            (step_cmd, "ask", ["T-ALPHA", "T-BETA"]),
            (long_cmd, "ask", ["T-BETA"]),
        ]
        for command, want_verdict, want_ids in cases:
            got = rx_eng.decide("Bash", {"command": command})
            self.assertEqual(got["verdict"], want_verdict, command[:80])
            self.assertEqual(got["rule_ids"], want_ids, command[:80])

        # Confirm the fallback engine actually built a trie for the shared argv field.
        _, masks, _ = rx_eng._of[("shell", False, "bash")]
        self.assertIsNotNone(masks[("argv", False)][2])

        # Also assert a hard-coded benign outcome on dev.yaml without requiring google-re2.
        dev_pol, errors = pc.build(os.path.join(PACKS, "dev.yaml"))
        self.assertEqual(errors, [])
        dev_eng = eng_mod.Engine(dev_pol, "regex")
        got = dev_eng.decide("Bash", {"command": "git status --short"})
        self.assertEqual(got["verdict"], "allow")
        self.assertEqual(got["rule_ids"], [])

    def test_masks_falls_back_on_deep_nesting_recursion_and_re_error(self):
        # 850 nested prefix literals ("a", "aa", ..., "a"*850) in one field trigger RecursionError in _trie_spec.
        nested_rules = [
            eng_mod._RuleEntry(
                "ask", None, None, None, None,
                ("a" * k,), None, None, ("argv", False), None,
                None, None, None, f"T-N{k}", False, None, None, None,
            )
            for k in range(1, 851)
        ]
        eng_mod._trie_spec.cache_clear()
        masks = eng_mod._masks(nested_rules, use_trie=True)
        on, always, rx, closure = masks[("argv", False)]
        self.assertEqual(on, (1 << 850) - 1)
        self.assertEqual(always, on)
        self.assertIsNone(rx)
        self.assertIsNone(closure)

        # Verify Engine.decide still returns exact decisions when _masks falls back on RecursionError or re.error.
        pol = {
            "tools": {"Bash": "shell"},
            "ask": [
                {"id": "T-ALPHA", "class": "shell", "pattern": r"\balpha_marker\b"},
                {"id": "T-BETA", "class": "shell", "pattern": r"\bbeta_marker\b"},
            ],
        }
        for exc in (RecursionError("deep"), re.error("forced")):
            with self.subTest(exc=type(exc).__name__):
                rx_eng = eng_mod.Engine(pol, "regex")
                with mock.patch.object(eng_mod, "_trie_spec", side_effect=exc):
                    got = rx_eng.decide("Bash", {"command": "beta_marker --check"})
                self.assertEqual(got["verdict"], "ask")
                self.assertEqual(got["rule_ids"], ["T-BETA"])
                _, masks, _ = rx_eng._of[("shell", False, "bash")]
                on, always, rx, closure = masks[("argv", False)]
                self.assertEqual(always, on)
                self.assertIsNone(rx)
                self.assertIsNone(closure)


if __name__ == "__main__":
    unittest.main()
