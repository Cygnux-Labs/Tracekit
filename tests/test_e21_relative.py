"""eval/e21_relative.py: which base the GitHub event says to compare with."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import e21_relative as rel  # noqa: E402


class Plan(unittest.TestCase):
    def event_file(self, tmp, body):
        path = os.path.join(tmp, "event.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(body, f)
        return path

    def test_merge_group_compares_with_the_queues_base_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.event_file(tmp, {"merge_group": {"base_sha": "ab" * 20, "head_sha": "cd" * 20}})
            self.assertEqual(rel.plan({"GITHUB_EVENT_NAME": "merge_group", "GITHUB_EVENT_PATH": path}),
                             ("sha", "ab" * 20))

    def test_push_and_schedule_skip_main_against_main(self):
        for event in ("push", "schedule"):
            what, why = rel.plan({"GITHUB_EVENT_NAME": event})
            self.assertEqual(what, "skip")
            self.assertIn(event, why)

    def test_a_pull_request_and_a_local_run_keep_the_given_base(self):
        self.assertEqual(rel.plan({"GITHUB_EVENT_NAME": "pull_request"}), ("given", None))
        self.assertEqual(rel.plan({}), ("given", None))

    def test_a_push_run_prints_why_and_exits_0(self):
        done = subprocess.run([sys.executable, os.path.join(ROOT, "eval", "e21_relative.py"), ROOT],
                              env={**os.environ, "GITHUB_EVENT_NAME": "push"}, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0)
        self.assertTrue(done.stdout.startswith("skipped: "))


class Gate(unittest.TestCase):
    """The gate's re-measure, with a fake measurement in place of timing."""

    def run_gate(self, *over_each_time):
        calls = []

        def measure():
            calls.append(1)
            row = {"base_p50_us": 1, "candidate_p50_us": 1, "ratio_p50": 1, "base_p99_us": 1, "candidate_p99_us": 1,
                   "ratio_p99": 1}
            return {"dev/re2": {**row, "over": over_each_time[len(calls) - 1]}, "dev/regex": {**row, "over": False}}

        with contextlib.redirect_stdout(io.StringIO()) as out:
            _, over = rel.gate(measure, 1.05)
        return over, len(calls), out.getvalue()

    def test_a_pass_is_not_measured_again(self):
        over, n, out = self.run_gate(False)
        self.assertEqual((over, n), ([], 1))
        self.assertNotIn("re-measured once", out)

    def test_over_then_ok_passes_after_one_more_measurement(self):
        over, n, out = self.run_gate(True, False)
        self.assertEqual((over, n), ([], 2))
        self.assertIn("re-measured once", out)

    def test_over_twice_fails(self):
        over, n, out = self.run_gate(True, True)
        self.assertEqual((over, n), (["dev/re2"], 2))
        self.assertIn("FAIL", out)


if __name__ == "__main__":
    unittest.main()
