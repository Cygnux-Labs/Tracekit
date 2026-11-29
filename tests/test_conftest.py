"""tests/conftest.py's end-of-session checks under pytest-xdist, as CI runs the suite (`-n auto`): a dev signer a
worker's session left running fails the run, as it does in one process. xdist's controller takes no exit status from
its workers, so the conftest passes each worker's findings to it."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS)

# a dev signer still running in the session's runtime dir at its end: autospawn.down fails as on one that won't stop
LEFT_RUNNING = """
from tracekit.sdk import autospawn


def _down(**kw):
    raise OSError("it would not stop")


autospawn.down = _down


def test_anything():
    pass
"""


@unittest.skipUnless(importlib.util.find_spec("xdist"), "pytest-xdist is not installed (the dev extra has it)")
class SessionEnd(unittest.TestCase):
    def run_session(self, *args):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(TESTS, "conftest.py"), d)
        with open(os.path.join(d, "test_left_running.py"), "w", encoding="utf-8") as f:
            f.write(LEFT_RUNNING)
        env = dict(os.environ, HOME=d, PYTHONPATH=os.pathsep.join(filter(None, [ROOT, os.environ.get("PYTHONPATH")])))
        return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args, d], cwd=d,
                              env=env, capture_output=True, text=True, timeout=120)

    def test_a_dev_signer_left_running_fails_the_run_in_parallel_too(self):
        for args in ((), ("-n", "2")):
            with self.subTest(args=args):
                p = self.run_session(*args)
                self.assertIn("1 passed", p.stdout)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("a dev signer a test left running in the session's runtime dir didn't stop", p.stderr)
                self.assertIn("it would not stop", p.stderr)


class WithoutPytest(unittest.TestCase):
    def test_the_modules_the_typescript_suite_imports_need_no_pytest(self):
        # its CI job installs the signer extra only (#1034's TypeScript job failed on an `import pytest`): the modules
        # test_ts_verifier.py and v2.test.mjs import
        code = ("import sys; sys.modules['pytest'] = None; sys.path[:0] = [sys.argv[1], sys.argv[2]]; "
                "import test_ts_verifier, test_constraints, test_identity_mtls")
        p = subprocess.run([sys.executable, "-c", code, TESTS, ROOT], cwd=ROOT, capture_output=True, text=True,
                           timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_factories_serial_is_selected_by_the_serial_marker(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(TESTS, "conftest.py"), d)
        shutil.copy(os.path.join(TESTS, "factories.py"), d)
        with open(os.path.join(d, "test_marked.py"), "w", encoding="utf-8") as f:
            f.write("import unittest\nfrom factories import serial\n\n\nclass T(unittest.TestCase):\n"
                    "    @serial\n    def test_alone(self):\n        pass\n\n    def test_shared(self):\n        pass\n")
        env = dict(os.environ, HOME=d, PYTHONPATH=os.pathsep.join(filter(None, [ROOT, os.environ.get("PYTHONPATH")])))
        for marks, ran in (("serial", "test_alone"), ("not serial", "test_shared")):
            with self.subTest(marks=marks):
                p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--collect-only",
                                    "-m", marks, d], cwd=d, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn(ran, p.stdout)
                self.assertIn("1/2 tests collected (1 deselected)", p.stdout)


class Shard(unittest.TestCase):
    def collect(self, d, *args):
        env = dict(os.environ, HOME=d, PYTHONPATH=os.pathsep.join(filter(None, [ROOT, os.environ.get("PYTHONPATH")])))
        return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--collect-only", *args,
                               d], cwd=d, env=env, capture_output=True, text=True, timeout=120)

    def test_every_test_is_in_exactly_one_shard_and_a_file_stays_whole(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(TESTS, "conftest.py"), d)
        os.mkdir(os.path.join(d, "data"))
        with open(os.path.join(d, "data", "shard_durations.json"), "w", encoding="utf-8") as f:
            json.dump({"test_a.py": 50, "test_b.py": 30, "test_c.py": 30}, f)   # test_d.py has no record: the median, 30
        for name, n in (("a", 5), ("b", 3), ("c", 3), ("d", 1)):
            with open(os.path.join(d, f"test_{name}.py"), "w", encoding="utf-8") as f:
                f.write("".join(f"def test_{k}():\n    pass\n\n\n" for k in range(n)))
        everything = sorted(l for l in self.collect(d).stdout.splitlines() if "::" in l)
        shards = [sorted(l for l in self.collect(d, f"--shard={i}/3").stdout.splitlines() if "::" in l)
                  for i in range(3)]
        self.assertEqual(len(everything), 12)
        self.assertEqual(sorted(sum(shards, [])), everything)
        self.assertEqual([len(s) for s in shards], [5, 4, 3])
        self.assertEqual(sum(len({l.split("::")[0] for l in s}) for s in shards), 4)

    def test_a_bad_shard_is_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(TESTS, "conftest.py"), d)
        for spec in ("3/3", "x", "1/0", "-1/3"):
            with self.subTest(spec=spec):
                p = self.collect(d, f"--shard={spec}")
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("expected I/N with 0 <= I < N", p.stdout + p.stderr)


class Packing(unittest.TestCase):
    def setUp(self):
        import conftest
        self.pack = conftest.pack_shards
        with open(os.path.join(TESTS, "data", "shard_durations.json"), encoding="utf-8") as f:
            self.durations = json.load(f)

    def test_it_depends_only_on_the_paths_and_the_data(self):
        paths = list(self.durations)
        self.assertEqual(self.pack(paths, 3, self.durations), self.pack(reversed(paths), 3, self.durations))
        self.assertEqual(self.pack(set(paths), 3, self.durations), self.pack(paths, 3, self.durations))

    def test_every_file_is_in_exactly_one_shard(self):
        paths = [*self.durations, "tests/test_new_file.py"]
        where = self.pack(paths, 3, self.durations)
        self.assertEqual(sorted(where), sorted(paths))
        self.assertTrue(all(i in range(3) for i in where.values()))

    def test_a_file_with_no_record_weighs_the_median(self):
        self.assertEqual(self.pack(["a.py", "b.py", "c.py"], 3, {"a.py": 1, "b.py": 7, "z.py": 9}),
                         {"b.py": 0, "c.py": 1, "a.py": 2})
        self.assertEqual(self.pack(["x.py", "y.py"], 2, {}), {"x.py": 0, "y.py": 1})

    def test_the_committed_data_packs_within_5_percent_of_even(self):
        for n in (2, 3, 4):
            with self.subTest(n=n):
                load = [0] * n
                for path, i in self.pack(self.durations, n, self.durations).items():
                    load[i] += self.durations[path]
                self.assertLessEqual(max(load), 1.05 * sum(load) / n, load)


class Budgets(unittest.TestCase):
    def test_every_timed_assert_scales_its_budget_by_the_machine(self):
        """AGENTS.md: a time budget is set on a laptop and multiplied by machine_scale(). SLOWER alone (3 under coverage,
        else 1) left fixed seconds that CI's runners, 2-3.5x slower, overran (#1184, #1188). An assert that names SLOWER
        names machine_scale() too on its line, or a `scale` taken from it."""
        timed, bare = re.compile(r"self\.assert\w*\(.*\bSLOWER\b"), []
        for name in sorted(os.listdir(TESTS)):
            if name.startswith("test_") and name.endswith(".py"):
                with open(os.path.join(TESTS, name), encoding="utf-8") as f:
                    bare += [f"{name}:{i}" for i, line in enumerate(f, 1) if timed.search(line)
                             and "machine_scale()" not in line and not re.search(r"\bscale\b", line)]
        self.assertEqual(bare, [])


class Umask(unittest.TestCase):
    def test_a_test_runs_under_umask_022_whatever_the_shell_had(self):
        mask = os.umask(0o022)
        os.umask(mask)
        self.assertEqual(mask, 0o022)


if __name__ == "__main__":
    unittest.main()
