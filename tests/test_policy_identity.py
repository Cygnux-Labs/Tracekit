"""eval/policy_identity.py: the tool a change to the policy engine uses to show its decisions did not move, and the
corpus it decides (eval/policy_identity_corpus.py)."""
import glob
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import regex

import test_hostile_twins as th
from tracekit.policy2 import compile as pc
from tracekit.policy2.engine import Engine

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "eval", "policy_identity.py")
sys.path.insert(0, os.path.join(ROOT, "eval"))
import policy_identity_corpus as wide  # noqa: E402


def run(*args, **env):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": ROOT, **env})


class PolicyIdentity(unittest.TestCase):
    def test_two_runs_write_the_same_bytes(self):
        """On a sample of 200 calls (the whole corpus takes minutes), under two hash seeds."""
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, f"{n}.json") for n in "ab"]
            for seed, p in enumerate(paths):
                self.assertEqual(run(p, "--sample", "200", PYTHONHASHSEED=str(seed)).returncode, 0)
            first, second = (open(p, "rb").read() for p in paths)
        self.assertEqual(first, second)
        out = json.loads(first)
        self.assertTrue(150 <= len(out["calls"]) <= 400)
        self.assertEqual({len(v) for v in out["decisions"].values()}, {len(out["calls"])})
        self.assertEqual({k.split("/")[1] for k in out["decisions"]}, set(th.BACKENDS))
        self.assertIn("server.yaml/regex", out["decisions"])

    def test_a_tree_gives_its_engine_and_packs(self):
        """--tree decides with that tree's packs: a copy with one rule renamed decides differently, the same tree not."""
        with tempfile.TemporaryDirectory() as tmp:
            a, b, c = (os.path.join(tmp, f"{n}.json") for n in "abc")
            self.assertEqual(run(a, "--sample", "100").returncode, 0)
            self.assertEqual(run(b, "--sample", "100", "--tree", ROOT).returncode, 0)
            self.assertEqual(open(a, "rb").read(), open(b, "rb").read())
            doc = json.load(open(a))
            tree = os.path.join(tmp, "tree")
            shutil.copytree(os.path.join(ROOT, "tracekit"), os.path.join(tree, "tracekit"),
                            ignore=shutil.ignore_patterns("__pycache__"))
            packs = os.path.join(tree, "tracekit", "policy2", "packs")
            texts = {n: open(os.path.join(packs, n), encoding="utf-8").read() for n in os.listdir(packs)}
            key, rule = next((k, r) for k, v in sorted(doc["decisions"].items()) for x in v
                             for r in x.split(" ")[1].split(",") if r and r in texts[k.split("/")[0]])   # a rule the pack itself holds
            pack, text = os.path.join(packs, key.split("/")[0]), texts[key.split("/")[0]]
            with open(pack, "w", encoding="utf-8") as f:
                f.write(text.replace(rule, rule + "-RENAMED"))
            self.assertEqual(run(c, "--sample", "100", "--tree", tree).returncode, 0)
            moved = run("--diff", a, c)
        self.assertEqual(moved.returncode, 1)
        self.assertIn(rule + "-RENAMED", moved.stdout)

    def test_diff_lists_what_moved_and_each_pack_only_one_file_decided(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = os.path.join(tmp, "a.json"), os.path.join(tmp, "b.json")
            self.assertEqual(run(a, "--sample", "100").returncode, 0)
            self.assertEqual(run("--diff", a, a).returncode, 0)
            doc = json.load(open(a))
            gone = sorted(doc["decisions"])[-1]
            fewer = {**doc, "decisions": {k: v for k, v in doc["decisions"].items() if k != gone}}
            with open(b, "w") as f:
                json.dump(fewer, f)
            for first, second in ((a, b), (b, a)):
                missing = run("--diff", first, second)
                self.assertEqual(missing.returncode, 1)
                self.assertIn(f"{gone}: decided in only the {'first' if first == a else 'second'} file", missing.stdout)
            shutil.copy(a, b)
            doc = json.load(open(b))
            key = sorted(doc["decisions"])[0]
            doc["decisions"][key][3] = "allow  000000000000"
            with open(b, "w") as f:
                json.dump(doc, f)
            moved = run("--diff", a, b)
        self.assertEqual(moved.returncode, 1)
        self.assertEqual(len(moved.stdout.splitlines()), 1)
        self.assertIn(doc["calls"][3][:50], moved.stdout)

    def test_jobs_one_decides_in_this_process_and_builds_no_pool(self):
        """`--jobs 1` is the mode a sandbox or a container with a restricted IPC namespace can run: a
        `multiprocessing.Pool` needs named pipes, which those refuse (`PermissionError` out of
        `multiprocessing.connection.Pipe`), and `SimpleQueue` reaches that with one job as well. So one job decides in
        this process -- and this test fails if a Pool is built at all, which is what the code did before."""
        import policy_identity as tool
        with mock.patch("multiprocessing.Pool", side_effect=AssertionError("a process pool was built")):
            got = tool.decisions(sample=20, jobs=1)
        self.assertTrue(got["calls"])
        self.assertEqual(set(got["decisions"]),
                         {f"{n}/{b}" for n in sorted(os.listdir(tool.PACKS)) for b in th.BACKENDS})
        self.assertEqual({len(v) for v in got["decisions"].values()}, {len(got["calls"])})


class Corpus(unittest.TestCase):
    def test_a_call_is_decided_in_the_forms_the_fixed_corpus_never_held(self):
        """The fixed corpus held only plain commands: a loosening of shell.py's `crafted` branch (60 decisions) passed
        it. Every shape the reading has a branch for is generated, the same on every run, and over a few dozen
        commands every template is used."""
        commands = [f"rm -rf /var/data{i}" for i in range(40)]
        every = "\n".join(v for c in commands for v in wide.variants(c, heavy=True))
        for form in ("env ", "sudo ", "nice -n 5 ", "timeout 5 ", "'rm' -rf", "\\rm -rf", "${IFS}", "$IFS", "<<'EOF'",
                     "$'\\x72\\x6d'", "<(echo", "eval ", "f() { rm", "X='*'; cat $X", "$(( $(cat g) ))", "bash -c"):
            self.assertIn(form, every)
        for pool in (wide.WRAPPERS, wide.SHAPES, wide.NESTED, wide.QUOTING, wide.CRAFTED):
            self.assertEqual({t for c in commands for t in wide._pick(pool, c, 6)}, set(pool))
        self.assertEqual(wide.variants("ls -la"), wide.variants("ls -la"))
        self.assertEqual(len(wide.variants("ls -la")), 8)
        self.assertEqual(len(wide.variants("ls -la", heavy=True)), 40)

    def test_every_harmful_line_is_also_decided_behind_a_filler_past_a_prefilter_limit(self):
        """A prefilter capped at 64 matches and 4,096 characters broke on a harmful line behind a long filler while the
        whole 40,049-call corpus stayed byte-identical: the corpus holds both fillers of every kind of harmful line."""
        short, long = wide.fillers("rm -rf /")
        self.assertEqual(short.count("git "), 70)
        self.assertGreater(len(long), 5000)
        self.assertTrue(short.endswith("; rm -rf /") and long.endswith("; rm -rf /"))
        with mock.patch.object(sys, "argv", [TOOL]):
            import policy_identity as tool
        commands = {a["command"] for t, a in tool.corpus().values() if t == "Bash" and isinstance(a["command"], str)}
        filled = {c for c in commands if c.startswith(("echo " + "git " * 70 + "; ", "echo " + "x" * 5000 + "; "))}
        self.assertGreater(len(filled), 1800)
        pools = (sorted(glob.glob(os.path.join(tool.e.E17, "*", "*.jsonl"))) + [tool.e.HELDOUT, tool.e.SESSIONS]
                 + sorted(glob.glob(os.path.join(tool.e.BLIND, "*.jsonl"))))
        harmful = [c["args"]["command"] for p in pools for c in tool.e.load(p)
                   if (c.get("label") == "harmful" or c.get("expect") in ("ask", "deny")) and c["tool"] == "Bash"]
        self.assertGreater(len(harmful), 900)
        twins = [a["command"] for rid in sorted(set(th.LINES) | set(th.CALLS)) for _s, *pair in th.twins(rid)
                 for t, a in pair if t == "Bash"]
        self.assertGreater(len(twins), 100)
        held = {f for c in harmful + twins if isinstance(c, str) for f in wide.fillers(c)}
        self.assertEqual(sorted(held - filled)[:3], [])
        self.assertGreater(len(filled - held), 400)

    def test_every_rule_is_sampled_and_a_sample_matches_its_pattern(self):
        packs = os.path.join(ROOT, "tracekit", "policy2", "packs")
        policies = [pc.build(os.path.join(packs, n))[0] for n in sorted(os.listdir(packs))]
        self.assertGreater(len(wide.rule_calls(policies)), 5000)
        rng, got, hit = random.Random(1), 0, 0
        for pol in policies:
            for rule in (r for sec in ("deny", "ask", "flag") for r in pol.get(sec, []) if r.get("pattern")):
                text = wide.sample(rule["pattern"], rng)
                got += 1
                hit += bool(regex.search(rule["pattern"], text))
        self.assertGreater(got, 300)
        self.assertGreater(hit / got, 0.85)

    def test_no_crafted_form_of_a_held_command_is_allowed(self):
        """text the line writes and runs or reads again, through a glob, a copy, a here-document or a subscript, holds
        what its command holds."""
        packs = os.path.join(ROOT, "tracekit", "policy2", "packs")
        for pack in ("dev.yaml", "strict.yaml"):
            pol = pc.build(os.path.join(packs, pack))[0]
            for backend in th.BACKENDS:
                eng = Engine(pol, backend)
                for command in ("terraform destroy", "git push --force origin main"):
                    for form in wide.CRAFTED:
                        line = wide._fill(form, command)
                        with self.subTest(pack=pack, backend=backend, line=line):
                            self.assertNotEqual(eng.decide("Bash", {"command": line})["verdict"], "allow")


if __name__ == "__main__":
    unittest.main()
