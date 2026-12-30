"""tracekit report --sample (#1380): the runs worth reviewing, each with why, and some at random."""
import contextlib
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from test_report import _tamper_run_starts, _write_store  # noqa: E402
from tracekit import report as weekly, sample  # noqa: E402
from tracekit.format import canon  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402


def run(run_id, analyzes=None, findings=(), open_=False, **reasons):
    """A run as sample.measures gives it."""
    return {"tenant": "default", "run_id": run_id, "agent": run_id, "open": open_, "analyzes": analyzes,
            "findings": list(findings), "reasons": reasons}


EGRESS_SEEN = {"seen": ["pypi.org"], "bytes_out": 812, "by": ["an egress observer"], "asked": 0}
EGRESS_ASKED = {"seen": [], "bytes_out": 0, "by": [], "asked": 3}
AGENT = {"answered": 1, "approved": 1, "approvers": ["token:reviewer"]}


def gaps(n):
    return {"count": n, "kinds": {"tailer_lost": n}}


class Pick(unittest.TestCase):
    """sample.pick over measured runs: the split, the order of the reasons, ties and the seed."""

    def test_one_slot_in_five_is_random_and_one_at_least_from_two(self):
        self.assertEqual({n: sample.random_slots(n) for n in (1, 2, 4, 5, 9, 10, 15)},
                         {1: 0, 2: 1, 4: 1, 5: 1, 9: 1, 10: 2, 15: 3})

    def test_reasons_take_slots_in_order_and_the_rest_is_random(self):
        runs = [run("tokens", tokens={"tokens": 9, "cost": None, "currency": None, "unpriced": 0, "at_least": False}),
                run("files", files={"changes": 14}), run("longest", longest={"seconds": 60.0}),
                run("gappy", gaps=gaps(2)), run("asked", egress=EGRESS_ASKED), run("approved", agent_approver=AGENT),
                run("seen", egress=EGRESS_SEEN), run("clean-1"), run("clean-2"),
                run("findings-run", analyzes="found", findings=[("high", "TK-X208")]), run("found")]
        s = sample.pick(runs, 5, seed=1)
        self.assertEqual([(x["run_id"], x["picked_by"]) for x in s["picked"][:4]],
                         [("seen", "egress"), ("approved", "agent_approver"), ("gappy", "gaps"),
                          ("found", "findings")])
        self.assertEqual(s["picked"][4]["picked_by"], "random")
        self.assertEqual((s["candidates"], s["by_reason"], s["at_random"], s["findings_runs"], s["analysed"]),
                         (10, 4, 1, 1, 1))
        self.assertNotIn("findings-run", [x["run_id"] for x in s["picked"] + s["not_picked"]])
        self.assertEqual(s["picked"][3]["reasons"]["findings"],
                         {"high": 1, "medium": 0, "low": 0, "rules": ["TK-X208"]})
        # the extremes end round one; asked egress, after seen, opens round two
        self.assertEqual([x["run_id"] for x in sample.pick(runs, 10, seed=1)["picked"][4:8]],
                         ["files", "longest", "tokens", "asked"])

    def test_a_run_with_several_reasons_is_picked_once_and_lists_them_all(self):
        both = run("both", egress=EGRESS_SEEN, gaps=gaps(5))
        s = sample.pick([both, run("gappy", gaps=gaps(1)), run("clean")], 3, seed=1)
        self.assertEqual([(x["run_id"], x["picked_by"]) for x in s["picked"]],
                         [("both", "egress"), ("gappy", "gaps"), ("clean", "random")])
        self.assertEqual(sorted(s["picked"][0]["reasons"]), ["egress", "gaps"])
        self.assertIn("also: 5 gaps", sample.text(self.page(s)))

    def test_the_extremes_name_one_run_each(self):
        runs = [run(f"r{i}", files={"changes": i}) for i in range(1, 6)]
        s = sample.pick(runs, 2, seed=3)
        self.assertEqual(s["picked"][0]["run_id"], "r5")
        self.assertEqual(s["not_picked"], [])
        self.assertEqual(sum("files" in x["reasons"] for x in s["picked"]), 1)

    def test_ties_and_the_random_part_go_by_the_seeded_key_not_by_run_id_or_order(self):
        runs = [run(f"run-{i}", gaps=gaps(1)) for i in range(8)] + [run(f"clean-{i}") for i in range(8)]
        for seed in (0, 7, 2 ** 64 - 1):
            s = sample.pick(runs, 5, seed)
            self.assertEqual(s, sample.pick(list(reversed(runs)), 5, seed))
            want = sorted((x for x in runs if x["reasons"]), key=lambda x: sample.run_key(seed, "default", x["run_id"]))
            self.assertEqual([x["run_id"] for x in s["picked"][:4]], [x["run_id"] for x in want[:4]])
        key = hashlib.sha256(b"tracekit-sample\n7\ndefault\nrun-1").hexdigest()   # what printf | shasum gives
        self.assertEqual(sample.run_key(7, "default", "run-1"), key)
        self.assertNotEqual([x["run_id"] for x in sample.pick(runs, 5, 1)["picked"]],
                            [x["run_id"] for x in sample.pick(runs, 5, 2)["picked"]])

    def test_the_default_seed_is_drawn_with_secrets(self):
        with mock.patch.object(sample.secrets, "randbelow", return_value=4242) as draw:
            self.assertEqual(sample.pick([run("a")])["seed"], 4242)
        draw.assert_called_once_with(2 ** 32)

    def test_n_larger_than_the_candidates_lists_them_all(self):
        s = sample.pick([run("a", gaps=gaps(1)), run("b"), run("c", open_=True)], 10, seed=5)
        self.assertEqual(sorted(x["run_id"] for x in s["picked"]), ["a", "b", "c"])
        self.assertEqual(sample.pick([], 5, seed=5)["picked"], [])

    def test_inputs_change_with_what_the_pick_reads(self):
        a = sample.pick([run("a", gaps=gaps(1)), run("b")], 2, seed=1)["inputs"]
        self.assertEqual(a, sample.pick([run("a", gaps=gaps(1)), run("b")], 2, seed=9)["inputs"])
        self.assertNotEqual(a, sample.pick([run("a", gaps=gaps(2)), run("b")], 2, seed=1)["inputs"])

    def test_measures_reads_a_findings_run_and_its_signed_findings(self):
        def rec(seq, typ, data):
            return {"event": {"type": typ, "data": data, "ts": f"2026-12-11T10:00:0{seq}.000000Z", "run_seq": seq,
                              "run_id": "f"}}
        records = [rec(0, "run.registered", {"agent": {"name": "tracekit-analyze"}, "analyzes": "r"}),
                   rec(1, "review", {"verdict": {"kind": "finding", "rule": "TK-X211", "severity": "critical"}}),
                   rec(2, "review", {"verdict": {"kind": "finding", "rule": "TK-X201", "severity": "low"}})]
        tr = types.SimpleNamespace(reasons=types.SimpleNamespace(policies={}))
        m = sample.measures({"agent": "tracekit-analyze", "state": "final"}, ("default", "f"), records, records, [],
                            tr)
        self.assertEqual((m["analyzes"], m["findings"], m["reasons"]), ("r", [("high", "TK-X211"),
                                                                              ("low", "TK-X201")], {}))

    @staticmethod
    def page(s):
        return {"sample": s, "window": {"since": "2026-12-04T10:00:00Z", "until": "2026-12-11T10:00:00Z"},
                "source": "DIR/store", "tenant": None, "runs": [], "alerts": [],
                "store": {"verdict": "verified", "detail": "", "newer": 0}}


POLICY = """description: sample test
tools:
  ship: payment
flag:
  - {id: T-NET, tool: WebFetch, pattern: '^', reason: fetching, label: egress}
ask:
  - id: T-AGENT
    tool: ship
    pattern: '^'
    reason: shipping
    approval:
      agent:
        mode: enforce
        allow:
          fields:
            target: {type: string}
"""


UNTIL = "2100-01-01"   # --sample cuts the window to whole seconds: now's would leave out a store written this second


class SampleStore(unittest.TestCase):
    """--sample over a real store: a run each with data seen leaving the machine, an egress call asked, a hold an agent
    approver answered and a gap, plain runs, an open one and an edited one."""

    @classmethod
    def setUpClass(cls):
        cls.dir = d = tempfile.mkdtemp(dir="/tmp" if os.path.isdir("/tmp") else None)
        cls.addClassCleanup(shutil.rmtree, d, True)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write(POLICY)
        agent, observer = CallerIdentity("token", "reviewer", True), CallerIdentity("mtls", "spiffe://t/egress", True)
        ids = cls.ids = {}

        def setup(signer, rpc):
            def start(name):
                r = rpc("register_run", {"agent": {"name": name}})
                ids[name] = r["run_id"]
                return {"run_id": r["run_id"], "run_token": r["run_token"]}

            def call(r, seq, tool, args, done=True):
                dec = rpc("decide", {**r, "stream": "hook", "client_seq": seq, "tool_call_id": f"c{seq}",
                                     "tool": tool, "args": args, "args_source": "parsed"})
                if done:
                    rpc("complete", {**r, "stream": "hook", "client_seq": seq + 1, "tool_call_id": f"c{seq}",
                                     "status": "ok", "decision_id": dec["decision_id"],
                                     "args_digest": canon.event_hash({"tool": tool, "args": args})})

            for name in ("fetcher", "asker"):
                r = start(name)
                call(r, 0, "WebFetch", {"url": "https://pypi.org/simple/"})
                if name == "fetcher":
                    now = time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime())
                    signer.call(observer, "observe_effect", {"request_id": "obs", "instance": "obs-1", "effects": [
                        {**r, "kind": "net", "host": "pypi.org", "port": 443, "bytes_out": 812, "bytes_in": 4000,
                         "connections": 1, "first_ts": now, "last_ts": now}]})
                rpc("close_run", r)
            r = start("approved")
            call(r, 0, "ship", {"target": "staging"}, done=False)
            aid = rpc("approval_request", {**r, "tool_call_id": "c0"})["approval_id"]
            signer.call(agent, "approval_decide", {"request_id": "answer", "approval_id": aid, "decision": "approve"})
            rpc("close_run", r)
            r = start("gappy")
            call(r, 0, "Read", {"file_path": "a"}, done=False)
            call(r, 2, "Read", {"file_path": "b"}, done=False)   # client_seq 1 never came: a gap
            rpc("close_run", r)
            for name in ("plain-1", "plain-2", "tampered", "still-open"):
                r = start(name)
                call(r, 0, "Read", {"file_path": "README.md"})
                if name != "still-open":
                    rpc("close_run", r)

        _write_store(d, setup, policy=policy,
                     approvals={"self_approval": "allow", "approvers": ["uid:990001"],
                                "persons": {"uid:990001": "alice"}, "agents": ["token:reviewer"],
                                "person_wait_s": 0},
                     authorize={"token:reviewer": sorted(svc.AGENT_METHODS),
                                "mtls:spiffe://t/egress": ["observe_effect", "register_run"]})
        _tamper_run_starts(d, ["tampered"])

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = weekly.main(["--data-dir", self.dir, "--until", UNTIL, *args])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_the_pick_its_reasons_and_what_is_listed_apart(self):
        code, out, _ = self.main("--sample", "4", "--seed", "11")
        self.assertEqual(code, 1, out)   # the edited run fails, as with report
        ids = self.ids
        picked = [line.split()[1] for line in out.splitlines() if line[:3] in ("1. ", "2. ", "3. ", "4. ")]
        self.assertEqual(picked[:3], ["fetcher", "approved", "gappy"])
        self.assertIn("data seen leaving the machine: pypi.org, 812 bytes out (reported by an egress observer); and "
                      "1 call labelled egress ran", out)
        self.assertIn("an agent approver, token:reviewer (attested), gave the first answer to 1 held call: "
                      "approved 1", out)
        self.assertIn("1 gap (signed records that something may be missing): client_counter_gap 1", out)
        self.assertIn(f"   open: tracekit postmortem {ids['fetcher']} --data-dir {shlex.quote(self.dir)}", out)
        self.assertIn(f"FAILED   run {ids['tampered']}", out)
        self.assertNotIn(f"run {ids['tampered']}\n", out)   # never picked
        self.assertIn("1 call labelled egress ran (asked: no observer or sensor reported a host for it)", out)
        self.assertIn("findings: 0 of 7 analysed", out)

    def test_the_same_pick_line_gives_the_same_pick(self):
        code, out, _ = self.main("--sample", "--seed", "5")
        again = next(line for line in out.splitlines() if line.startswith("Same pick: "))
        argv = shlex.split(again[len("Same pick: "):])
        self.assertEqual(argv[:2], ["tracekit", "report"])
        _, json_out, _ = self.main("--json", *argv[4:])   # the window spelled out, without --data-dir DIR
        s = json.loads(json_out)["sample"]
        self.assertIn(f"seed 5, inputs {s['inputs']})", out)
        for x in s["picked"]:
            self.assertIn(f"  run {x['run_id']}", out)
        self.assertEqual(self.main(*argv[4:])[1], out)

    def test_the_pick_is_the_same_under_another_hash_seed(self):
        picks = []
        for hash_seed in ("1", "2"):
            p = subprocess.run([sys.executable, "-m", "tracekit", "report", "--data-dir", self.dir, "--sample",
                                "--seed", "9", "--until", UNTIL, "--json"], capture_output=True, text=True,
                               timeout=120, cwd=ROOT, env={**os.environ, "PYTHONHASHSEED": hash_seed})
            self.assertEqual(p.returncode, 1, p.stderr)
            picks.append(json.loads(p.stdout)["sample"])
        self.assertEqual(picks[0], picks[1])

    def test_options_it_refuses(self):
        for args, said in ((["--sample", "0"], "--sample takes N of 1 or more"),
                           (["--sample", "--content"], "--sample reads no call content"),
                           (["--seed", "3"], "--seed is for --sample"),
                           (["--sample", "--seed", str(2 ** 64)], "--seed is for --sample"),
                           (["--sample", "--data"], "not allowed with argument"),
                           (["--sample", "--share"], "not allowed with argument")):
            code, _, err = self.main(*args)
            self.assertEqual(code, 2, args)
            self.assertIn(said, err)

    def test_it_reads_no_call_content_from_the_dev_store(self):
        with mock.patch.object(weekly, "store_config", return_value={"data_dir": self.dir}), \
                mock.patch.object(weekly.view, "dev_content_source", return_value=None) as source, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            weekly.main(["--sample", "--seed", "1"])
            source.assert_not_called()
            weekly.main([])
            source.assert_called_once()   # what --sample leaves out
