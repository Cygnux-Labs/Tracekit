"""`tracekit postmortem` (#1382): a run that ended without finishing, over a real signer's store, without a socket. A
run killed mid-call, beside runs that finished; one whose last record is the newest in the log; one the signer closed
for being idle; and one whose last records no checkpoint covers yet."""
import contextlib
import io
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_signer_service import tmpdir  # noqa: E402
from tracekit import postmortem  # noqa: E402
from tracekit.format import canon  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402

POLICY = """description: postmortem test
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
"""
AGENT = CallerIdentity("uid", "501", True)


class Store:
    """A real SignerService over a scratch data dir, called as the hook calls it (no socket): `run()` registers a run,
    `call(run, ...)` decides a call and, with `result`, completes it; `hold(run, ...)` decides one the policy holds and
    asks for its approval, which nobody answers; with `vault`, `read(run)` reads its first call from the content vault,
    as the viewer does."""

    def __init__(self, case, idle_s=svc.IDLE_S, vault=False):
        self.dir = tmpdir(case)
        policy = os.path.join(self.dir, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write(POLICY)
        self.cfg = {"data_dir": os.path.join(self.dir, "data")}
        self.signer = svc.SignerService(self.cfg["data_dir"], policy=svc.load_policy(policy), grace_s=0,
                                        idle_s=idle_s, approvals={"self_approval": "allow"},
                                        **({"content": {**svc.CONTENT, "retain": True},
                                            "authorize": {"uid:501": sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ})}}
                                           if vault else {}))
        case.addCleanup(self.signer.close)
        self.seq = {}

    def rpc(self, method, fields):
        return self.signer.call(AGENT, method, {"request_id": os.urandom(8).hex(), **fields})

    def run(self, agent="claude-code"):
        r = self.rpc("register_run", {"agent": {"name": agent}})
        run = {"run_id": r["run_id"], "run_token": r["run_token"]}
        self.seq[run["run_id"]] = 0
        return run

    def read(self, run_id):
        return self.signer.call(AGENT, "content_get", {"run_id": run_id, "seqs": [1], "purpose": "test"})

    def _next(self, run):
        n = self.seq[run["run_id"]]
        self.seq[run["run_id"]] = n + 1
        return n

    def call(self, run, tcid, tool, args, result=True, changed=()):
        d = self.rpc("decide", {**run, "stream": "hook", "client_seq": self._next(run), "tool_call_id": tcid,
                                "tool": tool, "args": args, "args_source": "parsed"})
        if changed:
            self.rpc("observe_workspace", {**run, "stream": "hook", "client_seq": self._next(run), "tool_call_id": tcid,
                                           "scan": "git", "changes": [{"op": "modified", "path": p, "size": 1}
                                                                      for p in changed]})
        if result:
            self.rpc("complete", {**run, "stream": "hook", "client_seq": self._next(run), "tool_call_id": tcid,
                                  "status": "ok", "decision_id": d["decision_id"],
                                  "args_digest": canon.event_hash({"tool": tool, "args": args})})
        return d

    def hold(self, run, tcid):
        self.assert_ask(self.call(run, tcid, "pay", {"cents": 500}, result=False))
        return self.rpc("approval_request", {**run, "tool_call_id": tcid})["approval_id"]

    @staticmethod
    def assert_ask(d):
        assert d["decision"] == "ask", d

    def finished(self):
        """A run of one call that its agent closed, finalised."""
        run = self.run("codex")
        self.call(run, "x1", "Read", {"file_path": "README.md"})
        self.rpc("close_run", run)
        self.settle()
        return run["run_id"]

    def settle(self, idle=False):
        """The signer's sweep (with `idle`: as if every run had been quiet past its idle timeout) until no run is left
        closing, then a checkpoint of everything recorded."""
        for _ in range(3):
            self.signer.sweep(time.monotonic() + (self.signer.idle_s + 1 if idle else 0))
        self.signer.checkpoint()

    def records(self):
        return [(x["event"]["run_id"], x["event"]["type"]) for x in self.signer.log.storage.iter_range(0, sys.maxsize)]


class Postmortem(unittest.TestCase):
    def killed_mid_call(self, s):
        """A run that read a file, edited it, had a payment held that nobody answered, then started pytest and went
        quiet before its result: the agent killed mid-call."""
        run = s.run()
        s.call(run, "c1", "Read", {"file_path": "pager.py"})
        s.call(run, "c2", "Edit", {"file_path": "pager.py", "old_string": "a", "new_string": "b"},
               changed=("pager.py",))
        aid = s.hold(run, "c3")
        s.call(run, "c4", "Bash", {"command": "pytest -q"}, result=False)
        return run["run_id"], aid

    def test_a_run_killed_mid_call_names_its_last_calls_and_the_hold_nobody_answered(self):
        s = Store(self)
        done = s.finished()
        killed, aid = self.killed_mid_call(s)
        later = s.finished()   # newer records in the log: the killed run's silence is read from them
        listed = postmortem.listing(s.cfg, silent_s=0)
        self.assertEqual(listed["store"]["verdict"], "verified")
        self.assertEqual([(x["run_id"], x["ending"], x["unanswered"]) for x in listed["runs"]], [(killed, "silent", 1)])
        self.assertNotIn(done, json.dumps(listed))
        self.assertNotIn(later, json.dumps(listed))
        self.assertIn("still open, silent for", listed["runs"][0]["how"])
        # the threshold: an hour of silence is more than this run's
        self.assertEqual(postmortem.listing(s.cfg, silent_s=3600)["runs"], [])

        rep = postmortem.account(s.cfg, killed)
        self.assertEqual((rep["verdict"], rep["covered"], rep["records"]), ("verified", rep["records"], rep["records"]))
        self.assertEqual([(c["call"], c["decision"], c["hold"], c["result"], c["files"]) for c in rep["calls"]], [
            ("Read", "allowed", None, True, 0), ("Edit", "allowed", None, True, 1),
            ("pay", "held", "not answered", False, 0), ("Bash", "allowed", None, False, 0)])
        self.assertEqual([u["approval_id"] for u in rep["unanswered"]], [aid])
        self.assertEqual(rep["files"]["modified"], 1)
        out = postmortem.text(rep)
        self.assertIn("All ", out)
        self.assertIn("Bash · allowed · no result recorded", out)
        self.assertIn("pay · held, not answered · no result: it never ran", out)
        self.assertIn(postmortem.QUIET, out)
        self.assertIn(f"Held calls nobody answered: 1: pay (approval {aid})", out)
        self.assertIn("Files the hook reported changed: 1 (1 modified), the hook's word", out)
        self.assertNotIn("crash", out.lower())   # how long it was silent, never why: a long build is quiet too
        self.assertEqual(postmortem.account(s.cfg, done)["ending"], "finished")

    def test_a_run_killed_mid_call_with_nothing_after_it_in_the_log_is_listed(self):
        """The dev signer exits after TRACEKIT_DEV_IDLE without writing anything, so the run whose agent stopped is
        often the newest thing in the log: its silence isn't known from the records, and it is listed all the same."""
        s = Store(self)
        s.finished()
        killed, _ = self.killed_mid_call(s)
        s.signer.checkpoint()   # a note, not a record: the killed run's last record stays the log's newest
        self.assertEqual(s.records()[-1][0], killed)
        [row] = postmortem.listing(s.cfg)["runs"]   # the default threshold: ten minutes
        self.assertEqual((row["run_id"], row["ending"], row["silent_s"]), (killed, "unknown", None))
        self.assertIn(postmortem.UNKNOWN, row["how"])
        rep = postmortem.account(s.cfg, killed)
        self.assertEqual(rep["ending"], "unknown")
        self.assertIn(postmortem.UNKNOWN, postmortem.text(rep))

    def test_reading_a_run_after_it_went_quiet_doesnt_make_it_seem_quiet_only_since(self):
        """Reading a run's calls (the viewer, tracekit report, this command's own account) signs a content.accessed:
        counted, it would make the killed run silent only since it was read, and leave it out of the list."""
        s = Store(self, vault=True)
        s.finished()
        killed, _ = self.killed_mid_call(s)
        s.read(killed)
        s.signer.checkpoint()
        self.assertEqual(s.records()[-1][1], "content.accessed")
        [row] = postmortem.listing(s.cfg)["runs"]   # the default threshold: ten minutes
        self.assertEqual((row["run_id"], row["ending"], row["silent_s"]), (killed, "unknown", None))
        self.assertIn(postmortem.UNKNOWN_READ, row["how"])
        s.finished()   # a newer record that isn't a read: the silence is measured again, up to it
        [row] = postmortem.listing(s.cfg, silent_s=0)["runs"]
        self.assertEqual((row["run_id"], row["ending"]), (killed, "silent"))
        self.assertIn("silent for at least", row["how"])

    def test_a_run_the_signer_closed_for_being_idle_counts_with_its_final_record(self):
        s = Store(self, idle_s=60)
        run = s.run()
        s.call(run, "c1", "Bash", {"command": "pytest -q"}, result=False)
        s.settle(idle=True)
        types = [t for r, t in s.records() if r == run["run_id"]]
        self.assertIn("run.closing", types)
        self.assertEqual(types[-1], "run.final")
        [row] = postmortem.listing(s.cfg, silent_s=3600)["runs"]   # its silence doesn't matter: the signer closed it
        self.assertEqual((row["run_id"], row["ending"]), (run["run_id"], "idle"))
        self.assertIn("closed by the signer at", row["how"])
        self.assertIn("for being idle", row["how"])
        self.assertIn("the agent never closed it", row["how"])
        rep = postmortem.account(s.cfg, run["run_id"])
        self.assertEqual((rep["verdict"], rep["ending"]), ("verified", "idle"))
        self.assertEqual([(c["call"], c["result"]) for c in rep["calls"]], [("Bash", False)])
        self.assertIn("makes a bundle of it, for", postmortem.text(rep))   # closed: not "as it stands"

    def test_records_no_checkpoint_covers_yet_are_shown_as_recorded_not_verified(self):
        s = Store(self)
        s.finished()
        run = s.run()
        s.call(run, "c1", "Read", {"file_path": "pager.py"})
        s.signer.checkpoint()
        s.signer.checkpoint = lambda: True   # the signer stops signing notes, as one killed before its next note
        s.call(run, "c2", "Bash", {"command": "pytest -q"}, result=False)
        rep = postmortem.account(s.cfg, run["run_id"])
        self.assertEqual(rep["verdict"], "verified")
        self.assertLess(rep["covered"], rep["records"])
        self.assertEqual([(c["call"], c["verified"]) for c in rep["calls"]], [("Read", True), ("Bash", False)])
        out = postmortem.text(rep)
        self.assertIn(f"Verified up to record {rep['covered']} of {rep['records']} records", out)
        self.assertIn(f"{postmortem.NOT_COVERED}, so shown as recorded, not verified", out)
        self.assertIn(f"Bash · allowed · no result recorded ({postmortem.NOT_COVERED})", out)

    def test_a_run_no_checkpoint_covers_is_pending_and_none_of_it_is_said_verified(self):
        s = Store(self)
        s.signer.checkpoint = lambda: True   # no note at all
        run = s.run()
        s.call(run, "c1", "Bash", {"command": "pytest -q"}, result=False)
        rep = postmortem.account(s.cfg, run["run_id"])
        self.assertEqual((rep["verdict"], rep["covered"]), ("pending", 0))
        self.assertTrue(all(not c["verified"] for c in rep["calls"]))
        out = postmortem.text(rep)
        self.assertIn("None of its", out)
        self.assertNotIn("Verified", out)

    def test_the_command(self):
        s = Store(self)
        s.finished()
        killed, _ = self.killed_mid_call(s)
        s.finished()
        s.signer.close()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(postmortem.main(["--data-dir", s.cfg["data_dir"], "--silent", "0s"]), 0)
        self.assertIn(f"claude-code {killed}: still open, silent for", out.getvalue())
        self.assertIn(f"`tracekit postmortem RUN --data-dir {s.cfg['data_dir']}`", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(postmortem.main([killed, "--data-dir", s.cfg["data_dir"], "--json"]), 0)
        self.assertEqual(json.loads(out.getvalue())["run_id"], killed)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(postmortem.main(["no-such-run", "--data-dir", s.cfg["data_dir"]]), 2)
        self.assertIn("no run no-such-run", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            postmortem.main(["--silent", "soon"])
        self.assertEqual([postmortem._seconds(v) for v in ("90s", "10m", "2h", "1d", "1.5m")],
                         [90, 600, 7200, 86400, 90])


if __name__ == "__main__":
    unittest.main()
