"""The app's word that its own prompt allowed a held call (ext approval.harness, format 1.9.0): `complete`'s `app_allowed`.
A same-user signer records it in place of the call's executed_against_policy gap; it is never an approval, and any other
signer or other call keeps the gap."""
import json
import os
import shutil
import unittest
from unittest import mock

from test_bundle_v2 import harness_data
from test_reviews import AGENT, ME, Signed
from test_run_conditions import POL, engine
from tracekit import view
from tracekit.format.canon import event_hash
from tracekit.signer import service as svc
from tracekit.signer.pipeline import APP_RAN
from tracekit.signer.rpc_schema import RPCError
from tracekit.verify import v2

ARGS = {"code": "print(1)"}   # the coding pack holds an ipython call (TK-A063)
CLAIM = {"harness": "claude-code", "via": "prompt"}


class AppApproval(Signed):
    def setUp(self):
        super().setUp()
        self.s.close()
        coding = svc.load_policy(os.path.join(os.path.dirname(svc.DEFAULT_POLICY), "coding.yaml"))
        self.s = svc.SignerService(os.path.join(self.dir, "data2"), coding, grace_s=0, fsck_every_s=0,
                                   analyzers=[f"uid:{AGENT.subject}"])
        self.addCleanup(self.s.close)

    def held_run(self, who=ME, claim=CLAIM, tool="ipython", args=ARGS):
        """A run whose call of `tool` was decided and then completed with the hook's claim `claim`, and its records."""
        run = self.register(who)
        d = self.call(who, "decide", **run, stream="s", client_seq=0, tool_call_id="tc-1", tool=tool,
                      args_source="parsed", args=args)
        self.call(who, "complete", **run, stream="s", client_seq=1, tool_call_id="tc-1", decision_id=d["decision_id"],
                  args_digest=event_hash({"tool": tool, "args": args}), status="ok", **({"app_allowed": claim} if claim else {}))
        self.call(who, "close_run", **run)
        return run, d["decision"], [r["event"] for r in self.s.log.storage.iter_run("default", run["run_id"])]

    def held_and_ran(self, who=ME):
        """A held call (its approval requested) that ran after the app's prompt allowed it: the run, its approval's id."""
        run = self.register(who)
        d = self.call(who, "decide", **run, stream="s", client_seq=0, tool_call_id="tc-1", tool="ipython",
                      args_source="parsed", args=ARGS)
        aid = self.call(who, "approval_request", **run, tool_call_id="tc-1")["approval_id"]
        self.call(who, "complete", **run, stream="s", client_seq=1, tool_call_id="tc-1", decision_id=d["decision_id"],
                  args_digest=event_hash({"tool": "ipython", "args": ARGS}), status="ok", app_allowed=CLAIM)
        return run, aid

    def records(self, run):
        return [r["event"] for r in self.s.log.storage.iter_run("default", run["run_id"])]

    @staticmethod
    def shape(events):
        return [(e["type"], e["data"].get("kind") or e["data"].get("name") or e["data"].get("trigger")) for e in events]

    def test_a_same_user_signer_records_the_apps_word_in_place_of_the_gap(self):
        run, decision, events = self.held_run()
        self.assertEqual(decision, "ask")
        [e] = [e for e in events if e["type"] == "ext"]
        self.assertEqual((e["source"], e["tool_call_id"], e["data"]), ("signer", "tc-1", harness_data(tool_call_id="tc-1")))
        types = [t for t, _ in self.shape(events)]
        self.assertNotIn("capture.gap", types)
        self.assertNotIn("incident.opened", types)
        self.assertFalse([t for t in types if t.startswith("approval")], types)   # the app's word is no approval
        self.assertLess(types.index("ext"), types.index("tool.result"))
        out, trust = self.export(run)
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)
        lines = {c["check"]: c for c in rep.checks}
        self.assertEqual(lines["app approvals"]["status"], "pass")
        self.assertNotIn("policy", lines)   # no call ran against a deny or an unapproved ask: the record says who allowed it

    def test_the_hold_of_a_call_that_ran_in_place_is_closed_and_cannot_be_approved_later(self):
        run, aid = self.held_and_ran()
        events = self.records(run)
        types = [e["type"] for e in events]
        [closed] = [e for e in events if e["type"] == "approval.abandoned"]
        self.assertEqual((closed["data"], closed["source"], closed["tool_call_id"]), ({"approval_id": aid, "reason": APP_RAN},
                                                                                       "signer", "tc-1"))
        self.assertLess(types.index("ext"), types.index("approval.abandoned"))
        self.assertLess(types.index("approval.abandoned"), types.index("tool.result"))
        self.assertEqual(self.s.log.approvals[aid]["state"], "expired")
        self.assertEqual([a for a in self.s.call(ME, "approval_list", {})["approvals"] if a["state"] == "requested"], [])
        with self.assertRaises(RPCError) as refused:
            self.call(ME, "approval_decide", approval_id=aid, decision="approve")
        self.assertEqual((refused.exception.code, refused.exception.message), ("approval_not_pending", APP_RAN))
        self.assertEqual(len([e for e in self.records(run) if e["type"] == "approval"]), 0)   # nothing was answered
        self.call(ME, "close_run", **run)
        out, trust = self.export(run)
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)

    def test_the_closed_hold_stays_closed_when_the_signer_restarts(self):
        run, aid = self.held_and_ran()
        data = os.path.join(self.dir, "data2")
        self.s.close()
        for snaps in (False, True):   # restarted from its snapshot, then from the log alone
            if snaps:
                shutil.rmtree(os.path.join(data, "store", "snapshots"), True)
            self.s = svc.SignerService(data, grace_s=0, fsck_every_s=0, analyzers=[f"uid:{AGENT.subject}"])
            self.assertEqual(self.s.log.storage.snapshot is None, snaps)
            self.assertTrue(self.s.log.approvals[aid]["app_ran"])
            self.s.close()
        self.s = svc.SignerService(data, grace_s=0, fsck_every_s=0, analyzers=[f"uid:{AGENT.subject}"])
        with self.assertRaises(RPCError) as refused:
            self.call(ME, "approval_decide", approval_id=aid, decision="approve")
        self.assertEqual(refused.exception.message, APP_RAN)

    def test_a_signer_that_is_not_same_user_leaves_the_hold_waiting(self):
        run, aid = self.held_and_ran(AGENT)
        self.assertEqual(self.s.log.approvals[aid]["state"], "requested")
        self.assertNotIn("approval.abandoned", [e["type"] for e in self.records(run)])

    def test_without_the_claim_the_call_ran_against_its_hold(self):
        _, _, events = self.held_run(claim=None)
        self.assertEqual([k for t, k in self.shape(events) if t == "capture.gap"], ["executed_against_policy"])

    def test_a_signer_that_is_not_same_user_keeps_the_gap_and_its_incident(self):
        _, _, claimed = self.held_run(AGENT)
        _, _, plain = self.held_run(AGENT, claim=None)
        self.assertEqual([k for t, k in self.shape(claimed) if t == "capture.gap"], ["executed_against_policy"])
        [e] = [e for e in claimed if e["type"] == "ext"]
        self.assertFalse(e["data"]["in_place_of_gap"])
        self.assertEqual([x for x in self.shape(claimed) if x[0] != "ext"], self.shape(plain))   # nothing else differs

    def test_a_claim_for_a_call_that_was_never_held_changes_nothing(self):
        for tool, args in (("read_file", {}), ("ls", {})):
            with self.subTest(tool):
                _, decision, claimed = self.held_run(tool=tool, args=args)
                _, _, plain = self.held_run(tool=tool, args=args, claim=None)
                self.assertNotEqual(decision, "ask")
                self.assertEqual(self.shape(claimed), self.shape(plain))
        # a denied call: the claim does not turn its gap into the app's word
        _, decision, claimed = self.held_run(tool="Bash", args={"command": "pkill tracekitd"})
        _, _, plain = self.held_run(tool="Bash", args={"command": "pkill tracekitd"}, claim=None)
        self.assertEqual(decision, "deny")
        self.assertEqual(self.shape(claimed), self.shape(plain))
        self.assertIn("executed_against_policy", [k for t, k in self.shape(claimed)])

    def test_a_call_whose_rules_set_a_run_label_drops_its_gap_and_sets_the_label(self):
        """A labelled held call allowed in-app gets no gap and no incident, and approval.harness sets its run label (#1213)."""
        self.s.close()
        self.s = svc.SignerService(os.path.join(self.dir, "data3"), policy=engine(POL), grace_s=0, fsck_every_s=0)
        self.addCleanup(self.s.close)
        run, decision, events = self.held_run(tool="vault", args={})
        self.assertEqual(decision, "ask")
        self.assertEqual([t for t, _ in self.shape(events) if t in ("capture.gap", "incident.opened")], [])
        [e] = [e for e in events if e["type"] == "ext"]
        self.assertTrue(e["data"]["in_place_of_gap"])
        [lbl] = [ev for ev in events if ev["type"] == "run.label"]
        self.assertEqual((lbl["data"]["label"], lbl["data"]["action"], lbl["data"]["source"], lbl["data"].get("app_allowed")),
                         ("secrets_access", "add", e["run_seq"], True))
        out, trust = self.export(run)
        manifest = json.loads(v2.read_zip(out)["manifest.json"])
        self.assertEqual(manifest["verifier_min_version"], "1.9.0")
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)
        lines = {c["check"]: c for c in rep.checks}
        self.assertEqual(lines["app approvals"]["status"], "pass")
        self.assertEqual(lines["run labels"]["status"], "pass")
        self.assertNotIn("policy", lines)

    def test_the_claim_is_one_the_schema_knows(self):
        run = self.register(ME)
        d = self.call(ME, "decide", **run, stream="s", client_seq=0, tool_call_id="tc-1", tool="ipython",
                      args_source="parsed", args=ARGS)
        for bad in ({"harness": "claude-code", "via": "approval"}, {"harness": "", "via": "prompt"},
                    {"harness": "claude-code"}, {"harness": "claude-code", "via": "prompt", "id": "x"}):
            with self.subTest(bad), self.assertRaises(RPCError):
                self.call(ME, "complete", **run, stream="s", client_seq=1, tool_call_id="tc-1", decision_id=d["decision_id"],
                          args_digest=event_hash({"tool": "ipython", "args": ARGS}), status="ok", app_allowed=bad)

    def asked(self, who=ME, tcid="tc-1", seq=0, tool="ipython", args=ARGS):
        run = self.register(who)
        d = self.call(who, "decide", **run, stream="s", client_seq=seq, tool_call_id=tcid, tool=tool,
                      args_source="parsed", args=args)
        aid = self.call(who, "approval_request", **run, tool_call_id=tcid)["approval_id"]
        return run, d, aid

    def ran_in_app(self, who, run, d, tcid="tc-1", seq=1, tool="ipython", args=ARGS):
        self.call(who, "complete", **run, stream="s", client_seq=seq, tool_call_id=tcid, decision_id=d["decision_id"],
                  args_digest=event_hash({"tool": tool, "args": args}), status="ok", app_allowed=CLAIM)
        self.call(who, "close_run", **run)
        return self.records(run)

    @staticmethod
    def reviewed(events):
        return view.review([{"event": e, "hash": "h"} for e in events], mock.Mock(integrity="VERIFIED", assurance="dev"),
                           "verified")

    def test_a_hold_withdrawn_before_the_apps_word_keeps_its_gap(self):
        # the re-review's probe I: the agent withdraws its own hold ("not run"), then says the app allowed it and ran it
        run, d, aid = self.asked()
        self.call(ME, "approval_abandon", **run, approval_id=aid, reason="not run: refused in Claude Code's prompt")
        events = self.ran_in_app(ME, run, d)
        [e] = [e for e in events if e["type"] == "ext"]
        self.assertFalse(e["data"]["in_place_of_gap"])
        self.assertEqual([k for t, k in self.shape(events) if t == "capture.gap"], ["executed_against_policy"])

    def test_a_hold_past_its_expiry_keeps_its_gap_before_the_sweep_marks_it(self):
        # the final review: a hold past expires_at is still "requested" until the sweep runs, and a swept one keeps its gap
        run, d, aid = self.asked()
        self.s.log.approvals[aid]["expires_at"] = "2000-01-01T00:00:00.000000Z"   # past, and no sweep runs here
        events = self.ran_in_app(ME, run, d)
        [e] = [e for e in events if e["type"] == "ext"]
        self.assertFalse(e["data"]["in_place_of_gap"])
        self.assertEqual([k for t, k in self.shape(events) if t == "capture.gap"], ["executed_against_policy"])

    def test_a_hold_rejected_in_tracekit_keeps_its_gap_whatever_the_app_says(self):
        run, d, aid = self.asked()
        self.call(ME, "approval_decide", approval_id=aid, decision="reject")
        events = self.ran_in_app(ME, run, d)
        [e] = [e for e in events if e["type"] == "ext"]
        self.assertFalse(e["data"]["in_place_of_gap"])
        self.assertEqual([k for t, k in self.shape(events) if t == "capture.gap"], ["executed_against_policy"])
        rv = self.reviewed(events)
        self.assertEqual(dict(rv["permissions"]), {"rejected · ran anyway": 1})

    def test_the_review_never_lets_the_apps_word_overwrite_a_rejected_outcome(self):
        run, d, aid = self.asked()
        self.call(ME, "approval_decide", approval_id=aid, decision="reject")
        events = self.ran_in_app(ME, run, d)
        [e] = [e for e in events if e["type"] == "ext"]
        e["data"]["in_place_of_gap"] = True   # a record from before the signer checked what the hold came to
        self.assertEqual(dict(self.reviewed(events)["permissions"]), {"rejected · ran anyway": 1})

    def test_a_hold_an_operator_put_on_the_run_keeps_its_gap_and_incident_whatever_the_app_says(self):
        operator = type(ME)("uid", "3000", True)
        self.s.close()
        coding = svc.load_policy(os.path.join(os.path.dirname(svc.DEFAULT_POLICY), "coding.yaml"))
        self.s = svc.SignerService(os.path.join(self.dir, "data4"), coding, grace_s=0, fsck_every_s=0,
                                   authorize={"uid:3000": ["run_hold"]}, approvals={"approvers": ["group:corp/ops"]})
        self.addCleanup(self.s.close)
        run = self.register(ME)
        self.call(operator, "run_hold", run_id=run["run_id"])
        d = self.call(ME, "decide", **run, stream="s", client_seq=0, tool_call_id="tc-9", tool="Bash",
                      args_source="parsed", args={"command": "ls"})
        self.assertTrue(d["incident_id"])
        aid = self.call(ME, "approval_request", **run, tool_call_id="tc-9")["approval_id"]
        events = self.ran_in_app(ME, run, d, tcid="tc-9", tool="Bash", args={"command": "ls"})
        self.assertEqual([k for t, k in self.shape(events) if t == "capture.gap"], ["executed_against_policy"])
        self.assertEqual([e["type"] for e in events if e["type"].startswith("approval.")], ["approval.request"])
        self.assertNotIn("app_ran", self.s.log.approvals[aid])
        self.assertEqual(self.s.log.approvals[aid]["state"], "requested")

    def test_a_clients_own_app_ran_abandon_is_not_the_signers_word(self):
        for who in (AGENT, ME):
            run, d, aid = self.asked(who)
            self.call(who, "approval_abandon", **run, approval_id=aid, reason=APP_RAN)
            events = self.records(run)
            [ab] = [e for e in events if e["type"] == "approval.abandoned"]
            self.assertNotEqual(ab["source"], "signer")
            tr = view.Translator()
            titles = [r.get("title", "") for e in events for r in tr.feed({"event": e, "hash": "h"}) if isinstance(r, dict)]
            self.assertFalse([t for t in titles if "HOLD CLOSED" in t], titles)
            self.assertEqual(dict(self.reviewed(events)["permissions"]), {"abandoned": 1})
        data = os.path.join(self.dir, "data2")
        self.s.close()
        for snaps in (False, True):   # restarted from its snapshot, then from the log alone
            if snaps:
                shutil.rmtree(os.path.join(data, "store", "snapshots"), True)
            self.s = svc.SignerService(data, grace_s=0, fsck_every_s=0, analyzers=[f"uid:{AGENT.subject}"])
            self.assertEqual(self.s.log.storage.snapshot is None, snaps)
            self.assertFalse(self.s.log.approvals[aid].get("app_ran"))
            self.s.close()
        self.s = svc.SignerService(data, grace_s=0, fsck_every_s=0, analyzers=[f"uid:{AGENT.subject}"])

    def test_a_workspace_report_for_a_call_that_was_never_decided_is_refused(self):
        run = self.register(AGENT)
        with self.assertRaises(RPCError) as cm:
            self.call(AGENT, "observe_workspace", **run, stream="s", client_seq=0, tool_call_id="never-decided",
                      scan="git", changes=[{"op": "deleted", "path": "a", "size": 0}])
        self.assertEqual(cm.exception.code, "unknown_decision")
        self.assertEqual([e["type"] for e in self.records(run)], ["run.registered"])


if __name__ == "__main__":
    unittest.main()
