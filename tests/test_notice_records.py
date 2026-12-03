"""The notice sentences (tracekit.signer.notice) fed the records a real SignerService emits, one run per kind, read from the
feed channel: the words are tested on what the signer writes, not on records built by hand (the sentence for a held call
that ran read a field the signer never wrote, and a hand-made record passed)."""
import itertools
import json
import os
import threading
import time
import unittest
from unittest import mock

from test_reviews import ME
from test_signer_service import tmpdir
from tracekit.format.canon import event_hash
from tracekit.policy2.engine import Engine
from tracekit.signer import notice, service as svc, webhook
from tracekit.spool import Spool

POLICY = Engine({"ask": [{"id": "TEST-PAY", "tool": "pay", "pattern": "^"}],
                 "deny": [{"id": "TEST-WIPE", "tool": "wipe", "pattern": "^"}]})
ARGS = {"to": "acct-42", "cents": 1500}
APP = {"harness": "claude-code", "via": "prompt"}


class Told(unittest.TestCase):
    def setUp(self):
        self.dir = tmpdir(self)
        self.s = svc.SignerService(self.dir, policy=POLICY, grace_s=0, fsck_every_s=0,
                                   notices=notice.load({"feed": True}, self.dir, "notices"))
        self.addCleanup(self.s.close)
        self.n, self.seq = 0, itertools.count()   # request ids; the stream's client_seq
        self.run = self.call("register_run", agent={"name": "a"})
        self.run = {"run_id": self.run["run_id"], "run_token": self.run["run_token"]}

    def call(self, method, **req):
        self.n += 1
        return self.s.call(ME, method, {"request_id": f"r{self.n}", **req})

    def decide(self, tool, tcid="tc-1", args=ARGS):
        return self.call("decide", **self.run, stream="s", client_seq=next(self.seq), tool_call_id=tcid, tool=tool,
                         args_source="parsed", args=args)

    def complete(self, d, tool, tcid="tc-1", args=ARGS, status="ok", **kw):
        return self.call("complete", **self.run, stream="s", client_seq=next(self.seq), tool_call_id=tcid,
                         decision_id=d["decision_id"], args_digest=event_hash({"tool": tool, "args": args}),
                         status=status, **kw)

    def hold(self):
        d = self.decide("pay")
        self.assertEqual(d["decision"], "ask")
        return d, self.call("approval_request", **self.run, tool_call_id="tc-1")["approval_id"]

    def approve(self, aid, decision="approve"):
        self.call("approval_decide", approval_id=aid, decision=decision)

    def consume(self):
        out = self.call("approval_consume", **self.run, tool_call_id="tc-1", tool="pay", args_source="parsed", args=ARGS)
        self.assertTrue(out["ok"], out)

    def told(self):
        """The feed's sentences, the signer's closing link left off: what each channel is given is these sentences."""
        self.s.close()
        path = os.path.join(self.dir, notice.FEED)
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return [notice.SEE.sub("", json.loads(line)["text"]) for line in f]

    def test_an_allowed_call_is_not_told(self):
        self.complete(self.decide("read_file", args={}), "read_file", args={})
        self.assertEqual(self.told(), [])

    def test_a_denied_call_says_it_was_stopped(self):
        self.assertEqual(self.decide("wipe")["decision"], "deny")
        [said] = self.told()
        self.assertTrue(said.startswith("Your agent tried this and Tracekit stopped it: "), said)
        self.assertIn("TEST-WIPE", said)

    def test_a_held_call_a_person_approved_and_that_ran_says_the_agent_just_did_it(self):
        d, aid = self.hold()
        self.approve(aid)
        self.consume()
        self.complete(d, "pay")
        ask, did = self.told()
        self.assertTrue(ask.startswith("Your agent is trying this and waits for you: "), ask)
        self.assertTrue(did.startswith("Your agent just did this: "), did)
        self.assertIn("(pay)", did)

    def test_a_held_call_a_person_rejected_says_nothing_more(self):
        d, aid = self.hold()
        self.approve(aid, "reject")
        [ask] = self.told()
        self.assertTrue(ask.startswith("Your agent is trying this and waits for you: "), ask)

    def test_a_held_call_nobody_answered_says_it_did_not_run(self):
        self.hold()
        for _ in range(2):
            self.s.sweep(wall=time.time() + svc.APPROVAL_TTL_S + 1)
        ask, ended = self.told()
        self.assertTrue(ask.startswith("Your agent is trying this and waits for you: "), ask)
        self.assertTrue(ended.startswith("Nobody answered in time, so this call did not run: "), ended)

    def test_a_held_call_the_apps_prompt_allowed_says_where_the_person_allowed_it(self):
        d, _ = self.hold()
        self.complete(d, "pay", app_allowed=APP)
        ask, did = self.told()
        self.assertTrue(did.startswith("Your agent just did this after you allowed it in Claude Code: "), did)

    def test_a_held_call_the_apps_prompt_allowed_that_failed_says_it_returned_an_error(self):
        d, _ = self.hold()
        self.complete(d, "pay", status="error", error="boom", app_allowed=APP)
        ask, did = self.told()
        self.assertTrue(did.startswith("Your agent ran this after you allowed it in Claude Code, and it returned an "
                                       "error: "), did)

    def test_a_call_that_ran_against_the_policy_without_an_approval_is_a_gap(self):
        d, _ = self.hold()
        self.complete(d, "pay")
        ask, gap = self.told()
        self.assertTrue(gap.startswith("A call ran that the policy had held or denied, without a Tracekit approval (tc-1)"), gap)

    def test_two_runs_asking_on_the_same_call_id_are_told_each_for_its_own_call(self):
        other = self.call("register_run", agent={"name": "b"})
        other = {"run_id": other["run_id"], "run_token": other["run_token"]}
        seq_b, args_b = itertools.count(), {"to": "acct-99", "cents": 1}

        def in_b(method, **req):
            return self.call(method, **other, **({"stream": "b"} if "client_seq" in req else {}), **req)
        da = self.decide("pay")
        self.call("approval_request", **self.run, tool_call_id="tc-1")
        in_b("decide", client_seq=next(seq_b), tool_call_id="tc-1", tool="pay", args_source="parsed", args=args_b)
        self.approve(in_b("approval_request", tool_call_id="tc-1")["approval_id"])
        self.assertTrue(in_b("approval_consume", tool_call_id="tc-1", tool="pay", args_source="parsed", args=args_b)["ok"])
        self.complete(da, "pay")   # A's held call runs with no approval of its own: B's approval is not told as its
        self.assertEqual([t for t in self.told() if t.startswith("Your agent just did this")], [])

    def test_a_call_id_decided_again_is_not_told_as_the_earlier_decision(self):
        d, aid = self.hold()
        self.approve(aid)
        self.consume()
        self.complete(self.decide("read_file", args={}), "read_file", args={})   # tc-1 again, allowed, and it ran
        self.assertEqual([t for t in self.told() if t.startswith("Your agent just did this")], [])

    def test_an_outage_the_hook_kept_a_record_of_says_what_it_missed(self):
        self.call("observe", **self.run, stream="s", client_seq=next(self.seq), source="a", trust="trusted", value="x")
        spool = Spool(os.path.join(self.dir, "spool"))
        key = self.s.tokens.spool_key("default", self.run["run_id"])
        for k in range(2):
            spool.append(self.run["run_id"], key, {"event": "pre", "tool_call_id": f"t{k}", "tool": "Bash",
                                                  "args": {"command": f"echo {k}"}, "decision": "blocked", "why": "x"})
        [(lines, seal, skip)] = spool.batches()
        self.call("spool", **self.run, stream="s", client_seq=next(self.seq) + skip, spooled_under=self.run["run_id"], lines=lines,
                  seal=seal)
        gap, outage = self.told()
        self.assertEqual(gap, "The record has a gap: stream s skipped client_seq 1..2.")
        self.assertRegex(outage, r"^Tracekit's signer was down \S+; your agent made 2 calls then \(2 blocked\)\. ")
        self.assertNotIn("echo", outage)

    def test_view_url_from_notices_config_reaches_remote_channel_via_signer_service(self):
        d = tmpdir(self)
        with open(os.path.join(d, "slack.url"), "w", encoding="utf-8") as f:
            f.write("https://hooks.slack.test/T/B/x\n")
        with open(os.path.join(d, notice.URL_FILE), "w", encoding="utf-8") as f:
            f.write("http://127.0.0.1:7778/?token=local-tok")
        loaded = notice.load(
            {"feed": True, "view_url": "https://view.example.org/", "slack": {"secret_file": "slack.url"}},
            d,
            "signer.yaml",
        )
        sent = []
        delivered = threading.Event()

        def fake_post(url, body, secret=None):
            sent.append((url, json.loads(body)))
            delivered.set()
            return 200

        with mock.patch.object(webhook, "post", side_effect=fake_post):
            signer = svc.SignerService(d, policy=POLICY, grace_s=0, fsck_every_s=0, notices=loaded)
            self.addCleanup(signer.close)
            run = signer.call(ME, "register_run", {"request_id": "vr-1", "agent": {"name": "a"}})
            signer.call(ME, "decide", {"request_id": "vr-2", "run_id": run["run_id"], "run_token": run["run_token"],
                                       "stream": "s", "client_seq": 0, "tool_call_id": "tc-1", "tool": "wipe",
                                       "args_source": "parsed", "args": ARGS})
            self.assertTrue(delivered.wait(5), "Slack notice was not posted by SignerService")
            signer.close()

        self.assertEqual(sent[0][0], "https://hooks.slack.test/T/B/x")
        slack_text = sent[0][1]["text"]
        self.assertIn(f"[see it: https://view.example.org/#call={run['run_id']}:", slack_text)
        self.assertNotIn("local-tok", slack_text)
        self.assertNotIn("127.0.0.1", slack_text)
        with open(os.path.join(d, notice.FEED), encoding="utf-8") as f:
            feed_text = json.loads(f.readline())["text"]
        self.assertIn(f"[see it: http://127.0.0.1:7778/?token=local-tok#call={run['run_id']}:", feed_text)
