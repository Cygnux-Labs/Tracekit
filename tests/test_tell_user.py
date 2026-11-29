"""What Claude Code's hook tells the person as it happens: a line for a risky call that ran, a held call put to Claude
Code's own prompt, and the session's summary at Stop."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import pytest

from tracekit.integrations import claude_code
from tracekit.sdk import autospawn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Tell(unittest.TestCase):
    """The hook in this process, with a mocked signer that decides as each test says."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.dir})
        env.start()
        self.addCleanup(env.stop)
        for k in (claude_code.ASK_ENV, claude_code.WAIT_ENV):
            os.environ.pop(k, None)
        claude_code.TOLD.clear()
        self.calls = []

    def pre(self, tool, args, decision="allow", rule_ids=(), answer="requested", mode="default", signer=None,
            reason="force push. Instead: Push without --force."):
        """(exit code, stdout) of the PreToolUse of one call the signer decides `decision` on, its approval (if it
        asks) `answer`."""
        client = mock.Mock(timeout=30.0, signer=signer)
        run = mock.Mock(run_id="r1")

        def call(method, **fields):
            self.calls.append(method)
            return {"approval_request": {"approval_id": "apr-1", "state": answer},
                    "approval_wait": {"state": answer}}[method]

        run.call = call
        run.approval_consume.return_value = {"ok": True, "rule_ids": list(rule_ids)}
        d = {"decision": decision, "rule_ids": list(rule_ids), "decision_id": "d1", "reason": reason}
        out = io.StringIO()
        with mock.patch.object(claude_code, "_run", lambda *a, **kw: (run, d)), contextlib.redirect_stdout(out):
            code = claude_code._pre(client, {"tool_name": tool, "tool_input": args, "permission_mode": mode}, "s1", "t1")
        return code, out.getvalue()

    def test_an_ordinary_call_tells_the_person_nothing(self):
        for tool, args in (("Read", {"file_path": "a.py"}), ("Edit", {"file_path": "a.py"}), ("Bash", {"command": "pytest -q"})):
            self.assertEqual(self.pre(tool, args), (0, ""))
        self.assertEqual(claude_code.TOLD, [])

    def test_a_secret_read_that_ran_is_told_with_what_the_agent_did(self):
        self.assertEqual(self.pre("Bash", {"command": "cat ~/.npmrc"}, rule_ids=["TK-F034"])[0], 0)
        self.assertEqual(claude_code.TOLD, ["[tracekit] Your agent is reading a secret: cat ~/.npmrc."])

    def test_a_rule_that_is_no_secret_rule_tells_nothing(self):
        self.pre("Bash", {"command": "curl https://example.com"}, rule_ids=["TK-F013"])   # egress
        self.assertEqual(claude_code.TOLD, [])

    def test_a_held_call_a_person_approved_is_told_when_it_runs(self):
        self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"], answer="approved")
        self.assertEqual(claude_code.TOLD, ["[tracekit] Your agent is running git push --force (force push); you approved it."])

    def test_a_held_call_goes_to_claude_codes_prompt_with_the_reason_in_plain_words(self):
        code, out = self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"])
        self.assertEqual(code, 0)
        said = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((said["hookEventName"], said["permissionDecision"]), ("PreToolUse", "ask"))
        self.assertEqual(said["permissionDecisionReason"], "Your agent wants to run git push --force: force push. Allow?\n"
                                                           "Allowing records it as allowed by you in Claude Code.")
        self.assertNotIn("approvals", said["permissionDecisionReason"])   # the route to approve is in the feed and the view
        with open(claude_code._state("s1", "t1")) as f:   # PostToolUse reads this: the call ran if it comes
            self.assertEqual(json.load(f)["prompted"], True)

    def test_no_sentence_says_the_call_ran_before_it_did(self):
        """A decision is "is running" or "is reading"; "did" and "read" wait for the call's result."""
        for decision, ids in (("allow", ["TK-F034"]), ("ask", ["TK-A003"])):
            self.pre("Bash", {"command": "x"}, decision=decision, rule_ids=ids, answer="approved")
        for said in claude_code.TOLD:
            self.assertRegex(said, r"Your agent is (running|reading)")
            self.assertNotRegex(said, r"\b(ran|read|did|just)\b")

    def test_a_deny_is_never_put_to_the_prompt(self):
        code, out = self.pre("Bash", {"command": "pkill tracekitd"}, decision="deny", rule_ids=["TK-D007"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_the_person_never_reads_the_models_guidance(self):
        deny = "[tracekit] BLOCKED, nothing ran.\nWhy: touching a thing\nInstead: do x\nAgent: tell the person"
        hold = "[tracekit] HELD, nothing ran: apr-1.\nWhy: y\nPerson: look with `! tracekit approvals show apr-1`.\nAgent: ask"
        self.assertEqual(claude_code._person_line(deny, "Read a"), "[tracekit] Stopped your agent: Read a. Why: touching a thing.")
        self.assertEqual(claude_code._person_line(hold, "x"), hold.rsplit("\n", 1)[0])

    def test_a_hold_is_blocked_where_the_prompt_is_not_the_persons(self):
        args = ("Bash", {"command": "git push --force"})
        for name, kw in (("bypass", {"mode": "bypassPermissions"}), ("dontAsk", {"mode": "dontAsk"}),
                         ("no mode", {"mode": None}), ("system mode", {"signer": "/run/tracekit.sock"})):
            with self.subTest(name), mock.patch.object(claude_code, "system_signer", lambda s: s == "/run/tracekit.sock"):
                code, out = self.pre(*args, decision="ask", rule_ids=["TK-A003"], **kw)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        with mock.patch.dict(os.environ, {claude_code.ASK_ENV: "0"}):
            code, out = self.pre(*args, decision="ask", rule_ids=["TK-A003"])
        self.assertEqual(code, 2)

    def test_the_prompts_answer_reaches_the_record_only_as_the_harness_word_when_the_call_ran(self):
        os.makedirs(self.dir, exist_ok=True)
        self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"])
        client, sent = mock.Mock(), []
        with open(claude_code._state("s1"), "w") as f:
            json.dump({"run_id": "r1"}, f)
        with open(claude_code._state("s1", "t1")) as f:
            call = json.load(f)
        call["run_id"] = "r1"
        with open(claude_code._state("s1", "t1"), "w") as f:
            json.dump(call, f)
        with mock.patch.object(claude_code, "_run", lambda *a, **kw: sent.append(kw)):
            claude_code._post(client, {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                       "tool_input": {"command": "git push --force"}, "tool_response": {}}, "s1", "t1")
        self.assertEqual([k["send"] for k in sent], ["complete", "observe"])
        self.assertEqual((sent[1]["source"], sent[1]["trust"]), ("claude-code:permission-prompt", "untrusted"))
        self.assertEqual(sent[1]["value"]["allowed"], "in Claude Code's prompt (the harness's word)")
        self.assertEqual(sent[1]["value"]["approval_id"], "apr-1")

    def test_the_first_line_told_is_the_one_the_person_sees(self):
        claude_code.TOLD[:] = []
        with mock.patch.object(claude_code, "_event", lambda p, end=None: (claude_code._tell("one") or
                                                                           claude_code._tell("two") or 0, None)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                claude_code.handle({"hook_event_name": "PreToolUse"})
        self.assertEqual(json.loads(out.getvalue()), {"systemMessage": "one"})


class Summary(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.dir})
        env.start()
        self.addCleanup(env.stop)
        with open(claude_code._state("s1"), "w") as f:
            json.dump({}, f)
        self.run_ = mock.Mock(run_id="r1")
        self.run_.call.return_value = {"events": [], "next_seq": None}
        self.client = mock.Mock(signer=None)

    def count(self, tool, args, risky=None):
        claude_code._bump("s1", lambda t: claude_code._count(t, tool, args, risky))

    def test_the_counts(self):
        for tool, args in (("Read", {"file_path": "a"}), ("Edit", {"file_path": "a"}), ("Write", {"file_path": "b"}),
                           ("Bash", {"command": "python -m pytest -q"}), ("Bash", {"command": "cd x && npm test"}),
                           ("Bash", {"command": "ls"})):
            self.count(tool, args)
        self.count("Bash", {"command": "git push origin main"}, "ran git push origin main, allowed by you")
        said = claude_code._summary(self.client, self.run_, "s1")
        self.assertEqual(said, "[tracekit] This session: 7 calls · edited 2 files · ran tests 2 times · 1 risky action "
                               "(ran git push origin main, allowed by you) · recording complete, no gaps · see it: run "
                               "`tracekit view --dev` in another terminal, then open run r1")

    def test_one_call_one_test_and_nothing_since_the_last_summary(self):
        self.count("Bash", {"command": "pytest"})
        self.assertIn("1 call · ran tests once · recording", claude_code._summary(self.client, self.run_, "s1"))
        self.assertIsNone(claude_code._summary(self.client, self.run_, "s1"))   # nothing new: not said again
        self.count("Read", {"file_path": "a"})
        self.assertIn("2 calls", claude_code._summary(self.client, self.run_, "s1"))

    def test_a_session_of_nothing_says_nothing(self):
        self.assertIsNone(claude_code._summary(self.client, self.run_, "s1"))

    def test_the_signers_recording_gaps_are_counted_once_and_a_run_against_policy_is_none(self):
        self.count("Read", {"file_path": "a"})
        self.run_.call.return_value = {"events": [
            {"run_seq": 4, "type": "capture.gap", "data": {"kind": "tailer_lost"}},
            {"run_seq": 5, "type": "capture.gap", "data": {"kind": "executed_against_policy"}},
            {"run_seq": 6, "type": "tool.result", "data": {}}], "next_seq": None}
        self.assertIn("1 recording gap · see it", claude_code._summary(self.client, self.run_, "s1"))
        self.count("Read", {"file_path": "a"})
        self.run_.call.return_value = {"events": [], "next_seq": None}
        self.assertIn("1 recording gap · see it", claude_code._summary(self.client, self.run_, "s1"))
        self.assertEqual(self.run_.call.call_args.kwargs["from_seq"], 7)   # reads on from where it stopped

    def test_stopped_calls_are_counted(self):
        claude_code._bump("s1", lambda t: t.update(stopped=2))
        self.assertIn("0 calls · 2 stopped", claude_code._summary(self.client, self.run_, "s1"))


@unittest.skipUnless(os.name == "posix", "POSIX paths, signals and shells")
@pytest.mark.integration
class RealSigner(unittest.TestCase):
    """The hook command `tracekit init --v2` wires, against the real dev signer, through a short session."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {
            "TRACEKIT_RUNTIME_DIR": os.path.join(self.dir, "run"), "TRACEKIT_DEV_IDLE": "60", "PYTHONPATH": ROOT,
            "HOME": os.path.join(self.dir, "home"), "XDG_DATA_HOME": os.path.join(self.dir, "data"),
            "LOCALAPPDATA": os.path.join(self.dir, "data"), "TRACEKIT_NOTIFY": "0"})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_SIGNER", "TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", claude_code.WAIT_ENV):
            os.environ.pop(k, None)
        self.addCleanup(autospawn.down)
        self.cwd = os.path.join(self.dir, "cwd")
        os.makedirs(self.cwd)

    def hook(self, event, **fields):
        from tracekit import install
        payload = {"hook_event_name": event, "session_id": "s1", "cwd": self.cwd, "permission_mode": "default", **fields}
        p = subprocess.run(install._hook_command(install.V2_HOOK), shell=True, cwd=self.cwd, input=json.dumps(payload),
                           capture_output=True, text=True, timeout=90)
        return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None)

    def call(self, n, tool, args):
        pre = self.hook("PreToolUse", tool_name=tool, tool_input=args, tool_use_id=f"t{n}")
        post = self.hook("PostToolUse", tool_name=tool, tool_input=args, tool_use_id=f"t{n}",
                         tool_response={"stdout": "ok"}) if pre[0] == 0 else None
        return pre, post

    def test_a_session_as_the_person_sees_it(self):
        self.assertEqual(self.hook("SessionStart", source="startup"), (0, None))
        for n, (tool, args) in enumerate((("Read", {"file_path": "a.py"}), ("Edit", {"file_path": "a.py"}),
                                          ("Bash", {"command": "pytest -q"})), 1):
            self.assertEqual(self.call(n, tool, args)[0], (0, None), tool)   # ordinary calls: nothing said
        # a secret read the policy lets through (a rule labelled secrets_access), with what it did
        (code, out), _ = self.call(4, "Bash", {"command": "cat ~/.npmrc"})
        self.assertEqual((code, out), (0, {"systemMessage": "[tracekit] Your agent is reading a secret: cat ~/.npmrc."}))
        # a push to main is held: Claude Code's own prompt, with the reason
        (code, out), post = self.call(5, "Bash", {"command": "git push origin main"})
        said = out["hookSpecificOutput"]
        self.assertEqual((code, said["permissionDecision"]), (0, "ask"))
        self.assertEqual(said["permissionDecisionReason"], "Your agent wants to run git push origin main: a push to the "
                                                           "default branch or of tags, or a publish or deploy. Allow?\n"
                                                           "Allowing records it as allowed by you in Claude Code.")
        self.assertEqual(post, (0, None))   # it ran: the person allowed it in the prompt
        # a credentials read is denied, never asked
        (code, out), _ = self.call(6, "Read", {"file_path": os.path.expanduser("~/.aws/credentials")})
        self.assertEqual((code, out["hookSpecificOutput"]["permissionDecision"]), (2, "deny"))
        self.assertRegex(out["systemMessage"], r"^\[tracekit\] Stopped your agent: Read .*\.aws/credentials\. Why: reading or touching a credentials file\.$")
        code, out = self.hook("Stop")
        self.assertEqual(code, 0)
        said = out["systemMessage"]
        self.assertTrue(said.startswith("[tracekit] This session: 5 calls · edited 1 file · ran tests once · 1 stopped · "
                                        "2 risky actions (read a secret (cat ~/.npmrc); ran git push origin main, "
                                        "allowed by you in Claude Code's prompt) · recording complete, no gaps · see it: "
                                        "run `tracekit view --dev` in another terminal, then open run "), said)
        self.assertEqual(self.hook("Stop"), (0, None))   # nothing new since: not said again
        # the record: the call ran against the hold, signed as that, and the harness's word beside it
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        with open(_state("s1")) as f:
            events = RunHandle(Client(), json.load(f)).call("read")["events"]
        prompt = [e["data"] for e in events if e["type"] == "input.observed" and e["data"]["source"] == "claude-code:permission-prompt"]
        self.assertEqual(len(prompt), 1, [e["type"] for e in events])
        self.assertIn("executed_against_policy", [e["data"].get("kind") for e in events if e["type"] == "capture.gap"])
        # the signer's own notices of the same session, for any harness: the feed `tracekit watch` prints
        from tracekit.signer import notice
        feed = os.path.join(autospawn.data_dir(), notice.FEED)
        for _ in range(100):
            if os.path.exists(feed) and len(open(feed).read().splitlines()) >= 6:
                break
            time.sleep(0.05)
        with open(feed) as f:
            told = [json.loads(line)["text"] for line in f]
        self.assertEqual(len(told), 6, told)
        self.assertEqual(told[:2], ["Your agent is reading a secret (Bash; TK-F034).",
                                    "Your agent just did this: reading a secret (Bash)."])
        self.assertRegex(told[2], r"^Your agent is trying this and waits for you: a push to the default branch or of tags, "
                                  r"or a publish or deploy \(Bash; TK-A056.*\)\. Are you sure\? `tracekit approvals show apr-")
        self.assertTrue(told[3].startswith("A call ran that the policy had held or denied, without a Tracekit approval"),
                        told[3])
        self.assertEqual(told[4], "Tracekit incident opened: executed_against_policy.")
        self.assertEqual(told[5], "Your agent tried this and Tracekit stopped it: reading or touching a credentials file "
                                  "(Read; TK-S004, TK-F005, TK-F033).")
