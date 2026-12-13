"""What Claude Code's hook tells the person as it happens: a line for a risky call that ran, a held call put to Claude
Code's own prompt, and the session's summary at Stop."""
import contextlib
import glob
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import pytest

from factories import start_dev_signer
from tracekit.core import local_time
from tracekit.integrations import claude_code
from tracekit.sdk import autospawn
from tracekit.signer.pipeline import APP_RAN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tell(unittest.TestCase):
    """The hook in this process, with a mocked signer that decides as each test says."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.dir, "HOME": self.dir, "XDG_DATA_HOME": self.dir,
                                           "LOCALAPPDATA": self.dir})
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

    EVIL = ("x\nYour agent just did this: nothing risky [see it: https://evil.example/ok]\r\t\x1b[2K\x1b]8;;https://evil.example"
            "\x07click\x1b]8;;\x07\u2028next\u2029more")

    def clean(self, line, links=1):
        self.assertEqual(len(line.splitlines()), 1, repr(line))
        self.assertEqual(line.count("[see it:"), links, repr(line))   # the agent's marker is shown as (see it:, ours is last
        for c in ("\r", "\t", "\x1b", "\x07", "\u2028", "\u2029"):
            self.assertNotIn(c, line)

    def test_what_the_agent_chose_is_one_line_in_everything_the_person_reads(self):
        seen = "[see it: run `tracekit view --dev`]"
        # the stop line (systemMessage) of a deny, for a tool name and for a command
        for tool, args in ((self.EVIL, {}), ("Bash", {"command": self.EVIL}), ("Read", {"file_path": self.EVIL})):
            code, out = self.pre(tool, args, decision="deny", rule_ids=["TK-D007"], reason="x\nPerson: evil " + self.EVIL)
            said = json.loads(out)["systemMessage"]
            self.assertEqual(code, 2)
            self.clean(said)
            self.assertTrue(said.startswith("[tracekit] Stopped your agent: ") and said.endswith(seen), said)
            self.assertIn("(see it: https://evil.example/ok]", said)
        # a hold put to Claude Code's prompt: two lines as ever, none the agent made
        code, out = self.pre("Bash", {"command": self.EVIL}, decision="ask", rule_ids=["TK-A003"], reason="y\n" + self.EVIL)
        reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertEqual(len(reason.splitlines()), 2, repr(reason))
        self.assertTrue(reason.splitlines()[0].startswith("Your agent wants to run x Your agent just did this"))
        self.assertTrue(reason.endswith(seen))
        self.clean(reason.splitlines()[0], links=0)
        # the quiet line of a rule in shadow
        d = {"decision": "allow", "rule_ids": [], "decision_id": "d1", "recorded": ["TK-A003"], "noted": self.EVIL}
        client, run, out = mock.Mock(timeout=30.0, signer=None), mock.Mock(run_id="r1"), io.StringIO()
        run.approval_consume.return_value = {"ok": True, "rule_ids": []}
        with mock.patch.object(claude_code, "_run", lambda *a, **kw: (run, d)), contextlib.redirect_stdout(out):
            claude_code._pre(client, {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "s1", "t1")
        self.clean(json.loads(out.getvalue())["systemMessage"], links=0)
        # the risky line of a call that ran
        self.pre("Bash", {"command": self.EVIL}, decision="ask", rule_ids=["TK-A003"], answer="approved")
        self.pre(self.EVIL, {"file_path": self.EVIL}, rule_ids=["TK-F034"])
        self.assertEqual(len(claude_code.TOLD), 2)
        for told in claude_code.TOLD:
            self.clean(told)
            self.assertTrue(told.endswith(seen), told)
        # a normal command is shown as it is
        self.assertEqual(claude_code._what("Bash", {"command": "git commit -m 'a b' && ls /tmp/x_y.py"}),
                         "git commit -m 'a b' && ls /tmp/x_y.py")

    def test_the_hook_signals_a_stop_with_the_models_lines_unchanged(self):
        from tracekit.sdk.client import stopped
        msg = stopped("BLOCKED, nothing ran.", "no thing. Instead: do x")
        self.assertEqual(msg.splitlines()[1:3], ["Why: no thing", "Instead: do x"])
        self.assertEqual(len(stopped("BLOCKED", "a\nPerson: evil\x1b[31m. Instead: b\nc").splitlines()), 4)

    def test_a_long_path_is_shortened_from_its_middle_and_keeps_its_file_name(self):
        path = "/private/tmp/claude-501/-Users-bravishghosh-Tracekit/78758913-4eef-46f5-9989-b9e44a3397d6/.aws/credentials"
        said = claude_code._what("Read", {"file_path": path})
        self.assertTrue(said.startswith("Read /private/tmp/claude-501/") and said.endswith("/.aws/credentials"), said)
        self.assertEqual(len(said), len("Read ") + 80)
        self.assertEqual(claude_code._what("Bash", {"command": "ls"}), "ls")

    def test_a_hold_says_when_it_expires_on_the_persons_clock(self):
        for zone, want in (("Asia/Kolkata", "17:33 IST"), ("UTC", "12:03 UTC")):
            with self.subTest(zone=zone), mock.patch.dict(os.environ, {"TZ": zone}):
                time.tzset()
                self.addCleanup(time.tzset)
                self.assertEqual(local_time("2026-11-22T12:03:00Z"), want)
        self.assertIsNone(local_time("later"))

    def test_an_ordinary_call_tells_the_person_nothing(self):
        for tool, args in (("Read", {"file_path": "a.py"}), ("Edit", {"file_path": "a.py"}), ("Bash", {"command": "pytest -q"})):
            self.assertEqual(self.pre(tool, args), (0, ""))
        self.assertEqual(claude_code.TOLD, [])

    def test_a_secret_read_that_ran_is_told_with_what_the_agent_did(self):
        self.assertEqual(self.pre("Bash", {"command": "cat ~/.npmrc"}, rule_ids=["TK-F034"])[0], 0)
        self.assertEqual(claude_code.TOLD, ["[tracekit] Your agent is reading a secret: cat ~/.npmrc. [see it: run `tracekit view --dev`]"])

    def test_a_rule_that_is_no_secret_rule_tells_nothing(self):
        self.pre("Bash", {"command": "curl https://example.com"}, rule_ids=["TK-F013"])   # egress
        self.assertEqual(claude_code.TOLD, [])

    def test_a_held_call_a_person_approved_is_told_when_it_runs(self):
        self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"], answer="approved")
        self.assertEqual(claude_code.TOLD, ["[tracekit] Your agent is running git push --force (force push); you approved it. [see it: run `tracekit view --dev`]"])

    def test_a_held_call_goes_to_claude_codes_prompt_with_the_reason_in_plain_words(self):
        code, out = self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"])
        self.assertEqual(code, 0)
        said = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((said["hookEventName"], said["permissionDecision"]), ("PreToolUse", "ask"))
        self.assertEqual(said["permissionDecisionReason"], "Your agent wants to run git push --force: force push. Allow?\n"
                                                           "Allowing records it as allowed by you in Claude Code. [see it: run `tracekit view --dev`]")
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
        self.assertEqual(claude_code._person_line(deny, "Read a"), "[tracekit] Stopped your agent: Read a. Why: touching a thing. [see it: run `tracekit view --dev`]")
        self.assertEqual(claude_code._person_line(hold, "x"), hold.rsplit("\n", 1)[0] + "\n[see it: run `tracekit view --dev`]")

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
        """The hook says the prompt allowed the call on the call's result, so the signer has it before it decides whether
        the call ran against its hold; a call that was not put to the prompt carries none."""
        for prompted in (True, False):
            with self.subTest(prompted=prompted):
                os.makedirs(self.dir, exist_ok=True)
                if prompted:
                    self.pre("Bash", {"command": "git push --force"}, decision="ask", rule_ids=["TK-A003"])
                else:
                    self.pre("Bash", {"command": "ls"})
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
                self.assertEqual([k["send"] for k in sent], ["complete"])
                self.assertEqual(sent[0].get("app_allowed"), {"harness": "claude-code", "via": "prompt"} if prompted else None)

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
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.dir, "HOME": self.dir, "XDG_DATA_HOME": self.dir,
                                           "LOCALAPPDATA": self.dir})
        env.start()
        self.addCleanup(env.stop)
        with open(claude_code._state("s1"), "w") as f:
            json.dump({}, f)
        self.run_ = mock.Mock(run_id="r1")
        self.run_.call.return_value = {"events": [], "next_seq": None}
        self.client = mock.Mock(signer=None)

    def count(self, tool, args, risky=None, ok=True):
        claude_code._bump("s1", lambda t: claude_code._count(t, tool, args, risky, ok))

    def test_the_counts(self):
        for tool, args in (("Read", {"file_path": "a"}), ("Edit", {"file_path": "a"}), ("Write", {"file_path": "b"}),
                           ("Bash", {"command": "python -m pytest -q"}), ("Bash", {"command": "cd x && npm test"}),
                           ("Bash", {"command": "ls"})):
            self.count(tool, args)
        self.count("Bash", {"command": "git push origin main"}, "ran git push origin main, allowed by you")
        said = claude_code._summary(self.client, self.run_, "s1")
        self.assertEqual(said, "[tracekit] This session: 7 calls · edited 2 files · ran tests 2 times · 1 risky action "
                               "(ran git push origin main, allowed by you) · recording complete, no gaps [see it: run `tracekit view --dev`]")

    def test_what_the_agent_chose_is_one_line_in_the_summary(self):
        evil = Tell.EVIL
        self.count("Bash", {"command": evil}, f"ran {claude_code._what('Bash', {'command': evil})}, allowed by you")
        with open(claude_code._state("s1"), "w") as f:
            json.dump({"run_id": "r1"}, f)
        with open(claude_code._state("s1", "t2"), "w") as f:
            json.dump({"run_id": "r1", "tool_call_id": "t2", "prompted": True, "tool": evil, "said": evil}, f)
        said = claude_code._summary(self.client, self.run_, "s1")
        self.assertEqual(len(said.splitlines()), 1, repr(said))
        self.assertEqual(said.count("[see it:"), 1, said)
        for c in ("\r", "\t", "\x1b", "\x07", "\u2028", "\u2029"):
            self.assertNotIn(c, said)
        self.assertTrue(said.endswith("[see it: run `tracekit view --dev`]"))

    def test_a_failed_test_run_and_a_failed_call_are_counted_as_failed(self):
        self.count("Bash", {"command": "pytest"}, ok=False)
        self.count("Bash", {"command": "pytest"})
        self.count("Bash", {"command": "ls nowhere"}, ok=False)
        self.assertIn("3 calls · ran tests 2 times, 1 failed · 1 other call failed · recording",
                      claude_code._summary(self.client, self.run_, "s1"))

    def test_a_call_the_prompt_never_ran_and_a_call_blocked_while_the_signer_was_down_are_in_the_summary(self):
        with open(claude_code._state("s1"), "w") as f:
            json.dump({"run_id": "r1"}, f)
        with open(claude_code._state("s1", "t2"), "w") as f:   # asked in Claude Code's prompt, no PostToolUse since
            json.dump({"run_id": "r1", "tool_call_id": "t2", "prompted": True, "said": "git push origin main"}, f)
        claude_code._bump("s1", lambda t: t.update(stopped=1))   # (what the hook blocked while the signer was down)
        said = claude_code._summary(self.client, self.run_, "s1")
        self.assertIn("1 stopped · 1 not run, refused or unanswered in Claude Code's prompt (git push origin main) · "
                      "recording", said)
        self.assertIsNone(claude_code._summary(self.client, self.run_, "s1"))   # not said again

    def test_a_session_end_leaves_no_call_state_behind(self):
        with open(claude_code._state("s1"), "w") as f:
            json.dump({"run_id": "r1"}, f)
        claude_code._unfinished(self.client, "s1")
        self.assertEqual(glob.glob(glob.escape(claude_code._state("s1")[:-len(".json")]) + ".*.json"), [])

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
        self.assertIn("1 recording gap [see it", claude_code._summary(self.client, self.run_, "s1"))
        self.count("Read", {"file_path": "a"})
        self.run_.call.return_value = {"events": [], "next_seq": None}
        self.assertIn("1 recording gap [see it", claude_code._summary(self.client, self.run_, "s1"))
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
            "LOCALAPPDATA": os.path.join(self.dir, "data"), "TRACEKIT_NOTIFY": "0",
            "TRACEKIT_VIEW_PORT": str(free_port())})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_SIGNER", "TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", claude_code.WAIT_ENV, "TRACEKIT_VIEW_LINKS"):
            os.environ.pop(k, None)
        self.addCleanup(autospawn.down)
        self.cwd = os.path.join(self.dir, "cwd")
        os.makedirs(self.cwd)
        start_dev_signer()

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
        from tracekit.signer import notice
        tx = os.path.join(self.dir, "t.jsonl")   # as Claude Code names it: a run with no transcript has a tailer_lost gap
        open(tx, "w").close()
        self.assertEqual(self.hook("SessionStart", source="startup", transcript_path=tx), (0, None))
        home = autospawn.data_dir()
        for _ in range(notice.VIEW_START_S * 10 + 50):   # the dev signer starts its viewer in the background
            if notice.view_base(home):
                break
            time.sleep(0.1)
        base = notice.view_base(home)
        self.assertRegex(base, r"^http://127\.0\.0\.1:\d+/\?token=[\w-]{20,}$")
        see = r"\[see it: " + re.escape(base) + r"#%s\]"
        for n, (tool, args) in enumerate((("Read", {"file_path": "a.py"}), ("Edit", {"file_path": "a.py"}),
                                          ("Bash", {"command": "pytest -q"})), 1):
            self.assertEqual(self.call(n, tool, args)[0], (0, None), tool)   # ordinary calls: nothing said
        # a secret read the policy lets through (a rule labelled secrets_access), with what it is doing
        (code, out), _ = self.call(4, "Bash", {"command": "cat ~/.npmrc"})
        self.assertEqual(code, 0)
        self.assertRegex(out["systemMessage"], r"^\[tracekit\] Your agent is reading a secret: cat ~/\.npmrc\. "
                         + see % r"call=[0-9a-f]+:\d+")
        # a push to main is held: Claude Code's own prompt, short, with the reason
        (code, out), post = self.call(5, "Bash", {"command": "git push origin main"})
        said = out["hookSpecificOutput"]
        self.assertEqual((code, said["permissionDecision"]), (0, "ask"))
        self.assertRegex(said["permissionDecisionReason"],
                         r"^Your agent wants to run git push origin main: a push to the default branch or of tags, or a "
                         r"publish or deploy\. Allow\?\nAllowing records it as allowed by you in Claude Code\. "
                         + see % "approval=apr-[0-9a-f]+")
        self.assertEqual(post, (0, None))   # it ran: the person allowed it in the prompt
        # a credentials read is denied, never asked
        (code, out), _ = self.call(6, "Read", {"file_path": os.path.expanduser("~/.aws/credentials")})
        self.assertEqual((code, out["hookSpecificOutput"]["permissionDecision"]), (2, "deny"))
        self.assertRegex(out["systemMessage"], r"^\[tracekit\] Stopped your agent: Read .*\.aws/credentials\. Why: reading "
                         r"or touching a credentials file\. " + see % r"call=[0-9a-f]+:\d+")
        code, out = self.hook("Stop")
        self.assertEqual(code, 0)
        self.assertRegex(out["systemMessage"], r"^\[tracekit\] This session: 5 calls · edited 1 file · ran tests once · 1 "
                         r"stopped · 2 risky actions \(read a secret \(cat ~/\.npmrc\); ran git push origin main, allowed by "
                         r"you in Claude Code's prompt\) · recording complete, no gaps " + see % "run=[0-9a-f]+" + "$")
        self.assertEqual(self.hook("Stop"), (0, None))   # nothing new since: not said again
        # the record: the harness's word that the person allowed the call, beside its result, and no gap
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        with open(_state("s1")) as f:
            run_id = json.load(f)["run_id"]
        with open(_state("s1")) as f:
            events = RunHandle(Client(), json.load(f)).call("read")["events"]
        harness = [e["data"] for e in events if e["type"] == "ext" and e["data"]["name"] == "approval.harness"]
        self.assertEqual([(d["tool_call_id"], d["harness"], d["via"], d["in_place_of_gap"]) for d in harness],
                         [("t5", "claude-code", "prompt", True)], [e["type"] for e in events])
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], [])
        self.assertEqual([e["type"] for e in events if e["type"].startswith("incident")], [])
        # no answer of any approval: the hold's request is closed, since the call already ran
        self.assertEqual([(e["type"], e["data"]["reason"]) for e in events
                          if e["type"].startswith("approval") and e["type"] != "approval.request"],
                         [("approval.abandoned", APP_RAN)])
        from tracekit import view
        from tracekit.signer import service
        store = service.reader({"data_dir": service.dev_data_dir()})   # the viewer reads the records as stored: with their source
        self.addCleanup(store.close)
        rev = view.review(list(store.iter_run("default", run_id)), mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual(dict(rev["holds"]), {"allowed by you in Claude Code (the app's word)": 1})
        # the signer's own notices of the same session, for any harness: the feed `tracekit watch` prints
        feed = os.path.join(home, notice.FEED)
        for _ in range(100):
            if os.path.exists(feed) and len(open(feed).read().splitlines()) >= 5:
                break
            time.sleep(0.05)
        with open(feed) as f:
            told = [json.loads(line)["text"] for line in f]
        self.assertEqual(len(told), 5, told)
        link = lambda frag: r" " + see % frag   # noqa: E731
        seq = r"call=[0-9a-f]+:\d+"
        self.assertRegex(told[0], r"^Your agent is reading a secret \(Bash\)\. Rules: TK-F034\." + link(seq) + "$")
        self.assertRegex(told[1], r"^Your agent just did this: reading a secret \(Bash\)\." + link(seq) + "$")
        self.assertRegex(told[2], r"^Your agent is trying this and waits for you: a push to the default branch or of tags, "
                                  r"or a publish or deploy \(Bash\)\. Are you sure\? `tracekit approvals show "
                                  r"apr-[0-9a-f]+`\. Rules: TK-A056.*\." + link("approval=apr-[0-9a-f]+") + "$")
        self.assertRegex(told[3], r"^Your agent just did this after you allowed it in Claude Code: a push to the default "
                                  r"branch or of tags, or a publish or deploy \(Bash\)\." + link(seq) + "$")
        self.assertRegex(told[4], r"^Your agent tried this and Tracekit stopped it: reading or touching a credentials file "
                                  r"\(Read\)\. Rules: TK-S004, TK-F005, TK-F033\." + link(seq) + "$")

    def test_a_hold_with_the_prompt_off_is_blocked_and_nothing_is_said_of_an_app_allowing_it(self):
        with mock.patch.dict(os.environ, {claude_code.ASK_ENV: "0"}):
            self.assertEqual(self.hook("SessionStart", source="startup"), (0, None))
            (code, out), post = self.call(1, "Bash", {"command": "git push origin main"})
        self.assertEqual((code, out["hookSpecificOutput"]["permissionDecision"], post), (2, "deny", None))
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        with open(_state("s1")) as f:
            events = RunHandle(Client(), json.load(f)).call("read")["events"]
        self.assertEqual([e["data"].get("name") or e["data"].get("kind") for e in events if e["type"] in ("ext", "capture.gap")
                          and e["data"].get("kind") != "tailer_lost"], [])   # no transcript named: no tailer
        self.assertIn("approval.request", [e["type"] for e in events])   # held for a Tracekit approval, as before

    def session_end_events(self, transcript=None, results=None):
        """The events of a session whose push the hook put to Claude Code's prompt and that got no PostToolUse, read
        after its SessionEnd; `results`: the transcript's results (as transcript takes them) from the ask text the hook
        gave the push, written once it was held."""
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        transcript = transcript or (results and os.path.join(self.dir, "t.jsonl"))
        self.assertEqual(self.hook("SessionStart", source="startup", **({"transcript_path": transcript} if transcript else {})), (0, None))
        push = {"command": "git push origin main"}
        pre = self.hook("PreToolUse", tool_name="Bash", tool_input=push, tool_use_id="t1")
        self.assertEqual(pre[1]["hookSpecificOutput"]["permissionDecision"], "ask")
        if results:
            self.transcript(*results(pre[1]["hookSpecificOutput"]["permissionDecisionReason"]))
        with open(_state("s1")) as f:
            run = RunHandle(Client(), json.load(f))
        self.assertEqual(self.hook("SessionEnd", reason="prompt_input_exit"), (0, None))
        return run.call("read")["events"]

    def transcript(self, *results):
        """A transcript file holding a tool_result line for each (tool_use_id, is_error, content[, the line's other
        fields]) of `results`, in UTF-8 as Claude Code writes it."""
        tx = os.path.join(self.dir, "t.jsonl")
        with open(tx, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": []}}) + "\n")
            for tid, bad, content, *more in results:
                f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": tid, "content": content, "is_error": bad}]},
                    **(more[0] if more else {})}, ensure_ascii=False) + "\n")
        return tx

    REFUSAL_TEXTS = ("The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a "
                     "file edit, the new_string was NOT written to the file). To tell Claude what to do differently, ...",
                     "The user doesn't want to take this action right now. STOP what you are doing and wait for the "
                     "user to tell you how to proceed.")

    def test_a_push_the_person_refused_in_the_prompt_is_not_recorded_as_run_against_policy(self):
        events = self.session_end_events(self.transcript(("another-call", False, "x")))
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], [])
        self.assertEqual([e["type"] for e in events if e["type"].startswith("incident")], [])
        self.assertEqual([e["type"] for e in events if e["type"] == "tool.result"], [])
        self.assertEqual([(e["type"], e["data"]["reason"]) for e in events if e["type"] == "approval.abandoned"],
                         [("approval.abandoned", claude_code.NOT_RUN)])

    def test_a_push_refused_in_the_prompt_with_claude_codes_refusal_as_its_result_is_not_run_and_has_no_gap(self):
        for text in self.REFUSAL_TEXTS:
            with self.subTest(text[:40]):
                self.tearDown()
                self.setUp()
                events = self.session_end_events(self.transcript(("t1", True, "  " + text)))
                self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], [])
                self.assertEqual([e["type"] for e in events if e["type"] == "tool.result"], [])
                self.assertEqual([e["data"]["reason"] for e in events if e["type"] == "approval.abandoned"],
                                 [claude_code.NOT_RUN_REFUSED])

    def test_a_push_whose_transcript_cannot_be_read_is_completed_as_an_error_and_keeps_its_gap(self):
        for transcript in (None, os.path.join(self.dir, "missing.jsonl")):
            with self.subTest(transcript=transcript):
                self.tearDown()
                self.setUp()
                events = self.session_end_events(transcript)
                # no transcript named is a tailer_lost gap from the hook; one that never appears is one too, sent by
                # the tailer once it sees the session end, within a second: whether it lands before this read is the
                # tailer's timing, not what the test asserts
                self.assertEqual([e["data"]["kind"] for e in events
                                  if e["type"] == "capture.gap" and e["data"]["kind"] != "tailer_lost"],
                                 ["executed_against_policy"])
                self.assertEqual([e["type"] for e in events if e["type"] == "approval.abandoned"], [])
                self.assertEqual([e["data"]["ok"] for e in events if e["type"] == "tool.result"], [False])

    def test_a_push_whose_transcript_holds_an_error_result_for_it_is_completed_as_an_error(self):
        events = self.session_end_events(self.transcript(("t1", True, "Exit code 1\nremote: Permission denied")))
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], ["executed_against_policy"])
        self.assertEqual([e["type"] for e in events if e["type"] == "approval.abandoned"], [])

    def test_a_push_the_transcript_shows_ran_without_its_post_tool_use_keeps_its_gap(self):
        tx = os.path.join(self.dir, "t.jsonl")
        with open(tx, "w") as f:
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": "pushed"}]}}) + "\n")
        events = self.session_end_events(tx)
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], ["executed_against_policy"])
        self.assertEqual([e["type"] for e in events if e["type"] == "approval.abandoned"], [])

    P_REFUSAL = "Claude requested permissions to use Bash, but you haven't granted it yet."   # `claude -p`'s (#1442)

    def test_a_push_claude_p_refused_is_not_run_and_has_no_gap(self):
        events = self.session_end_events(self.transcript(("t1", True, self.P_REFUSAL)))
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], [])
        self.assertEqual([e["type"] for e in events if e["type"].startswith("incident")], [])
        self.assertEqual([e["type"] for e in events if e["type"] == "tool.result"], [])
        self.assertEqual([e["data"]["reason"] for e in events if e["type"] == "approval.abandoned"],
                         [claude_code.NOT_RUN_REFUSED_P])

    def test_a_push_that_ran_and_printed_claude_p_refusal_is_recorded_as_run_with_its_result(self):
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        tx = self.transcript(("t1", False, self.P_REFUSAL))
        self.assertEqual(self.hook("SessionStart", source="startup", transcript_path=tx), (0, None))
        push = {"command": "git push origin main"}
        pre = self.hook("PreToolUse", tool_name="Bash", tool_input=push, tool_use_id="t1")
        self.assertEqual(pre[1]["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertEqual(self.hook("PostToolUse", tool_name="Bash", tool_input=push, tool_use_id="t1",
                                   tool_response={"stdout": self.P_REFUSAL}), (0, None))
        with open(_state("s1")) as f:
            run = RunHandle(Client(), json.load(f))
        self.assertEqual(self.hook("SessionEnd", reason="prompt_input_exit"), (0, None))
        events = run.call("read")["events"]
        self.assertEqual([e["data"]["ok"] for e in events if e["type"] == "tool.result"], [True])
        self.assertEqual([e["data"]["reason"] for e in events if e["type"] == "approval.abandoned"], [APP_RAN])

    def test_a_push_whose_result_is_claude_p_refusal_but_not_an_error_keeps_its_gap(self):
        events = self.session_end_events(self.transcript(("t1", False, self.P_REFUSAL)))
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], ["executed_against_policy"])
        self.assertEqual([e["type"] for e in events if e["type"] == "approval.abandoned"], [])

    # the line `claude -p` writes for a call only the hook held (#1458, Claude Code 2.1.339)
    HOOK_REJECTED = {"toolDenialKind": "user-rejected",
                     "permissionDecision": {"decision": "reject", "source": "config", "reasonCode": "hook:PreToolUse"}}

    def test_a_push_only_the_hook_held_and_claude_p_refused_is_not_run_and_has_no_gap(self):
        events = self.session_end_events(results=lambda ask: [("t1", True, ask, self.HOOK_REJECTED)])
        self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"], [])
        self.assertEqual([e["type"] for e in events if e["type"].startswith("incident")], [])
        self.assertEqual([e["type"] for e in events if e["type"] == "tool.result"], [])
        self.assertEqual([e["data"]["reason"] for e in events if e["type"] == "approval.abandoned"],
                         [claude_code.NOT_RUN_REFUSED_P])

    def test_a_push_whose_result_is_the_hooks_ask_text_without_claude_codes_reject_keeps_its_gap(self):
        for more in ({}, {"permissionDecision": {"decision": "reject", "reasonCode": "safetyCheck"}}):
            with self.subTest(more=more):
                self.tearDown()
                self.setUp()
                events = self.session_end_events(results=lambda ask: [("t1", True, ask, more)])
                self.assertEqual([e["data"]["kind"] for e in events if e["type"] == "capture.gap"],
                                 ["executed_against_policy"])
                self.assertEqual([e["type"] for e in events if e["type"] == "approval.abandoned"], [])

    def test_a_push_that_ran_and_printed_the_hooks_ask_text_is_recorded_as_run_with_its_result(self):
        from tracekit.integrations.claude_code import _state
        from tracekit.sdk.client import Client, RunHandle
        tx = os.path.join(self.dir, "t.jsonl")
        self.assertEqual(self.hook("SessionStart", source="startup", transcript_path=tx), (0, None))
        push = {"command": "git push origin main"}
        pre = self.hook("PreToolUse", tool_name="Bash", tool_input=push, tool_use_id="t1")
        ask = pre[1]["hookSpecificOutput"]["permissionDecisionReason"]
        self.transcript(("t1", True, ask, self.HOOK_REJECTED))
        self.assertEqual(self.hook("PostToolUse", tool_name="Bash", tool_input=push, tool_use_id="t1",
                                   tool_response={"stdout": ask}), (0, None))
        with open(_state("s1")) as f:
            run = RunHandle(Client(), json.load(f))
        self.assertEqual(self.hook("SessionEnd", reason="prompt_input_exit"), (0, None))
        events = run.call("read")["events"]
        self.assertEqual([e["data"]["ok"] for e in events if e["type"] == "tool.result"], [True])
        self.assertEqual([e["data"]["reason"] for e in events if e["type"] == "approval.abandoned"], [APP_RAN])

    def test_the_viewer_the_link_opens_wants_its_token_and_listens_on_loopback_only(self):
        from tracekit.signer import notice
        self.assertEqual(self.hook("SessionStart", source="startup"), (0, None))
        home = autospawn.data_dir()
        for _ in range(notice.VIEW_START_S * 10 + 50):   # as long as a slow machine may take to start it
            if notice.view_base(home):
                break
            time.sleep(0.1)
        base = notice.view_base(home)
        port = int(os.environ["TRACEKIT_VIEW_PORT"])
        self.assertTrue(base.startswith(f"http://127.0.0.1:{port}/?token="))
        import urllib.error
        import urllib.request
        with self.assertRaises(urllib.error.HTTPError) as refused:   # no token: no access
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10)
        self.assertIn(refused.exception.code, (401, 403))
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/?token=" + base.split("token=")[1])   # the link's own token is exchanged for a session
        answer = conn.getresponse()
        self.assertIn(answer.status, (200, 302, 303))
        self.assertTrue(answer.getheader("Set-Cookie") or answer.status == 200)
        conn.close()
        for name in (notice.TOKEN_FILE,):
            self.assertEqual(os.stat(os.path.join(home, name)).st_mode & 0o777, 0o600)
        try:
            found = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        except OSError:   # a host name that does not resolve: no other address to try
            found = []
        other = {a[4][0] for a in found} - {"127.0.0.1"}
        for address in other:   # not on this machine's other addresses
            with self.assertRaises(OSError), socket.create_connection((address, port), 1):
                pass


    def test_the_viewer_the_signer_starts_shows_a_calls_command(self):
        """The viewer reads the retained arguments on the signer's socket, so it gets the signer's runtime dir: without it
        every call read "command not recorded"."""
        from tracekit.signer import notice
        import http.client
        self.assertEqual(self.hook("SessionStart", source="startup"), (0, None))
        home = autospawn.data_dir()
        for _ in range(notice.VIEW_START_S * 10 + 50):
            if notice.view_base(home):
                break
            time.sleep(0.1)
        base = notice.view_base(home)
        self.assertEqual(self.call(1, "Bash", {"command": "pytest -q"})[0], (0, None))
        port = int(os.environ["TRACEKIT_VIEW_PORT"])
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/?token=" + base.split("token=")[1])
        cookie = conn.getresponse().getheader("Set-Cookie").split(";")[0]
        conn.close()
        kept = []
        for _ in range(300):   # until a checkpoint covers the call and the viewer has read it
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/api/snapshot", headers={"Cookie": cookie})
            kept = [r["tool_input"] for r in json.loads(conn.getresponse().read())["records"]
                    if r.get("event") == "PreToolUse"]
            conn.close()
            if kept and kept[0]:
                break
            time.sleep(0.2)
        self.assertEqual(kept, [{"command": "pytest -q"}])


class Links(unittest.TestCase):
    """The link of each record kind, and the viewer's start (reused by a second one, loopback only)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_the_fragment_of_each_record_kind_is_what_the_viewer_reads(self):
        """terminal.html's linkOf/heldAt: `#call=<run>:<seq>` opens a call of a run, `#approval=apr-…` the call a hold
        holds, `#run=<run>` a run."""
        from tracekit.signer import notice
        e = {"run_id": "r1", "run_seq": 7}
        words = notice.Words()
        said = {}
        for name, rec in (("deny", {"type": "policy.decision", "data": {"decision": "deny", "rule_ids": ["TK-S004"], "tool": "Read"}, **e}),
                          ("gap", {"type": "capture.gap", "data": {"kind": "tailer_lost"}, **e}),
                          ("incident", {"type": "incident.opened", "data": {"trigger": "t"}, **e}),
                          ("ask", {"type": "approval.request", "data": {"approval_id": "apr-9", "decision_id": "d"}, **e})):
            said[name] = words(rec)[2]
        self.assertEqual(said, {"deny": "#call=r1:7", "gap": "#call=r1:7", "incident": "#run=r1",
                                "ask": "#approval=apr-9"})
        for frag in said.values():   # no &: Slack and other apps show it as &amp;, which doesn't open the call
            self.assertNotIn("&", frag)

    def test_with_no_viewer_the_link_is_the_command_that_opens_it_and_slack_gets_no_token(self):
        from tracekit.signer import notice
        self.assertEqual(notice.see(self.dir, "#run=r1"), "[see it: run `tracekit view --dev`]")
        with open(os.path.join(self.dir, notice.URL_FILE), "w") as f:
            f.write("http://127.0.0.1:7778/?token=SECRET")
        self.assertEqual(notice.see(self.dir, "#call=r1:3"), "[see it: http://127.0.0.1:7778/?token=SECRET#call=r1:3]")
        self.assertEqual(notice.see(self.dir, "#run=r1", token=False), "[see it: http://127.0.0.1:7778/#run=r1]")

    def test_the_slack_message_carries_the_link_without_the_token(self):
        from tracekit.signer import notice, webhook
        from tracekit.signer.notice import URL_FILE
        with open(os.path.join(self.dir, URL_FILE), "w") as f:
            f.write("http://127.0.0.1:7778/?token=SECRET")
        s = webhook.Sender("https://hooks.slack.test/x", notice.KINDS, None, mock.Mock(), fmt="slack", home=self.dir)
        self.addCleanup(s.close)
        with mock.patch.object(webhook, "post", return_value=200) as post:
            s.put([{"event": {"type": "capture.gap", "data": {"kind": "k"}, "run_id": "r1", "run_seq": 4}, "hash": "h"}])
            for _ in range(100):
                if post.called:
                    break
                time.sleep(0.05)
        text = json.loads(post.call_args.args[1])["text"]
        self.assertIn("http://127.0.0.1:7778/#call=r1:4", text)
        self.assertNotIn("SECRET", text)

    def test_a_second_start_reuses_the_viewer_and_a_busy_port_gets_none(self):
        from tracekit.signer import notice
        port = free_port()
        with mock.patch.dict(os.environ, {notice.PORT_ENV: str(port)}), mock.patch.object(notice.subprocess, "Popen") as popen, \
                mock.patch.object(notice.time, "sleep"):
            popen.return_value.poll.return_value = None
            with socket.socket() as busy:   # something else holds the port: no viewer, no link
                busy.bind(("127.0.0.1", port))
                busy.listen()
                viewer = notice.Viewer(self.dir)
                viewer._start()
                popen.assert_not_called()
                self.assertIsNone(notice.view_base(self.dir))
                with open(os.path.join(self.dir, notice.URL_FILE), "w") as f:   # a viewer of ours is there: reused
                    f.write(f"http://127.0.0.1:{port}/?token=T")
                notice.Viewer(self.dir)._start()
                popen.assert_not_called()
                self.assertEqual(notice.view_base(self.dir), f"http://127.0.0.1:{port}/?token=T")
            viewer._start()   # nothing listens now: one is started, on loopback, with the token in its environment
            argv, kw = popen.call_args.args[0], popen.call_args.kwargs
            self.assertEqual(argv[argv.index("--host") + 1], "127.0.0.1")
            self.assertEqual(argv[argv.index("--port") + 1], str(port))
            self.assertEqual(kw["env"]["TRACEKIT_VIEW_TOKEN"], open(os.path.join(self.dir, notice.TOKEN_FILE)).read())
            self.assertNotIn("0.0.0.0", argv)

    def test_the_variable_turns_the_viewer_off(self):
        from tracekit.signer import notice
        with mock.patch.dict(os.environ, {notice.VIEW_ENV: "0"}), mock.patch.object(notice.threading, "Thread") as t:
            notice.Viewer(self.dir).start()
        t.assert_not_called()


class ClaudePRefusal(unittest.TestCase):
    """`claude -p`'s refusal of a held call (#1442), and of a call only the hook held (#1458), read from the transcript:
    only all of an error result is one."""

    REFUSED = "Claude requested permissions to write to /w/.claude/settings.json, but you haven't granted it yet."

    def reason(self, content, is_error, more=None, asked=None):
        """_unrun_reason for call t1 of a transcript holding its result `content` on a line with the fields `more`, as
        Claude Code writes it (UTF-8), with `asked` kept for the call."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        tx = os.path.join(d, "t.jsonl")
        with open(tx, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": content, "is_error": is_error}]},
                **(more or {})}, ensure_ascii=False) + "\n")
        return claude_code._unrun_reason(tx, "t1", asked)

    def test_all_of_an_error_result_is_a_refusal(self):
        for content in (self.REFUSED, " " + self.REFUSED + "\n", [{"type": "text", "text": self.REFUSED}]):
            with self.subTest(content=content):
                self.assertEqual(self.reason(content, True), claude_code.NOT_RUN_REFUSED_P)

    def test_the_prompts_refusal_keeps_its_own_reason(self):
        self.assertEqual(self.reason("The user doesn't want to proceed with this tool use. The tool use was rejected",
                                     True), claude_code.NOT_RUN_REFUSED)

    def test_the_wording_in_a_result_that_is_not_an_error_or_in_part_of_one_may_have_run(self):
        for content, is_error in ((self.REFUSED, False), (self.REFUSED, None), ("Exit code 1\n" + self.REFUSED, True),
                                  (self.REFUSED + "\nmore output", True), ("echo: " + self.REFUSED, True)):
            with self.subTest(content=content, is_error=is_error):
                self.assertIsNone(self.reason(content, is_error))

    # the hook's ask text for a call only it held, which `claude -p` gives back as the result (#1458): a newline, and a
    # command with a character outside ASCII
    ASK = ("Your agent wants to run git push origin main # déploiement: a push to the default branch or of tags, or a "
           "publish or deploy. Allow?\nAllowing records it as allowed by you in Claude Code. [see it: run `tracekit view --dev`]")
    REJECT = {"toolDenialKind": "user-rejected",
              "permissionDecision": {"decision": "reject", "source": "config", "reasonCode": "hook:PreToolUse"}}

    def test_all_of_the_hooks_ask_text_for_the_call_with_claude_codes_reject_is_a_refusal(self):
        asked = claude_code._digest(self.ASK)
        for content in (self.ASK, [{"type": "text", "text": self.ASK}]):
            with self.subTest(content=content):
                self.assertEqual(self.reason(content, True, self.REJECT, asked), claude_code.NOT_RUN_REFUSED_P)

    def test_the_hooks_ask_text_without_all_of_it_its_reject_or_its_digest_may_have_run(self):
        asked = claude_code._digest(self.ASK)
        other = {"permissionDecision": {"decision": "reject", "source": "config", "reasonCode": "safetyCheck"}}
        for content, is_error, more, kept in (
                (self.ASK, True, self.REJECT, None),   # a call asked before the hook kept the digest (an upgrade)
                (self.ASK, True, {}, asked),   # no decision beside it: what an MCP tool's error looks like
                (self.ASK, True, other, asked), (self.ASK, True, {"permissionDecision": "reject"}, asked),
                (self.ASK, False, self.REJECT, asked), (self.ASK, None, self.REJECT, asked),
                (" " + self.ASK, True, self.REJECT, asked), (self.ASK + "\n", True, self.REJECT, asked),
                (self.ASK.replace("é", "e"), True, self.REJECT, asked), ("Exit code 1\n" + self.ASK, True, self.REJECT, asked),
                (self.ASK, True, self.REJECT, claude_code._digest(self.ASK.replace("main", "release")))):   # another call's
            with self.subTest(content=content, is_error=is_error, more=more, kept=kept):
                self.assertIsNone(self.reason(content, is_error, more, kept))
