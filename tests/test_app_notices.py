"""What each coding agent's own window shows of Tracekit (claude_code.SHOWS): a notable call that ran and the session's
summary in the app's message field, a block's `[see it: …]` link (with the viewer's token only where the model can't read
it). Each case runs the app's hook (harness_hooks.run) on a payload of its documented shape and pins the JSON it writes."""
import io
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

import adapter_contract as ac
from tracekit import agent_hooks
from tracekit.integrations import claude_code, harness_hooks
from tracekit.policy2.engine import Engine
from tracekit.sdk import autospawn
from tracekit.signer import notice
from tracekit.signer.service import SignerService
from tracekit.testing import FakeSigner

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "harness")
SEE = "[see it: run `tracekit view --dev`]"
SECRET = f"[tracekit] Your agent is reading a secret: cat ~/.npmrc. {SEE}"


def recorded(harness):
    """The first recorded payload of `harness`: a shell call."""
    with open(os.path.join(DATA, harness + ".json"), encoding="utf-8") as f:
        return json.load(f)[0]["payload"]


def payload(harness, command, sid="n-1", **extra):
    p = recorded(harness)
    return dict(p, session_id=sid, tool_input=dict(p["tool_input"], command=command), **extra)


# each app that has a message field, with the payload of its docs' shape for a shell call
SAYS = {"codex": lambda cmd: payload("codex", cmd), "gemini": lambda cmd: payload("gemini", cmd),
        "qwen": lambda cmd: payload("qwen", cmd), "codebuddy": lambda cmd: payload("codebuddy", cmd),
        "droid": lambda cmd: {"session_id": "n-1", "hook_event_name": "PreToolUse", "tool_name": "Execute",
                              "tool_input": {"command": cmd}}}
# an app whose window shows a block, the field the model reads it in, and the one only the person sees (if there is one)
BLOCKS = {"codex": lambda out: out["hookSpecificOutput"]["permissionDecisionReason"], "gemini": lambda out: out["reason"],
          "cursor": lambda out: out["agent_message"], "cline": lambda out: out["errorMessage"],
          "copilot": lambda out: out["permissionDecisionReason"]}
PERSON = {"codex": lambda out: out["systemMessage"], "gemini": lambda out: out["systemMessage"],
          "cursor": lambda out: out["user_message"]}


class Notices(unittest.TestCase):
    def setUp(self):
        d = ac.tmpdir(self)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": os.path.join(d, "run"), "HOME": os.path.join(d, "home"),
                                           "USERPROFILE": os.path.join(d, "home"),
                                           "LOCALAPPDATA": os.path.join(d, "home", "local"),
                                           "XDG_DATA_HOME": os.path.join(d, "home", "data"),
                                           "TRACEKIT_CLIENT_HOME": os.path.join(d, "client")})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", "GEMINI_SESSION_ID", claude_code.WAIT_ENV, claude_code.ASK_ENV):
            os.environ.pop(k, None)
        agent = mock.patch.object(claude_code, "AGENT", claude_code.AGENT)
        agent.start()
        self.addCleanup(agent.stop)
        python = mock.patch.object(sys, "executable", "/usr/bin/python3")   # Codex's commands name it: not this machine's path
        python.start()
        self.addCleanup(python.stop)
        self.decision, self.ids, self.sent, self.completed, self.methods, mutex = "allow", [], [], [], [], threading.Lock()
        self.signer = FakeSigner(lambda tool, args: (self.decision, self.ids))

        def handle(identity, frame):
            with mutex:
                self.methods.append(frame["method"])
                if frame["method"] == "decide":
                    self.sent.append(frame["tool"])
                if frame["method"] == "complete":
                    self.completed.append(frame)
                return getattr(self.signer, frame.pop("method"))(frame)
        os.environ["TRACEKIT_SIGNER"] = ac._serve(self, handle)

    def hook(self, harness, p, event=None):
        out, err = io.StringIO(), io.StringIO()
        code = harness_hooks.run(harness, json.dumps(p), out, err, event=event)
        return code, out.getvalue(), err.getvalue()

    def test_a_secret_read_that_ran_is_told_in_the_apps_message_field(self):
        self.ids = ["TK-F034"]
        for harness, build in SAYS.items():
            with self.subTest(harness=harness):
                code, out, err = self.hook(harness, build("cat ~/.npmrc"))
                self.assertEqual((code, json.loads(out), err), (0, {"systemMessage": SECRET}, ""))

    def test_an_app_with_no_message_field_gets_the_plain_allow_it_always_got(self):
        self.ids = ["TK-F034"]
        agy = recorded("antigravity")   # (agy's call is in toolCall.args)
        agy["toolCall"]["args"]["CommandLine"] = "cat ~/.npmrc"
        for harness, plain, p, event in (
                ("cursor", {"permission": "allow"}, payload("cursor", "cat ~/.npmrc"), None),
                ("antigravity", {"decision": "allow"}, agy, "PreToolUse"),
                ("goose", "", payload("goose", "cat ~/.npmrc"), None), ("crush", "", payload("crush", "cat ~/.npmrc"), None),
                ("devin", "", payload("devin", "cat ~/.npmrc"), None), ("openhands", "", payload("openhands", "cat ~/.npmrc"), None)):
            with self.subTest(harness=harness):
                code, out, err = self.hook(harness, p, event)
                self.assertEqual((code, json.loads(out) if out else "", err), (0, plain, ""))

    def test_an_ordinary_call_tells_nothing_and_builds_no_text(self):
        with mock.patch.object(claude_code, "_see") as see, mock.patch.object(claude_code, "_summary") as summary:
            for harness, build in SAYS.items():
                with self.subTest(harness=harness):
                    code, out, err = self.hook(harness, build("pytest -q"))
                    self.assertEqual((code, out, err), (0, "" if harness != "gemini" else "{}", ""))
        see.assert_not_called()
        summary.assert_not_called()

    def test_an_ordinary_call_in_an_app_with_a_message_field_imports_what_one_without_does(self):
        def imported(harness, sid):
            names, real = [], __import__

            def spy(name, *args, **kw):
                names.append(name)
                return real(name, *args, **kw)
            with mock.patch("builtins.__import__", spy):
                self.hook(harness, payload(harness, "pytest -q", sid))
            # Tracekit's own modules: a standard library function's inner import (time, re) depends on what earlier
            # tests in the same worker left loaded, which flaked on CI; the notice code is what must stay unloaded
            return {n for n in names if n == "tracekit" or n.startswith(("tracekit.", "."))}
        imported("codex", "w1")   # (the first call of a process loads the lazy modules both paths share)
        self.assertEqual(imported("codex", "c1"), imported("crush", "c2"))

    def test_the_session_summary_is_told_at_the_end_in_the_apps_message_field(self):
        for harness, build in SAYS.items():
            with self.subTest(harness=harness):
                self.hook(harness, build("pytest -q"))
                self.hook(harness, dict(build("pytest -q"), hook_event_name="AfterTool" if harness == "gemini" else "PostToolUse",
                                        tool_response={"output": "ok"}))
                end = {"session_id": "n-1", "hook_event_name": "SessionEnd", "reason": "exit", "cwd": "/w"}
                code, out, err = self.hook(harness, end)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out), {"systemMessage": "[tracekit] This session: 1 call · ran tests once · "
                                                                    f"recording complete, no gaps {SEE}"})

    def test_an_app_with_no_message_field_ends_its_session_in_silence(self):
        self.hook("cursor", payload("cursor", "pytest -q"))
        end = {"conversation_id": "n-1", "hook_event_name": "sessionEnd", "reason": "exit"}
        self.assertEqual(self.hook("cursor", end)[1], "{}")

    def test_the_summary_is_built_after_the_run_is_closed(self):
        self.hook("codex", payload("codex", "pytest -q"))
        self.hook("codex", dict(payload("codex", "pytest -q"), hook_event_name="PostToolUse", tool_response={"output": "ok"}))
        self.hook("codex", {"session_id": "n-1", "hook_event_name": "SessionEnd", "reason": "exit", "cwd": "/w"})
        self.assertIn("read", self.methods)
        self.assertLess(self.methods.index("close_run"), self.methods.index("read"))

    def test_a_hold_is_a_block_in_every_app_and_mode(self):
        self.decision, self.ids = "ask", ["TK-A003"]
        for harness in SAYS:
            for mode in ("default", "yolo", "auto-edit", "bypassPermissions", None):
                with self.subTest(harness=harness, mode=mode):
                    p = dict(SAYS[harness]("git push --force"), permission_mode=mode)
                    if mode is None:
                        del p["permission_mode"]
                    code, out, err = self.hook(harness, p)
                    self.assertNotEqual(code, 0)
                    self.assertNotIn('"ask"', out)
                    self.assertIn("HELD, nothing ran", out + err)

    def blocked(self, harness, p, event=None):
        code, out, err = self.hook(harness, p, event)
        return json.loads(out), err

    def cases(self, command):
        cases = {"codex": payload("codex", command), "gemini": payload("gemini", command),
                 "cursor": payload("cursor", command),
                 "copilot": {"sessionId": "n-1", "toolCallId": "c1", "toolName": "bash", "toolArgs": {"command": command}}}
        with open(os.path.join(DATA, "cline.json"), encoding="utf-8") as f:
            cline = json.load(f)[0]
        cases["cline"] = cline["payload"]
        events = {"copilot": "preToolUse", "cline": cline.get("event")}
        return [(h, p, events.get(h)) for h, p in cases.items()]

    def test_a_block_the_app_shows_ends_with_the_link_where_the_model_cannot_read_it(self):
        self.decision, self.ids = "deny", ["TK-D007"]
        for harness, p, event in self.cases("rm -rf ~"):
            with self.subTest(harness=harness):
                out, err = self.blocked(harness, p, event)
                reason = BLOCKS[harness](out)
                self.assertTrue(reason.startswith("[tracekit] BLOCKED, nothing ran"), reason)
                self.assertLessEqual(len(reason), 500)
                if harness in PERSON:   # a field only the person sees; the model's reason has no link
                    self.assertNotIn("[see it:", reason + err)
                    self.assertTrue(PERSON[harness](out).endswith(SEE), out)
                else:
                    self.assertTrue(reason.endswith(f"\n{SEE}"), reason)

    def test_the_viewer_token_never_reaches_a_field_the_model_reads(self):
        os.makedirs(autospawn.data_dir(), exist_ok=True)
        with open(os.path.join(autospawn.data_dir(), notice.URL_FILE), "w", encoding="utf-8") as f:
            f.write("http://127.0.0.1:59999/?token=SECRETTOKEN")
        for decision, ids in (("deny", ["TK-D007"]), ("ask", ["TK-A003"])):
            self.decision, self.ids = decision, ids
            for harness, p, event in self.cases("git push --force"):
                with self.subTest(harness=harness, decision=decision):
                    out, err = self.blocked(harness, p, event)
                    model = json.dumps({k: v for k, v in out.items() if k not in ("systemMessage", "user_message")})
                    self.assertNotIn("token=", model + err)
                    if harness in PERSON:   # the person still gets the link that opens the call
                        self.assertIn("token=SECRETTOKEN", PERSON[harness](out))
                    reason = BLOCKS[harness](out)
                    self.assertLessEqual(len(reason), 500)
                    # the fit keeps the refuse command of a hold and the Agent line of a stop (a hold's longer Agent line
                    # is the line a 500-character message gives up, test_hook_v2)
                    self.assertIn("reject" if decision == "ask" else "\nAgent: ", reason)

    def test_cursors_message_with_the_link_keeps_500_characters_and_the_approve_command(self):
        """Cursor's user_message is the block plus the person's link: the link was added after the 500-character fit, so
        a long hold with a real link came to 626 characters (limits.md promises 500)."""
        from tracekit.sdk.client import stopped
        aid = "apr-" + "0" * 32
        msg = stopped(f"HELD, nothing ran: {aid} (TK-A043), expires 09:27 CET.",
                      "moving money (a Stripe, PayPal or Square charge, payout, transfer or refund), or a GET to one "
                      "that has a side effect, through the provider's API or CLI",
                      f"look with `tracekit approvals show {aid}`; allow once with `tracekit approvals approve {aid}`; "
                      f"refuse with `tracekit approvals reject {aid}`.")
        link = "[see it: http://127.0.0.1:7778/?token=" + "x" * 43 + f"#approval={aid}]"
        out = io.StringIO()
        agent_hooks._reply("cursor", out, False, msg, True, {"link": link})
        user = json.loads(out.getvalue())["user_message"]
        self.assertLessEqual(len(user), 500)
        self.assertTrue(user.endswith(link))
        self.assertIn(f"approve {aid}", user)

    def test_codexs_hold_keeps_the_reject_command_whatever_the_interpreter_path(self):
        """Codex's commands name the interpreter by its full path; at ~120 characters and more the fit dropped the
        refuse command, and the person was not told how to reject."""
        from tracekit.sdk.client import stopped
        aid = "apr-" + "0" * 32
        for size in (20, 120, 200):
            exe = "/" + "p" * (size - len("/python")) + "/python"
            with self.subTest(path=size), mock.patch.object(sys, "executable", exe):
                cmd = claude_code.approvals_cmd("", use_interpreter=True)
                msg = stopped(f"HELD, nothing ran: {aid} (TK-A043), expires 09:27 CET.",
                              "moving money through the provider's API or CLI",
                              f"look with `!{cmd} show {aid}`; allow once with `!{cmd} approve {aid}`; "
                              f"refuse with `!{cmd} reject {aid}`.")
                out = io.StringIO()
                agent_hooks._reply("codex", out, False, msg, True)
                reason = json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertLessEqual(len(reason), 500)
                self.assertIn(f"approve {aid}", reason)
                self.assertIn(f"reject {aid}" if size == 20 else "refuse with `reject` in place of `approve`", reason)

    def test_an_app_that_shows_no_block_carries_no_link(self):
        self.decision, self.ids = "deny", ["TK-D007"]
        for harness in ("qwen", "codebuddy", "droid"):
            with self.subTest(harness=harness):
                code, out, err = self.hook(harness, SAYS[harness]("rm -rf ~"))
                self.assertEqual(code, 2)
                self.assertNotIn("[see it:", out + err)

    def test_every_app_in_the_table_is_one_the_hooks_know(self):
        self.assertLessEqual(set(claude_code.SHOWS), set(agent_hooks.AGENT_NAMES.values()) | {"claude-code"})
        for agent, shows in claude_code.SHOWS.items():
            self.assertTrue(shows.say or shows.block, agent)   # (an app that shows nothing is not listed)


class RefusedHold(unittest.TestCase):
    """Qwen Code and CodeBuddy Code send no PostToolUse for a call the person refuses in their own prompt (and Qwen's
    headless mode and subagents turn an ask into a deny under the same payload), so a hold there is a block: the record
    can't tell a refusal from a run, and would write an executed_against_policy gap for a call that never ran."""

    def setUp(self):
        d = ac.tmpdir(self)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": os.path.join(d, "run"), "HOME": os.path.join(d, "home"),
                                           "USERPROFILE": os.path.join(d, "home"),
                                           "LOCALAPPDATA": os.path.join(d, "home", "local"),
                                           "XDG_DATA_HOME": os.path.join(d, "home", "data"),
                                           "TRACEKIT_CLIENT_HOME": os.path.join(d, "client"),
                                           "TRACEKIT_NOTIFY": "0", "TRACEKIT_VIEW_LINKS": "0"})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", claude_code.WAIT_ENV, claude_code.ASK_ENV):
            os.environ.pop(k, None)
        agent = mock.patch.object(claude_code, "AGENT", claude_code.AGENT)
        agent.start()
        self.addCleanup(agent.stop)
        self.dir = ac.tmpdir(self)
        self.service = SignerService(self.dir, policy=Engine({"ask": [{"id": "R-PUSH", "tool": "^Bash$", "pattern": "push"}]}),
                                     grace_s=0)
        self.addCleanup(self.service.close)
        os.environ["TRACEKIT_SIGNER"] = ac._serve(self, self.service.handle_frame)

    def hook(self, harness, p):
        out, err = io.StringIO(), io.StringIO()
        return harness_hooks.run(harness, json.dumps(p), out, err), out.getvalue(), err.getvalue()

    def test_a_held_call_in_default_mode_is_blocked_and_leaves_no_false_gap(self):
        for harness, tool in (("qwen", "run_shell_command"), ("codebuddy", "Bash")):
            with self.subTest(harness=harness):
                sid = f"{harness}-refused"
                base = {"session_id": sid, "transcript_path": None, "cwd": "/w"}
                self.hook(harness, {**base, "hook_event_name": "SessionStart", "source": "startup"})
                code, out, err = self.hook(harness, {**base, "hook_event_name": "PreToolUse", "tool_name": tool,
                                                     "tool_input": {"command": "git push origin main"},
                                                     "tool_use_id": "t1", "permission_mode": "default"})
                self.assertEqual(code, 2)
                self.assertNotIn('"ask"', out)
                self.assertIn("HELD, nothing ran: apr-", err)
                run_id = claude_code._load(claude_code._state(sid))["run_id"]
                self.hook(harness, {**base, "hook_event_name": "SessionEnd", "reason": "other"})   # no PostToolUse came
                self.service.sweep(time.monotonic() + 1)
                with open(os.path.join(self.dir, "store", "records.jsonl"), "rb") as f:
                    events = [e for e in (json.loads(line)["event"] for line in f.read().splitlines())
                              if e["run_id"] == run_id]
                self.assertEqual([e["data"] for e in events if e["type"] == "capture.gap"
                                  and e["data"].get("kind") == "executed_against_policy"], [])


if __name__ == "__main__":
    sys.exit(unittest.main())
