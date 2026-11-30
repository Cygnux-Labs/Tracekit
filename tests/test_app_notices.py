"""What each coding agent's own window shows of Tracekit (claude_code.SHOWS): a notable call that ran and the session's
summary in the app's message field, a held call in the app's own prompt, a block's reason with its `[see it: …]` link.
Each case runs the app's hook (harness_hooks.run) on a payload of its documented shape and pins the JSON it writes."""
import io
import json
import os
import sys
import threading
import unittest
from unittest import mock

import adapter_contract as ac
from tracekit import agent_hooks
from tracekit.integrations import claude_code, harness_hooks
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
# an app whose window shows a block's reason, and the field it is in
BLOCKS = {"codex": lambda out: out["hookSpecificOutput"]["permissionDecisionReason"], "gemini": lambda out: out["reason"],
          "cursor": lambda out: out["user_message"], "cline": lambda out: out["errorMessage"],
          "copilot": lambda out: out["permissionDecisionReason"]}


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
        self.decision, self.ids, self.sent, self.completed, mutex = "allow", [], [], [], threading.Lock()
        self.signer = FakeSigner(lambda tool, args: (self.decision, self.ids))

        def handle(identity, frame):
            with mutex:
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
            return set(names)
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

    def asks(self, harness, mode, build):
        self.decision, self.ids = "ask", ["TK-A003"]
        return self.hook(harness, dict(build("git push --force"), permission_mode=mode))

    def test_qwen_and_codebuddy_put_a_held_call_to_their_own_prompt(self):
        for harness in ("qwen", "codebuddy"):
            with self.subTest(harness=harness):
                code, out, err = self.asks(harness, "default", SAYS[harness])
                self.assertEqual((code, err), (0, ""))
                said = json.loads(out)["hookSpecificOutput"]
                self.assertEqual((said["hookEventName"], said["permissionDecision"]), ("PreToolUse", "ask"))
                self.assertRegex(said["permissionDecisionReason"], rf"^Your agent wants to run git push --force: .*\. Allow\?\n"
                                                                   rf"Allowing records it as allowed by you in "
                                                                   rf"{'Qwen Code' if harness == 'qwen' else 'CodeBuddy Code'}\. "
                                                                   rf"\[see it: ")
                self.assertEqual(set(json.loads(out)), {"hookSpecificOutput"})

    def test_a_held_call_the_app_ran_after_asking_is_recorded_as_the_apps_word(self):
        self.asks("qwen", "default", SAYS["qwen"])
        done = dict(SAYS["qwen"]("git push --force"), hook_event_name="PostToolUse", tool_response={"output": "ok"})
        self.assertEqual(self.hook("qwen", done)[0], 0)
        self.assertEqual([c.get("app_allowed") for c in self.completed], [{"harness": "qwen-code", "via": "prompt"}])

    def test_a_hold_stays_a_block_where_the_apps_prompt_may_not_be_the_persons(self):
        for harness, mode in (("qwen", "yolo"), ("qwen", "auto-edit"), ("qwen", None), ("codebuddy", "bypassPermissions"),
                              ("codebuddy", None), ("codex", "default"), ("gemini", "default"), ("droid", "default")):
            with self.subTest(harness=harness, mode=mode):
                p = dict(SAYS[harness]("git push --force"), permission_mode=mode)
                if mode is None:
                    del p["permission_mode"]
                self.decision, self.ids = "ask", ["TK-A003"]
                code, out, err = self.hook(harness, p)
                self.assertNotEqual(code, 0)
                self.assertNotIn('"ask"', out)
                self.assertIn("HELD, nothing ran", out + err)
        with mock.patch.dict(os.environ, {claude_code.ASK_ENV: "0"}):
            code, out, _ = self.asks("qwen", "default", SAYS["qwen"])
        self.assertEqual(code, 2)

    def test_a_block_the_app_shows_ends_with_the_link(self):
        self.decision, self.ids = "deny", ["TK-D007"]
        cases = {"codex": payload("codex", "rm -rf ~"), "gemini": payload("gemini", "rm -rf ~"),
                 "cursor": payload("cursor", "rm -rf ~"),
                 "copilot": {"sessionId": "n-1", "toolCallId": "c1", "toolName": "bash", "toolArgs": {"command": "rm -rf ~"}}}
        with open(os.path.join(DATA, "cline.json"), encoding="utf-8") as f:
            cline = json.load(f)[0]
        cases["cline"] = cline["payload"]
        for harness, p in cases.items():
            with self.subTest(harness=harness):
                code, out, err = self.hook(harness, p, "preToolUse" if harness == "copilot" else cline.get("event") if harness == "cline" else None)
                reason = BLOCKS[harness](json.loads(out))
                self.assertTrue(reason.startswith("[tracekit] BLOCKED, nothing ran"), reason)
                self.assertTrue(reason.endswith(f"\n{SEE}"), reason)
                self.assertLessEqual(len(reason), 500)

    def test_a_block_the_app_does_not_show_carries_no_link(self):
        self.decision, self.ids = "deny", ["TK-D007"]
        for harness in ("qwen", "codebuddy", "droid"):
            with self.subTest(harness=harness):
                code, out, err = self.hook(harness, SAYS[harness]("rm -rf ~"))
                self.assertEqual(code, 2)
                self.assertNotIn("[see it:", out + err)

    def test_every_app_in_the_table_is_one_the_hooks_know(self):
        self.assertLessEqual(set(claude_code.SHOWS), set(agent_hooks.AGENT_NAMES.values()) | {"claude-code"})
        for agent, shows in claude_code.SHOWS.items():
            self.assertTrue(shows.say or shows.ask or shows.block, agent)   # (an app that shows nothing is not listed)


if __name__ == "__main__":
    sys.exit(unittest.main())
