"""The adapter contract (tests/adapter_contract.py) for the Claude Code v2 hook (tracekit/integrations/claude_code.py).

The driver plays Claude Code: it sends PreToolUse, runs the tool when the hook lets it, and reports the outcome with
PostToolUse or PostToolUseFailure. Each event runs the hook's entry point in this process with a client of its own,
as each Claude Code event is a process of its own; between events the hook keeps its state in the runtime dir.
tests/test_hook_v2.py runs the hook as the command `tracekit init` wires.
"""
import contextlib
import errno
import io
import json
import os
import random
import re
import threading
import time
import unittest
from unittest import mock

import adapter_contract as ac
from tracekit.deploy import files
from tracekit.integrations import claude_code
from tracekit.sdk.client import Client, SignerUnavailable
from tracekit.signer import service
from tracekit.signer.rpc_schema import RPCError

TOOLS = {f.__name__: f for f in ac.TOOLS}


class Driver:
    SKIP = {"retry": "Claude Code gives every tool use its own tool_use_id and never runs one twice",
            "saved_state": "the PreToolUse hook holds the call while it waits for the approval: there is no saved "
                           "state to resume in a new process, replay or edit",
            "modes": "every hook event is a process: there is no async or streaming path",
            "l1": "no state wrapper (the hook's L1 is the transcript tailer, M1b-07)"}

    def __init__(self, case, signer_path):
        self.case, d = case, ac.tmpdir(case)
        # the contract's person answers while the hook holds the call (Slack, the viewer): the waiting setting;
        # RetryDriver plays the default
        env = mock.patch.dict(os.environ, {"TRACEKIT_SIGNER": signer_path, "TRACEKIT_RUNTIME_DIR": os.path.join(d, "run"),
                                           "HOME": os.path.join(d, "home"),
                                           claude_code.WAIT_ENV: str(claude_code.APPROVAL_WAIT_S)})
        env.start()
        case.addCleanup(env.stop)
        for k in ("TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY"):
            os.environ.pop(k, None)
        self.client = Client(signer_path)
        case.addCleanup(self.client.close)
        # Claude Code starts a session with SessionStart, which registers its run: one with no SessionStart and no
        # state is one that went on after its SessionEnd (a later run: claude_code._run)
        case.assertEqual(self.hook("SessionStart", None, None, None, source="startup"), (0, ""))

    def run(self):
        st = claude_code._load(claude_code._state("s1"))   # retries while a hook replaces it (Windows)
        return {"run_id": st["run_id"], "run_token": st["run_token"]}

    def hook(self, event, tcid, tool, args, **fields):
        payload = {"hook_event_name": event, "session_id": "s1", "tool_use_id": tcid, "tool_name": tool,
                   "tool_input": args, **fields}
        err, self.stdout = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps(payload))), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(self.stdout):
            return claude_code._entry(), err.getvalue()

    def requested(self, tcid):
        """The approval the hook waits for on this call, if any yet."""
        if not os.path.exists(claude_code._state("s1")):
            return None
        return next((a["approval_id"] for a in self.client.approval_list({"run_id": self.run()["run_id"]})["approvals"]
                     if a["tool_call_id"] == tcid and a["state"] == "requested"), None)

    def call(self, tool, args, tcid="call-1", mode="sync"):
        ac.RAN.clear()
        self.pending, self.pre = (tool, args, tcid), {}
        self.waiting = threading.Thread(target=lambda: self.pre.update(out=self.hook("PreToolUse", tcid, tool, args),
                                                                       said=self.stdout.getvalue()))
        self.waiting.start()
        while self.waiting.is_alive():
            aid = self.requested(tcid)
            if aid:
                return {"ran": [], "seen": None, "is_error": False, "continued": False, "raised": None,
                        "approval_id": aid}
            time.sleep(0.02)
        return self.finish()

    def resume(self, hint=ac.HINT, replay=False):
        self.waiting.join(60)
        return self.finish()

    def finish(self):
        (tool, args, tcid), (code, err) = self.pending, self.pre["out"]
        # a blocked call: Claude Code hands the reason to the model as the tool's error result and the turn goes on
        out = {"ran": [], "seen": err, "is_error": code == 2, "continued": True, "raised": None, "approval_id": None}
        if code == 2:
            return out
        self.case.assertEqual(code, 0, err)
        if self.pre["said"]:   # Claude Code runs the hook's updatedInput instead
            args = json.loads(self.pre["said"])["hookSpecificOutput"]["updatedInput"]
        try:
            out["seen"] = TOOLS[tool](**args)
            event, fields = "PostToolUse", {"tool_response": {"stdout": out["seen"]}}
        except Exception as e:
            out["raised"] = f"{type(e).__name__}: {e}"
            event, fields = "PostToolUseFailure", {"error": str(e)}
        self.case.assertEqual(self.hook(event, tcid, tool, args, **fields), (0, ""))
        out["ran"] = list(ac.RAN)
        return out


class TestOnFakeSigner(ac.Contract, ac.OnFake, unittest.TestCase):
    driver = Driver


class TestOnRealSigner(ac.Contract, ac.OnReal, unittest.TestCase):
    driver = Driver


class RetryDriver(Driver):
    """Claude Code by default (no TRACEKIT_APPROVAL_WAIT): the hook blocks a held call at once, naming its approval;
    once a person has approved it, the model sends the same call again under a new tool_use_id (`resume`)."""

    def __init__(self, case, signer_path):
        super().__init__(case, signer_path)
        os.environ.pop(claude_code.WAIT_ENV)
        self.tries = 0

    def pre_tool_use(self, tool, args, tcid):
        ac.RAN.clear()
        self.pending = (tool, args, tcid)
        self.pre = {"out": self.hook("PreToolUse", tcid, tool, args), "said": self.stdout.getvalue()}
        held = re.match(r"\[tracekit\] HELD, nothing ran: (\S+) ", self.pre["out"][1])
        return dict(self.finish(), approval_id=held and held[1])

    def call(self, tool, args, tcid="call-1", mode="sync"):
        return self.pre_tool_use(tool, args, tcid)

    def resume(self, hint=ac.HINT, replay=False):
        self.tries += 1
        tool, args, tcid = self.pending
        return self.pre_tool_use(tool, args, f"{tcid.split('.')[0]}.{self.tries}")


class ApproveThenRetry:
    """Approve, then retry (docs/approvals.md#approve-then-retry), with the contract's tools and signers."""
    driver = RetryDriver
    setUp, approve, paused, recorded, assert_bound = (ac.Contract.setUp, ac.Contract.approve, ac.Contract.paused,
                                                      ac.Contract.recorded, ac.Contract.assert_bound)

    def held_again(self, out, aid):
        self.assertEqual(out["ran"], [])
        self.assertTrue(out["approval_id"], out)
        self.assertNotEqual(out["approval_id"], aid)

    def test_the_approved_call_runs_once_when_the_agent_sends_it_again(self):
        aid = self.paused()
        self.held_again(self.d.resume(), aid)   # sent again before the person answered: held, with its own approval
        self.approve(aid)
        out = self.d.resume()
        self.assertEqual((out["ran"], out["seen"], out["is_error"]), (["pay"], "paid 1500", False))
        self.assertEqual([e["data"]["approval_id"] for e in self.events(self.d.run())
                          if e["type"] == "approval.consumed"], [aid])
        self.assert_bound()
        self.held_again(self.d.resume(), aid)   # once: sent a third time, it waits for a person again

    def test_the_signers_copy_runs_on_the_retry(self):
        self.approved = dict(ac.PAY, cents=7)   # T2: the approved arguments, not the framework's
        self.approve(self.paused())
        out = self.d.resume()
        self.assertEqual((out["ran"], out["seen"], out["is_error"]), (["pay"], "paid 7", False))
        self.assert_bound()

    def test_a_rejected_call_never_runs_when_sent_again(self):
        aid = self.paused()
        self.approve(aid, "reject")
        self.held_again(self.d.resume(), aid)
        self.assertEqual(self.recorded("tool.result"), [])


class TestApproveThenRetryOnFakeSigner(ApproveThenRetry, ac.OnFake, unittest.TestCase):
    pass


class TestApproveThenRetryOnRealSigner(ApproveThenRetry, ac.OnReal, unittest.TestCase):
    pass


def failing(method, exc):
    """Client.call raising `exc` for `method`, as a signer that refuses it or cannot be reached."""
    real = Client.call

    def call(client, m, req=None):
        if m == method:
            raise exc
        return real(client, m, req)
    return mock.patch.object(Client, "call", call)


def _gaps(evs):
    """The run's gaps but the tailer_lost these payloads get: they name no transcript, so no tailer starts."""
    return [e["data"].get("kind") for e in evs if "gap" in e["type"] and e["data"].get("kind") != "tailer_lost"]


class TestHookOnRealSigner(ac.OnReal, unittest.TestCase):
    def setUp(self):
        ac.RAN.clear()
        self.d = Driver(self, self.serve_signer())

    def pre(self, tool="echo", args=None, tcid="t1"):
        return self.d.hook("PreToolUse", tcid, tool, args or {"text": "x"})

    def set_fail_modes(self, modes):
        self.assertEqual(self.d.hook("SessionStart", None, None, None)[0], 0)
        with open(claude_code._state("s1")) as f:
            st = json.load(f)
        with open(claude_code._state("s1"), "w") as f:
            json.dump(dict(st, fail_modes=modes), f)

    def test_every_call_of_a_long_session_is_decided_on_one_stream(self):
        for i in range(101):   # each hook a new client: more than the signer's 64 streams per run
            self.assertEqual(self.pre(tcid=f"t{i}"), (0, ""))
            self.assertEqual(self.d.hook("PostToolUse", f"t{i}", "echo", {"text": "x"}, tool_response="x"), (0, ""))
        evs = self.events(self.d.run())
        types = [e["type"] for e in evs]
        self.assertEqual((types.count("policy.decision"), types.count("tool.result")), (101, 101))
        self.assertFalse(_gaps(evs), types)

    def test_a_subagents_calls_are_signed_with_its_agent_id(self):
        """Claude Code 2.1.316's hook input: a main session's call carries no agent_id; a Task-tool subagent's carries
        its agent_id and agent_type, on PreToolUse and PostToolUse alike. Both calls are in the session's run."""
        sub = {"agent_id": "a272a0b95321d4c5d", "agent_type": "general-purpose"}
        for tcid, fields in (("main-call", {}), ("sub-call", sub)):
            args = {"command": f"echo {tcid}", "description": "Print"}
            self.assertEqual(self.d.hook("PreToolUse", tcid, "Bash", args, **fields), (0, ""))
            self.assertEqual(self.d.hook("PostToolUse", tcid, "Bash", args, tool_response={"stdout": tcid}, **fields),
                             (0, ""))
        got = [(e["type"], e["data"]["tool_use_id"], e["agent_id"], e["parent_id"]) for e in self.events(self.d.run())
               if e["type"] in ("policy.decision", "tool.result")]
        self.assertEqual(got, [("policy.decision", "main-call", "main", None),
                               ("tool.result", "main-call", "main", None),
                               ("policy.decision", "sub-call", "general-purpose:" + sub["agent_id"], "main"),
                               ("tool.result", "sub-call", "general-purpose:" + sub["agent_id"], "main")])

    def test_a_subagents_type_is_kept_beside_its_id_when_the_event_format_holds_both(self):
        """The payload's agent_type names what kind of sub-agent made the call (a viewer shows it); one that would push
        the id past the format's 200 characters, or isn't text, leaves the id alone."""
        for i, (kind, signed) in enumerate((("Explore", "Explore:a1"), ("x" * 200, "a1"), (7, "a1"), ("", "a1"))):
            tcid, args = f"sub-{i}", {"command": f"echo {i}", "description": "Print"}
            with self.subTest(agent_type=kind):
                self.assertEqual(self.d.hook("PreToolUse", tcid, "Bash", args, agent_id="a1", agent_type=kind), (0, ""))
                got = [e["agent_id"] for e in self.events(self.d.run()) if e["type"] == "policy.decision"
                       and e["data"]["tool_use_id"] == tcid]
                self.assertEqual(got, [signed])

    def test_a_subagent_id_the_event_format_cannot_hold_is_signed_as_the_main_agents(self):
        """An agent_id the signer would refuse (not a string of 1 to 200 characters) or the client could not send (a
        lone surrogate) leaves the call decided and signed, as the main agent's, like a call with none."""
        bad = (7, "a" * 201, "", "\ud800x")
        for i, aid in enumerate(bad):
            tcid, args = f"bad-{i}", {"command": f"echo {i}", "description": "Print"}
            with self.subTest(agent_id=aid):
                self.assertEqual(self.d.hook("PreToolUse", tcid, "Bash", args, agent_id=aid), (0, ""))
                self.assertEqual(self.d.hook("PostToolUse", tcid, "Bash", args, tool_response={"stdout": "x"},
                                             agent_id=aid), (0, ""))
        got = [(e["type"], e["data"]["tool_use_id"], e["agent_id"], e["parent_id"]) for e in self.events(self.d.run())
               if e["type"] in ("policy.decision", "tool.result")]
        self.assertEqual(got, [(kind, f"bad-{i}", "main", None) for i in range(len(bad))
                               for kind in ("policy.decision", "tool.result")])

    def test_a_refusal_blocks_even_when_the_run_fails_open(self):
        self.set_fail_modes({"default": "open"})
        for method in ("decide", "approval_consume"):
            with failing(method, RPCError("quota_exceeded", "streams_per_run")):
                code, err = self.pre()
            self.assertEqual(code, 2, method)
            self.assertIn("quota_exceeded", err)

    def test_an_ask_blocks_when_the_approval_cannot_be_requested_or_awaited(self):
        self.set_fail_modes({"default": "open"})
        for method, exc in (("approval_request", RPCError("quota_exceeded", "pending_approvals")),
                            ("approval_wait", SignerUnavailable("gone"))):
            with failing(method, exc):
                code, err = self.pre("pay", ac.PAY, tcid=method)
            self.assertEqual(code, 2, method)
            # #587: no approval to name when none was requested, and the outcome, not a hook error
            self.assertRegex(err, r"\[tracekit\] NOT APPROVED, nothing ran(: apr-\S+)? \(\S+\): "
                                  + ("RPCError" if method == "approval_request" else "SignerUnavailable"))
            self.assertNotIn("hook error", err)

    def test_an_approved_call_blocks_when_its_consume_fails(self):
        self.set_fail_modes({"default": "open"})
        real = Client.call

        def call(client, m, req=None):
            if m == "approval_wait":
                return {"state": "approved"}
            if m == "approval_consume":
                raise SignerUnavailable("gone")
            return real(client, m, req)
        with mock.patch.object(Client, "call", call):
            code, err = self.pre("pay", ac.PAY)
        self.assertEqual(code, 2)
        self.assertIn("[tracekit] BLOCKED, nothing ran.\nWhy: approval_consume failed: gone\n", err)   # with the reason

    def test_parallel_hooks_reach_the_signer_in_order(self):
        self.assertEqual(self.d.hook("SessionStart", None, None, None)[0], 0)
        n, go, codes, real = 16, threading.Barrier(16), [], Client.call

        def jittered(client, m, req=None):   # each hook a process the OS schedules as it likes
            time.sleep(random.random() / 50)
            return real(client, m, req)

        def tool_call(i):   # Claude Code runs the hooks of parallel tool calls at the same time
            go.wait()
            for name in ("PreToolUse", "PostToolUse"):
                c = Client()
                try:
                    codes.append(claude_code._handle(c, {"hook_event_name": name, "tool_name": "echo",
                                                         "tool_input": {"text": "x"}, "tool_response": "x"},
                                                     name, "s1", f"t{i}"))
                finally:
                    c.close()
        threads = [threading.Thread(target=tool_call, args=(i,)) for i in range(n)]
        with mock.patch.object(Client, "call", jittered):
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
        self.assertEqual(codes, [0] * 2 * n)
        evs = self.events(self.d.run())
        types = [e["type"] for e in evs]
        self.assertEqual((types.count("policy.decision"), types.count("tool.result")), (n, n))
        self.assertFalse(_gaps(evs), types)

    def test_a_rate_limited_hook_waits_its_turn(self):
        # dev mode: the tailer reading a long transcript spends the agent uid's event rate, which the hooks share
        self.service.quotas.limits = service.Limits(events_per_s=20, burst=1)
        self.assertEqual(self.d.hook("UserPromptSubmit", None, None, None, prompt="Fix the pager.")[0], 0)
        for i in range(3):
            self.assertEqual(self.pre(tcid=f"t{i}"), (0, ""))
            self.assertEqual(self.d.hook("PostToolUse", f"t{i}", "echo", {"text": "x"}, tool_response="x"), (0, ""))
        evs = self.events(self.d.run())
        types = [e["type"] for e in evs]
        self.assertEqual((types.count("input.observed"), types.count("policy.decision"), types.count("tool.result")),
                         (1, 3, 3))
        self.assertFalse(_gaps(evs), types)

    def test_a_stop_marker_the_signer_refuses_is_only_missing(self):
        """The hook's end-of-turn marker at Stop (#835 review, round 4) never blocks: one the signer refuses is just
        missing (its client_seq is the signer's usual gap of a lost observe), and the next Stop records its own."""
        self.assertEqual(self.d.hook("SessionStart", None, None, None)[0], 0)
        with failing("observe", RPCError("quota_exceeded", "events_per_run")):
            self.assertEqual(self.d.hook("Stop", None, None, None), (0, ""))
        self.assertEqual(self.d.hook("Stop", None, None, None), (0, ""))
        evs = self.events(self.d.run())
        self.assertEqual([e["data"]["source"] for e in evs if e["type"] == "input.observed"], ["claude-code:Stop"])

    def test_signer_unreachable_follows_the_runs_fail_mode(self):
        self.set_fail_modes({"default": "closed"})
        with failing("decide", SignerUnavailable("gone")):
            self.assertEqual(self.pre()[0], 2)
        self.set_fail_modes({"default": "open"})
        with failing("decide", SignerUnavailable("gone")):
            self.assertEqual(self.pre()[0], 0)

    def test_a_local_io_error_blocks_even_when_the_run_fails_open(self):
        self.set_fail_modes({"default": "open"})
        real = files.write_json

        def full(path, obj, *a, **kw):   # the session state can't be written: the call could not be counted
            if isinstance(obj, dict) and obj.get("seq"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, obj, *a, **kw)
        with mock.patch.object(files, "write_json", full):
            code, err = self.pre()
        self.assertEqual(code, 2)
        self.assertIn("No space left on device", err)

    def test_an_allowed_call_is_consumed_before_it_runs(self):
        with failing("approval_consume", RPCError("unknown_tool_call", "x")):
            self.assertEqual(self.pre()[0], 2)
        self.assertEqual(self.pre(tcid="t2"), (0, ""))

    def test_session_start_prunes_call_state_after_the_idle_timeout_and_session_state_after_its_keep(self):
        self.assertEqual(self.pre(), (0, ""))   # t1 never gets its PostToolUse
        idle, kept = time.time() - service.IDLE_S - 1, time.time() - claude_code.SESSION_KEEP_S - 1
        aged = {claude_code._state("s0"): kept, claude_code._state("s0")[:-len(".json")] + ".lock": idle,
                claude_code._state("s1", "t1"): idle, claude_code._state("s2"): idle,
                claude_code._state("s3")[:-len(".json")] + ".lock": idle}
        for f, t in aged.items():
            open(f, "a").close()
            os.utime(f, (t, t))
        self.assertEqual(self.d.hook("SessionStart", None, None, None)[0], 0)
        self.assertEqual([os.path.exists(f) for f in aged], [False, False, False, True, False])
        self.assertTrue(os.path.exists(claude_code._state("s1")))
