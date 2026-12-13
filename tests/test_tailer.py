"""The L1 transcript tailer (tracekit/tailer.py) against an in-process signer: what it records from a Claude Code
transcript, each way of losing the transcript (a signer-written tailer_lost gap), the delegated token the system-mode
tailer calls with, and the hook starting it at SessionStart."""
import contextlib
import glob
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

from factories import TOO_DEEP_JSON
from tracekit import install, tailer
from tracekit.deploy import files
from tracekit.format.canon import event_hash
from tracekit.identity.base import CallerIdentity
from tracekit.sdk.client import SignerUnavailable
from tracekit.signer import service as svc
from tracekit.signer.rpc_schema import REQUESTS, RPCError

ME = CallerIdentity("uid", str(os.getuid()) if hasattr(os, "getuid") else "0", True)
TAILER = CallerIdentity("uid", "999998", True)
ARGS = {"command": "ls -la"}
TOOL_USE = {"type": "assistant", "uuid": "u-1", "message": {"id": "msg_1", "model": "claude-x", "content": [
    {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": ARGS}]}}
RESULT = {"type": "user", "uuid": "u-2", "message": {"content": [
    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "file listing"}]}}
PROMPT = {"type": "user", "uuid": "u-3", "message": {"role": "user", "content": "deploy the build to staging-7731"}}
NEXT = {"type": "assistant", "uuid": "u-4", "message": {"id": "msg_2", "model": "claude-x", "content": [
    {"type": "tool_use", "id": "toolu_2", "name": "Read", "input": {"file_path": "a.txt"}}]}}
# the lines Claude Code writes before a tool_use line of the same message: one per content block
THINKING = {"type": "assistant", "uuid": "u-5", "cwd": "/work/proj", "message": {"id": "msg_1", "model": "claude-x",
            "content": [{"type": "thinking", "thinking": "list the files first", "signature": "EqQBsealed"}]}}
SAID = {"type": "assistant", "uuid": "u-6", "cwd": "/work/proj", "message": {"id": "msg_1", "model": "claude-x",
        "content": [{"type": "text", "text": "Listing the files."}]}}
# a message's usage as Claude Code writes it on each of the message's lines, and as the tailer signs it
USAGE = {"input_tokens": 6, "output_tokens": 412, "cache_read_input_tokens": 150_000, "cache_creation_input_tokens": 1_200,
         "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 1_200},
         "server_tool_use": {"web_search_requests": 0}, "service_tier": "standard"}
SIGNED = {"input_tokens": 6, "output_tokens": 412, "cache_read_tokens": 150_000, "cache_write_tokens": 1_200}
THINK = {"type": "thinking", "thinking": "plan the listing first", "signature": "EqQBsealed"}
TEXT = {"type": "text", "text": "Listing the files now."}


def turn(mid, *blocks, model="claude-opus-5-5"):
    """The lines Claude Code writes for message `mid`: one per content block, each with the message's usage and its
    stop_reason (tool_use when it calls a tool)."""
    stop = "tool_use" if any(b["type"] == "tool_use" for b in blocks) else "end_turn"
    return [{"type": "assistant", "uuid": f"u-{mid}-{i}", "timestamp": "2026-10-01T08:15:42.123Z", "cwd": "/work/proj",
             "message": {"id": mid, "model": model, "role": "assistant", "stop_reason": stop, "content": [b],
                         "usage": USAGE}} for i, b in enumerate(blocks)]


def call(tcid, args=ARGS):
    return {"type": "tool_use", "id": tcid, "name": "Bash", "input": args}


def line(e):
    return (json.dumps(e) + "\n").encode()


def use_line(tcid, tool, args, wire=None):
    """A tool_use line as Claude Code writes it: `args` its transcript input, `wire` what the model sent (the same
    but for SendMessage, whose input Claude Code fills in with content, recipient and type)."""
    return {"type": "assistant", "uuid": "u-" + tcid, "message": {
        "id": "msg_" + tcid, "model": "claude-opus-5-5", "role": "assistant", "stop_reason": "tool_use",
        "content": [{"type": "tool_use", "id": tcid, "name": tool, "input": args, "caller": {"type": "direct"}}]},
        "wireToolInputs": {tcid: args if wire is None else wire}, "isSidechain": False}


class Run:
    """The run handle the tailer calls, answered in process for `identity`."""

    def __init__(self, signer, out, identity=ME, token=None):
        self.signer, self.identity, self.seq = signer, identity, 0
        self.run_id, self.run_token = out["run_id"], token or out["run_token"]

    def call(self, method, **fields):
        req = {"run_id": self.run_id, "run_token": self.run_token, **fields}
        if "request_id" in REQUESTS[method]["properties"]:
            req["request_id"] = uuid.uuid4().hex
        if "client_seq" in REQUESTS[method]["properties"] and "client_seq" not in fields:
            req.update(stream="tailer", client_seq=self.seq)
            self.seq += 1
        return self.signer.call(self.identity, method, req)


class InProcess:
    """The hook's client, answered in process by `signer` as ME."""

    def __init__(self, signer):
        self.signer = signer

    def register_run(self, req):
        return self.call("register_run", req)

    def call(self, method, req=None, **fields):
        req = {**(req or {}), **fields}
        if "request_id" in REQUESTS[method]["properties"]:
            req.setdefault("request_id", uuid.uuid4().hex)
        return self.signer.call(ME, method, req)


class _Ending:
    """A run handle with no signer: once `closing`, every call but tailer_lost is refused run_closed (a closing run's
    grace window takes late gap records); `lost`: the tailer_lost reasons."""

    def __init__(self):
        self.closing, self.lost = False, []

    def call(self, method, **fields):
        if method == "tailer_lost":
            self.lost.append(fields["reason"])
        elif self.closing:
            raise RPCError("run_closed", "the run is closed")
        return {}


@unittest.skipIf(os.name == "nt", "the tailer is POSIX-only")
class Tailer(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.signer = svc.SignerService(os.path.join(self.d, "data"), grace_s=600, fsck_every_s=0,
                                        authorize={f"uid:{TAILER.subject}": install.TAILER_METHODS})
        self.addCleanup(self.signer.close)
        self.out = self.signer.register_run({"request_id": "r", "agent": {"name": "claude-code"}})
        self.run = Run(self.signer, self.out)
        self.path = os.path.join(self.d, "session.jsonl")

    def write(self, *entries, mode="ab"):
        with open(self.path, mode) as f:
            f.write(b"".join(e if isinstance(e, bytes) else line(e) for e in entries))

    def tail(self, *steps, uid=None, run=None, status=None, offsets=None):
        """Tail until every step has run, one per wake."""
        until, steps = os.path.join(self.d, "until"), list(steps)
        open(until, "w").close()

        def wait():
            steps.pop(0)() if steps else os.remove(until)
        tailer.tail(run or self.run, self.path, os.getuid() if uid is None else uid, until, wait, status, offsets)

    def test_only_a_system_mode_tailer_sends_heartbeats(self):
        """The dev signer grants no tailer_heartbeat (a hook watches a dev tailer by its lock), so a dev tailer that sent
        one was refused it in every session with a transcript, and the viewer raised that as an alert."""
        for lock, sent in ((None, True), (os.path.join(self.d, "lock"), False)):
            with self.subTest(lock=lock):
                methods = []

                class Recording(Run):
                    def call(self_, method, **fields):
                        methods.append(method)
                        return super().call(method, **fields)
                run = Recording(self.signer, self.out)
                self.write(TOOL_USE, mode="wb")
                until = os.path.join(self.d, "until")
                open(until, "w").close()
                tailer.tail(run, self.path, os.getuid(), until, lambda: os.remove(until), lock=lock)
                self.assertEqual("tailer_heartbeat" in methods, sent, methods)

    def events(self):
        return Run(self.signer, self.out).call("read", limit=1000)["events"]

    def lost(self):
        return [e["data"]["reason"] for e in self.events()
                if e["type"] == "capture.gap" and e["data"]["kind"] == "tailer_lost"]

    def test_tool_uses_and_results_become_model_events_accepted_in_the_closing_window(self):
        self.write(TOOL_USE, RESULT)
        Run(self.signer, self.out).call("close_run")
        self.tail(lambda: self.write(NEXT))
        ex = [e["data"] for e in self.events() if e["type"] == "model.exchange"]
        self.assertEqual([(x["exchange_id"], x["phase"]) for x in ex], [("msg_1", "response"), ("msg_2", "response")])
        self.assertEqual([(t["id"], t["name"], t["executed_by"]) for t in ex[0]["tool_uses"]],
                         [("toolu_1", "Bash", "client")])
        self.assertTrue(ex[0]["tool_uses"][0]["args_commitment"].startswith("hmac-sha256:"))
        self.assertEqual((ex[0]["tool_results_sent"], ex[1]["tool_results_sent"]), ([], ["toolu_1"]))
        self.assertEqual(self.lost(), [])

    def sub(self, *entries, name="agent-a1.jsonl"):
        """Append to a subagent's transcript, where Claude Code writes it: <session>/subagents/agent-*.jsonl (a
        workflow's agent's: <session>/subagents/workflows/<workflow>/agent-*.jsonl)."""
        path = os.path.join(self.d, "session", "subagents", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "ab") as f:
            f.write(b"".join(line(e) for e in entries))
        return path

    def test_subagent_tool_uses_are_reported_as_they_appear(self):
        self.write(TOOL_USE)
        sub_use = {**NEXT, "message": {**NEXT["message"], "id": "msg_s1"}}
        self.tail(lambda: self.sub(PROMPT), lambda: self.sub(sub_use), lambda: self.write(RESULT))
        ex = [e["data"] for e in self.events() if e["type"] == "model.exchange" and e["data"]["phase"] == "response"]
        self.assertEqual(sorted(x["exchange_id"] for x in ex), ["msg_1", "msg_s1"])
        self.assertEqual([t["id"] for x in ex if x["exchange_id"] == "msg_s1" for t in x["tool_uses"]], ["toolu_2"])
        self.assertEqual(self.lost(), [])

    def test_a_subagent_line_already_read_edited_in_place_is_lost(self):
        self.write(TOOL_USE)
        path = self.sub(NEXT)

        def edit():
            with open(path, "r+b") as f:
                data = f.read()
                f.seek(0)
                f.write(data.replace(b"a.txt", b"b.txt"))
        self.tail(lambda: None, edit, lambda: None)
        self.assertIn("subagent transcript agent-a1.jsonl: a line already read changed in place", self.lost()[0])

    def test_a_workflows_agents_calls_reconcile_and_a_decide_no_transcript_asks_for_is_still_fabricated(self):
        """A workflow's agents (Claude Code's Workflow tool) decide under the session's run, and their transcripts are in
        <session>/subagents/workflows/<workflow>/: the tailer never read them, so each of their calls was a
        reconcile.fabricated gap (60,227 in one dev store). Read, they reconcile; a decide no transcript asks for is
        still fabricated."""
        hook = Run(self.signer, self.out)
        for tcid, tool, args in (("toolu_1", "Bash", ARGS), ("toolu_2", "Read", {"file_path": "a.txt"}),
                                 ("toolu_9", "Bash", {"command": "ls /tmp"})):
            hook.call("decide", tool_call_id=tcid, tool=tool, args=args, args_source="parsed")
        self.write(TOOL_USE)
        wf_use = {**NEXT, "message": {**NEXT["message"], "id": "msg_w1"}}
        self.tail(lambda: self.sub(wf_use, name=os.path.join("workflows", "wf_1-a2b", "agent-a2.jsonl")))
        hook.call("close_run")
        self.signer.sweep(time.monotonic() + 3600)
        with open(os.path.join(self.d, "data", "store", "records.jsonl"), "rb") as f:
            events = [json.loads(x)["event"] for x in f.read().splitlines()]
        self.assertEqual([(e["type"], e.get("tool_call_id")) for e in events if e["type"].startswith("reconcile.")],
                         [("reconcile.fabricated", "toolu_9")])
        self.assertEqual(self.lost(), [])

    def reconciled(self, calls, *lines):
        """The run's reconcile records (type, tool_call_id), sorted, once the hook decided `calls` ((tool_call_id, tool,
        args as Claude Code's PreToolUse hook gets them) each) and the tailer read `lines` in the session's
        transcript."""
        hook = Run(self.signer, self.out)
        for tcid, tool, args in calls:
            hook.call("decide", tool_call_id=tcid, tool=tool, args=args, args_source="parsed")
        self.write(*lines)
        self.tail()
        hook.call("close_run")
        self.signer.sweep(time.monotonic() + 3600)
        with open(os.path.join(self.d, "data", "store", "records.jsonl"), "rb") as f:
            events = [json.loads(x)["event"] for x in f.read().splitlines()]
        return sorted((e["type"], e.get("tool_call_id")) for e in events if e["type"].startswith("reconcile."))

    def test_what_claude_code_drops_or_fills_in_before_its_hooks_is_no_args_mismatch(self):
        """Claude Code hands its PreToolUse hook a tool use's input without the keys the tool does not take (a model
        sends run_in_background to an Agent tool that runs every agent in the background, persistent and timeout to
        Monitor, description to Write), with Monitor's default timeout_ms, and with the summary a SendMessage the model
        gave none gets: its message's first line, cut to 200 characters. The transcript keeps the input as the model
        sent it, so each of these calls was a reconcile.args_mismatch (50 in one run of the maintainer's)."""
        agent = {"description": "Fix HORIZON freeze on large runs", "subagent_type": "general-purpose",
                 "prompt": "Fix a real performance bug in the viewer's HORIZON page.\n\nWork in a worktree."}
        message = ("One change of scope from the owner: HORIZON gets its own docs page. In the same PR:\n\n"
                   "1. Create docs/horizon.md.")
        send = {"to": "a1ee34a4514e05472", "message": message, "content": message[:49] + "…",
                "recipient": "a1ee34a4514e05472", "type": "message"}
        long = "From the owner: " + "the demo map must look as rich as a real heavy session " * 5 + "\nBuild it."
        long_send = {**send, "message": long, "content": long[:49] + "…"}
        monitor = {"command": "tail -f /tmp/tkhz/hq3.log | grep --line-buffered -E 'place:|Traceback'",
                   "description": "orbit/place capture: completion, errors, or stalls"}
        write = {"file_path": "/work/proj/notes.md", "content": "# Notes\n"}
        # a held Bash call the model retried with its description reworded runs under the approved arguments (#509)
        bash = {"command": "make test", "description": "Run the tests"}
        calls = [("toolu_a", "Agent", agent), ("toolu_s", "SendMessage", {**send, "summary": message.split("\n")[0]}),
                 ("toolu_l", "SendMessage", {**long_send, "summary": long.split("\n")[0][:199] + "…"}),
                 ("toolu_m", "Monitor", {**monitor, "timeout_ms": 300000}),
                 ("toolu_p", "Monitor", {**monitor, "timeout_ms": 1800000}), ("toolu_w", "Write", write),
                 ("toolu_r", "Bash", bash)]
        found = self.reconciled(calls, use_line("toolu_a", "Agent", {**agent, "run_in_background": "true"}),
                                use_line("toolu_s", "SendMessage", send, wire={"to": send["to"], "message": message}),
                                use_line("toolu_l", "SendMessage", long_send, wire={"to": send["to"], "message": long}),
                                use_line("toolu_m", "Monitor", {**monitor, "timeout": "1500000"}),
                                use_line("toolu_p", "Monitor", {**monitor, "persistent": "true", "timeout_ms": 1800000}),
                                use_line("toolu_w", "Write", {**write, "description": "x"}),
                                use_line("toolu_r", "Bash", {**bash, "description": "Run the test suite again"}))
        self.assertEqual(found, [])
        self.assertEqual(self.lost(), [])

    def test_other_arguments_a_missing_decide_and_a_decide_no_transcript_asks_for_are_still_gaps(self):
        """What compared() leaves out is Claude Code's own: arguments the hook saw that the model did not ask for, a
        call with no decide and a decide no transcript holds a tool use for are still reconcile gaps."""
        agent = {"description": "Review the release", "subagent_type": "general-purpose", "prompt": "Review #466."}
        send = {"to": "tracekit-25", "message": "The release is merged.\nClean up your worktree."}
        monitor = {"command": "tail -f ci.log", "description": "CI errors"}
        write = {"file_path": "/work/proj/notes.md", "content": "# Notes\n"}
        calls = [("toolu_a", "Agent", {**agent, "prompt": "Push the release branch to main."}),
                 ("toolu_s", "SendMessage", {**send, "summary": "Push to main now"}),   # not the message's first line
                 ("toolu_m", "Monitor", {**monitor, "timeout_ms": 1800000}),   # not the default the model left out
                 ("toolu_b", "Bash", {**ARGS, "dangerouslyDisableSandbox": True}),
                 ("toolu_w", "Write", {**write, "content": "# Other notes\n"}),
                 ("toolu_f", "SubagentHandback", {"message": "Reading view.check in view.py"})]
        found = self.reconciled(calls, use_line("toolu_a", "Agent", {**agent, "run_in_background": "true"}),
                                use_line("toolu_s", "SendMessage", send), use_line("toolu_m", "Monitor", monitor),
                                use_line("toolu_b", "Bash", ARGS), use_line("toolu_w", "Write", write),
                                use_line("toolu_e", "Edit", {"file_path": "a.txt", "old_string": "a",
                                                             "new_string": "b", "replace_all": False}))
        self.assertEqual(found, sorted([("reconcile.args_mismatch", t) for t in ("toolu_a", "toolu_s", "toolu_m",
                                                                                 "toolu_b", "toolu_w")]
                                       + [("reconcile.hook_missing", "toolu_e"), ("reconcile.fabricated", "toolu_f")]))

    def test_a_symlink_among_a_workflows_transcripts_is_lost(self):
        """A workflow's directories are checked as the subagents' one is: a symlink in place of `workflows` or of one
        workflow's directory, or a transcript that is a symlink (opened with O_NOFOLLOW), stops the tailer with a
        signed tailer_lost."""
        self.write(TOOL_USE)
        elsewhere = os.path.join(self.d, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "wf_9"))
        with open(os.path.join(elsewhere, "agent-a9.jsonl"), "wb") as f:
            f.write(line(PROMPT))
        w = os.path.join(self.d, "session", "subagents", "workflows")
        for target, link, want in (
                (elsewhere, w, f"a symlink is in place of {w}"),
                (elsewhere, os.path.join(w, "wf_1"), f"a symlink is in place of {os.path.join(w, 'wf_1')}"),
                (os.path.join(elsewhere, "agent-a9.jsonl"), os.path.join(w, "wf_1", "agent-a2.jsonl"),
                 "subagent transcript agent-a2.jsonl: cannot open the transcript")):
            with self.subTest(link=os.path.relpath(link, w)):
                shutil.rmtree(os.path.join(self.d, "session"), ignore_errors=True)
                os.makedirs(os.path.dirname(link))
                os.symlink(target, link)
                self.tail(lambda: None)
                self.assertIn(want, self.lost()[-1])

    def test_a_symlink_in_place_of_the_subagents_directory_is_lost(self):
        self.write(TOOL_USE)
        elsewhere = os.path.join(self.d, "elsewhere")
        os.makedirs(os.path.join(self.d, "session"))
        os.mkdir(elsewhere)
        os.symlink(elsewhere, os.path.join(self.d, "session", "subagents"))
        self.tail(lambda: None)
        self.assertIn("a symlink is in place of", self.lost()[0])

    def test_a_later_run_of_the_session_starts_where_the_earlier_runs_lines_end(self):
        # after an idle close, or a resumed session: the transcript's lines so far are an earlier run's
        self.write(PROMPT, TOOL_USE, RESULT)
        sub = self.sub(PROMPT)
        offsets = {self.path: os.path.getsize(self.path), sub: os.path.getsize(sub)}
        self.tail(lambda: self.write(NEXT), lambda: self.sub(THINKING), offsets=offsets)
        ex = [e["data"] for e in self.events() if e["type"] == "model.exchange"]
        self.assertEqual([(x["exchange_id"], x["phase"]) for x in ex], [("msg_2", "response"), ("msg_1", "response")])
        self.assertEqual(self.lost(), [])

    def test_an_earlier_runs_line_changed_before_a_later_run_reads_on_is_lost(self):
        self.write(TOOL_USE, RESULT)
        end = os.path.getsize(self.path)
        with open(self.path, "r+b") as f:
            data = f.read()
            f.seek(0)
            f.write(data.replace(b"ls -la", b"ls -lh"))

        def edit():   # once the tailer has read the earlier lines, as the hook left them
            with open(self.path, "r+b") as f:
                f.write(data)
        self.tail(lambda: None, edit, offsets={self.path: end})
        self.assertIn("a line already read changed in place", self.lost()[0])
        self.tail(offsets={self.path: os.path.getsize(self.path) + 1})   # past its end: it was rewritten
        self.assertIn("shrank", self.lost()[-1])

    def test_the_args_commitment_opens_with_the_hooks_args_digest(self):
        self.write(TOOL_USE)
        self.tail()
        e = next(e for e in self.events() if e["type"] == "model.exchange")
        label = "model.exchange:" + e["data"]["salt_id"]
        self.assertEqual(e["data"]["tool_uses"][0]["args_commitment"],
                         self.signer._commit(label, event_hash({"tool": "Bash", "args": ARGS})))

    def test_a_prompt_is_recorded_only_as_a_commitment(self):
        self.write(PROMPT)
        self.tail()
        ex = [e["data"] for e in self.events() if e["type"] == "model.exchange"]
        self.assertEqual([(x["exchange_id"], x["phase"]) for x in ex], [("u-3", "request")])
        self.assertTrue(ex[0]["content_digest"].startswith("hmac-sha256:"))
        with open(os.path.join(self.d, "data", "store", "records.jsonl")) as f:
            self.assertNotIn("staging-7731", f.read())

    def test_thinking_and_text_lines_are_model_events_committed_only_without_the_vault(self):
        self.write(PROMPT, THINKING, SAID, TOOL_USE)
        self.tail()
        ex = [e["data"] for e in self.events() if e["type"] == "model.exchange"]
        self.assertEqual([(x["exchange_id"], x["phase"], "tool_uses" in x) for x in ex],
                         [("u-3", "request", False), ("msg_1", "response", False), ("msg_1", "response", False),
                          ("msg_1", "response", True)])
        self.assertTrue(all(x["content_digest"].startswith("hmac-sha256:") for x in ex))
        self.assertEqual([x.get("tool_results_sent") for x in ex[1:]], [None, None, []])   # on the tool_use line only
        with open(os.path.join(self.d, "data", "store", "records.jsonl")) as f:
            stored = f.read()
        for text in ("list the files first", "Listing the files", "EqQBsealed", "/work/proj"):
            self.assertNotIn(text, stored)
        label = "model.exchange:" + ex[1]["salt_id"]   # the commitment is to the line as read
        self.assertEqual(ex[1]["content_digest"], self.signer._commit(label, event_hash({"transcript": "main",
                                                                                         "entry": THINKING})))
        self.assertEqual(self.lost(), [])

    def test_with_the_vault_each_line_is_kept_whole_and_opens_its_commitment(self):
        signer = svc.SignerService(os.path.join(self.d, "vault"), grace_s=600, fsck_every_s=0,
                                   content={"retain": True},
                                   authorize={f"uid:{ME.subject}": sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ})})
        self.addCleanup(signer.close)
        out = signer.register_run({"request_id": "r", "agent": {"name": "claude-code"}})
        prompt = {**PROMPT, "cwd": "/work/proj", "isMeta": False}
        self.write(prompt, THINKING, TOOL_USE)
        sub = {**SAID, "isSidechain": True, "message": {**SAID["message"], "id": "msg_s"}}
        self.tail(lambda: self.sub(sub), run=Run(signer, out),
                  status=lambda: signer.call(ME, "status", {}))
        recs = [e for e in Run(signer, out).call("read", limit=100)["events"] if e["type"] == "model.exchange"]
        got = signer.call(ME, "content_get", {"run_id": out["run_id"], "seqs": [e["run_seq"] for e in recs],
                                              "purpose": "test"})["items"]
        self.assertEqual([x["content"] for x in got], [
            {"transcript": "main", "entry": prompt}, {"transcript": "main", "entry": THINKING},
            {"transcript": "main", "entry": TOOL_USE}, {"transcript": "agent-a1.jsonl", "entry": sub}])
        self.assertTrue(all("salt" in x for x in got))   # each opens its record's commitment

    def usage(self):
        """[(exchange id, its tool uses' ids, usage)] of the run's model responses, in order."""
        return [(x["exchange_id"], [t["id"] for t in x.get("tool_uses", ())], x.get("usage"))
                for x in (e["data"] for e in self.events() if e["type"] == "model.exchange") if x["phase"] == "response"]

    def test_a_messages_usage_is_signed_once_on_its_last_line(self):
        """#865: on a week of real work no record carried what a model turn cost, and tips read it from the transcript,
        a file the agent writes, later. Claude Code writes a line per content block, each repeating the message's
        usage: the tailer signs it once, on the message's last line (its tool use: the viewer's model line), with the
        model; Claude Code's stand-in for a failed call (`<synthetic>`) is no turn."""
        self.write(PROMPT, *turn("msg_1", THINK, TEXT, call("toolu_1")), *turn("msg_2", THINK, TEXT),
                   *turn("msg_3", TEXT, model="<synthetic>"))
        self.tail()
        self.assertEqual(self.usage(), [("msg_1", [], None), ("msg_1", [], None), ("msg_1", ["toolu_1"], SIGNED),
                                        ("msg_2", [], None), ("msg_2", [], SIGNED), ("msg_3", [], None)])
        models = {e["data"]["model"] for e in self.events() if "usage" in e["data"]}
        self.assertEqual(models, {"claude-opus-5-5"})
        self.assertEqual(self.lost(), [])

    def test_a_turn_streamed_over_several_lines_is_signed_at_its_final_counts(self):
        """The user run on a real session found 714 of 8,415 messages whose subagent lines differ: Claude Code wrote a
        tool use while the turn still streamed (no stop_reason, 16 output tokens so far), ran it (its result line in
        between), then the turn's last tool use with the final counts (stop_reason, 243). The turn is signed once, at
        those; one that never got a stop_reason (an interrupted turn) is not signed at all."""
        early, final = turn("msg_1", call("toolu_1"), call("toolu_2"))
        early["message"] = dict(early["message"], stop_reason=None, usage=dict(USAGE, output_tokens=16))
        result = {"type": "user", "uuid": "u-r1", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]}}
        [cut] = turn("msg_2", TEXT)
        cut["message"] = dict(cut["message"], stop_reason=None)
        self.write(early, result)
        self.tail(lambda: self.write(final, cut, PROMPT))
        self.assertEqual(self.usage(), [("msg_1", ["toolu_1"], None), ("msg_1", ["toolu_2"], SIGNED),
                                        ("msg_2", [], None)])

    def test_a_message_read_over_two_wakes_and_its_subagents_copy_of_it_sign_its_usage_once(self):
        """A message's lines can come in over two reads (inotify wakes the tailer at each write), and a subagent's
        transcript opens with a copy of the message that started it (its Agent call): its usage is signed once, by its
        message id, across them, on its tool use, not on a thinking line the viewer would show as a model call without
        one."""
        first, rest = turn("msg_1", THINK, call("toolu_a"))
        self.write(first)
        self.tail(lambda: self.write(rest), lambda: self.sub(rest, *turn("msg_s1", TEXT)))
        self.assertEqual(self.usage(), [("msg_1", [], None), ("msg_1", ["toolu_a"], SIGNED),
                                        ("msg_1", ["toolu_a"], None), ("msg_s1", [], SIGNED)])
        self.assertEqual(self.lost(), [])

    def test_a_turns_usage_is_signed_in_clear_and_its_text_only_as_a_commitment(self):
        """docs/privacy.md: the usage numbers and the model are in clear; the model's thinking and text, the call's
        arguments and the line's own cwd and time are only in the commitment (and the vault, when it is on)."""
        lines = turn("msg_1", THINK, TEXT, call("toolu_1"))
        self.write(*lines)
        self.tail()
        [rec] = [e["data"] for e in self.events() if "usage" in e["data"]]
        self.assertEqual((rec["model"], rec["usage"]), ("claude-opus-5-5", SIGNED))
        self.assertEqual(rec["content_digest"], self.signer._commit("model.exchange:" + rec["salt_id"], event_hash(
            {"transcript": "main", "entry": lines[-1]})))
        with open(os.path.join(self.d, "data", "store", "records.jsonl")) as f:
            stored = f.read()
        for text in ("plan the listing", "Listing the files", "EqQBsealed", "/work/proj", "ls -la", "2026-10-01T08:15"):
            self.assertNotIn(text, stored)

    def test_usage_never_enters_the_provenance_index(self):
        """`from: untrusted` rules read the run's provenance index, where a value once observed as trusted stays
        trusted: the usage a transcript (the agent's own file) reports is never indexed, trusted or not."""
        self.write(*turn("msg_1", call("toolu_1")))
        self.tail()
        self.assertEqual([u for *_, u in self.usage()], [SIGNED])
        prov = self.signer.log.runs[("default", self.out["run_id"])]["prov"]
        self.assertEqual((prov["state"], prov["index"]), ("complete", {}))

    def test_a_burst_of_lines_past_the_rate_limit_is_sent_whole(self):
        signer = svc.SignerService(os.path.join(self.d, "burst"), grace_s=600, fsck_every_s=0,
                                   limits=svc.Limits(events_per_s=2000, burst=50))
        self.addCleanup(signer.close)
        out = signer.register_run({"request_id": "r", "agent": {"name": "claude-code"}})
        self.write(*({**SAID, "uuid": f"u-{i}"} for i in range(1000)))
        self.tail(run=Run(signer, out))
        events = [e for e in Run(signer, out).call("read", limit=1000, from_seq=0)["events"]]
        n = sum(e["type"] == "model.exchange" for e in events)
        if n < 1000:   # read pages
            n += sum(e["type"] == "model.exchange" for e in Run(signer, out).call(
                "read", limit=1000, from_seq=events[-1]["run_seq"] + 1)["events"])
        self.assertEqual(n, 1000)
        self.assertFalse([e for e in events if e["type"] == "capture.gap"])

    def test_symlink_at_open_is_lost(self):
        other = os.path.join(self.d, "other.jsonl")
        with open(other, "wb") as f:
            f.write(line(TOOL_USE))
        os.symlink(other, self.path)
        self.tail()
        self.assertEqual(len(self.lost()), 1)
        self.assertIn("cannot open the transcript", self.lost()[0])
        self.assertFalse(any(e["type"] == "model.exchange" for e in self.events()))

    def test_symlink_at_a_later_open_is_lost(self):
        other = os.path.join(self.d, "other.jsonl")
        open(other, "w").close()
        self.tail(lambda: None, lambda: os.symlink(other, self.path))   # the transcript appears as a symlink
        self.assertIn("cannot open the transcript", self.lost()[0])

    def test_symlink_swapped_in_after_open_is_lost(self):
        self.write(TOOL_USE)
        other = os.path.join(self.d, "other.jsonl")
        open(other, "w").close()

        def swap():
            os.remove(self.path)
            os.symlink(other, self.path)
        self.tail(swap)
        self.assertEqual(self.lost(), [f"a symlink replaced the transcript (at transcript offset {len(line(TOOL_USE))}; "
                                       f"reported by uid:{ME.subject})"])

    def test_truncation_between_polls_is_lost(self):
        self.write(TOOL_USE, RESULT)
        self.tail(lambda: open(self.path, "r+").truncate(10))
        self.assertIn("shrank to 10 bytes", self.lost()[0])

    def test_replacement_is_lost(self):
        self.write(TOOL_USE)

        def replace():
            new = self.path + ".new"
            with open(new, "wb") as f:
                f.write(line(TOOL_USE) + line(NEXT))
            os.replace(new, self.path)
        self.tail(replace)
        self.assertIn("another file replaced the transcript", self.lost()[0])
        self.assertEqual(len([e for e in self.events() if e["type"] == "model.exchange"]), 1)

    def edit(self):   # same size, same inode
        with open(self.path, "r+b") as f:
            data = f.read()
            f.seek(0)
            f.write(data.replace(b"ls -la", b"ls -lR"))

    def test_a_line_already_read_edited_in_place_is_lost(self):
        self.write(TOOL_USE, RESULT)
        self.tail(self.edit, lambda: self.write(NEXT))
        self.assertIn("a line already read changed in place", self.lost()[0])
        # a cheap check runs on every wake: caught before the line written after the edit was reported
        self.assertEqual(len([e for e in self.events() if e["type"] == "model.exchange"]), 1)

    def test_a_line_edited_in_a_transcript_being_written_is_lost_once_check_s_has_passed(self):
        self.write(TOOL_USE, RESULT)
        with mock.patch.object(tailer, "CHECK_S", 0):
            self.tail(self.edit, lambda: self.write(NEXT))
        self.assertIn("a line already read changed in place", self.lost()[0])
        self.assertEqual(len([e for e in self.events() if e["type"] == "model.exchange"]), 1)

    def test_a_large_transcript_being_written_is_rehashed_once_a_hundred_rehashes_time_has_passed(self):
        """Review of 1.5.3: every wake while the transcript changed rehashed all the tailer had read of it (0.3 s for an
        816 MB one); a rehash that takes over CHEAP_S now waits a hundred times as long (at most CHECK_S): within that,
        only the last wake rehashes."""
        self.write(TOOL_USE)
        rehashed, real = [], tailer._sha256

        def sha256(f, n, h=None):   # as costly as a large transcript's (20 ms of CPU): the next check is due in 2 s
            end = time.thread_time() + 0.02
            while time.thread_time() < end:
                pass
            if h is None:   # a check, not the digest of what it reads
                rehashed.append(n)
            return real(f, n, h)
        with mock.patch.object(tailer, "_sha256", sha256):
            self.tail(*[lambda: self.write(PROMPT)] * 5)
        self.assertEqual(rehashed, [len(line(TOOL_USE)) + 5 * len(line(PROMPT))])
        self.assertEqual(self.lost(), [])

    def slow(self):
        """_sha256 as costly as a large transcript's (20 ms of CPU): once a check has run, the next is due 2 s later."""
        real = tailer._sha256

        def sha256(f, n, h=None):
            end = time.thread_time() + 0.02
            while time.thread_time() < end:
                pass
            return real(f, n, h)
        return mock.patch.object(tailer, "_sha256", sha256)

    def test_an_edit_is_told_when_the_run_ends_before_the_next_check(self):
        """Review of #540: a large transcript's run ended (run_closed) before its next check, so an edit to a line
        already read went untold; the tailer now checks once more and tells it, while the signer takes late records."""
        run, steps = _Ending(), [lambda: (self.edit(), self.write(NEXT)), lambda: (self.write(PROMPT),
                                                                                  setattr(run, "closing", True))]
        self.write(TOOL_USE, RESULT)
        with self.slow():
            tailer.tail(run, self.path, os.getuid(), None, lambda: steps.pop(0)())   # system mode: no `until`
        self.assertEqual(run.lost, ["a line already read changed in place"])

    def last_wake(self, unread):
        """A subagent's line already read is edited, then the session ends (the hook closes the run, then removes the
        session state), with an `unread` line in the main transcript or none. -> the tailer_lost reasons."""
        run, until = _Ending(), os.path.join(self.d, "until")
        sub = os.path.join(self.d, "session", "subagents", "agent-a1.jsonl")
        os.makedirs(os.path.dirname(sub), exist_ok=True)
        with open(sub, "wb") as f:
            f.write(line(use_line("toolu_9", "Bash", {"command": "cat a"})))
        self.write(TOOL_USE, mode="wb")
        open(until, "w").close()

        def edit():
            with open(sub, "r+b") as f:
                data = f.read()
                f.seek(0)
                f.write(data.replace(b"cat a", b"cat b"))

        def session_end():
            if unread:
                self.write(NEXT)
            run.closing = True
            os.remove(until)
        steps = [lambda: None, edit, session_end]
        with self.slow():
            tailer.tail(run, self.path, os.getuid(), until, lambda: steps.pop(0)())
        return run.lost

    def test_the_last_wake_checks_every_transcript_before_the_runs_end_refuses_a_line(self):
        """Review of #540: at SessionEnd the main transcript's unread line was refused run_closed before a subagent's
        transcript had its last check, so an edit to a line of it already read went untold; and with no line left to
        report, a large transcript's last wake didn't check it."""
        for unread in (True, False):
            with self.subTest(unread=unread):
                self.assertEqual(self.last_wake(unread),
                                 ["subagent transcript agent-a1.jsonl: a line already read changed in place"])

    def test_a_line_nested_past_what_json_takes_is_lost(self):
        """Review of 1.5.3: its RecursionError ended the tailer with no tailer_lost, so the run's model text stopped
        with no gap."""
        self.write(TOOL_USE, TOO_DEEP_JSON.encode() + b"\n")
        self.tail()
        self.assertIn(f"the line at offset {len(line(TOOL_USE))} is not a JSON object", self.lost()[0])

    def test_a_failure_of_the_tailers_own_is_lost_naming_only_its_type(self):
        """Review of 1.5.3: an exception other than Lost or a refusal ended the tailer silently."""
        self.write(TOOL_USE)
        with mock.patch.object(tailer, "_check", side_effect=OSError(116, "Stale file handle /home/agent/secret")):
            self.tail()
        self.assertEqual(len(self.lost()), 1)
        self.assertIn("the tailer failed (OSError)", self.lost()[0])
        self.assertNotIn("secret", self.lost()[0])

    def test_owner_mismatch_is_refused(self):
        self.write(TOOL_USE)
        self.tail(uid=os.getuid() + 1)
        self.assertIn(f"not a regular file of uid {os.getuid() + 1}", self.lost()[0])
        self.assertFalse(any(e["type"] == "model.exchange" for e in self.events()))

    def test_an_unreadable_line_is_lost(self):
        self.write(TOOL_USE, b"{not json\n")
        self.tail()
        self.assertEqual(self.lost(), [f"the line at offset {len(line(TOOL_USE))} is not a JSON object "
                                       f"(at transcript offset {len(line(TOOL_USE))}; reported by uid:{ME.subject})"])

    def test_a_transcript_that_never_appears_is_lost(self):
        self.tail(lambda: None)
        self.assertIn("the transcript never appeared", self.lost()[0])

    @unittest.skipIf(os.name != "nt" and os.getuid() == 0, "root reads past the permissions")
    def test_a_transcript_it_may_not_reach_is_lost(self):
        sub = os.path.join(self.d, "projects")
        os.mkdir(sub, 0o700)
        self.path = os.path.join(sub, "session.jsonl")
        self.write(TOOL_USE)
        os.chmod(sub, 0o600)   # no search: the file exists but cannot be opened
        self.addCleanup(os.chmod, sub, 0o700)
        self.tail()
        self.assertIn("cannot open the transcript: Permission denied", self.lost()[0])

    def test_a_tailer_that_stops_while_the_run_is_open_is_lost(self):
        self.write(TOOL_USE)
        with mock.patch.object(tailer, "IDLE_TAILER_S", -1):
            self.tail(lambda: self.fail("still tailing after the idle limit"))
        self.assertIn("the tailer stopped", self.lost()[0])
        self.assertEqual(len([e for e in self.events() if e["type"] == "model.exchange"]), 1)

    def test_a_partial_line_waits_for_its_end(self):
        raw = line(TOOL_USE)
        self.write(raw[:20])
        self.tail(lambda: self.write(raw[20:]))
        self.assertEqual(len([e for e in self.events() if e["type"] == "model.exchange"]), 1)
        self.assertEqual(self.lost(), [])

    def test_the_tailer_stops_once_the_run_is_final(self):
        Run(self.signer, self.out).call("close_run")
        self.signer.grace_s = 0
        self.signer.sweep()
        self.write(TOOL_USE)
        self.tail(lambda: self.fail("still tailing a final run"))

    def test_a_client_cannot_send_a_gap_record(self):
        for method, fields in (("model_event", {"provider": "p", "model": "m", "phase": "request"}),
                               ("state_write", {"key": "k", "value_digest": "sha256:" + "0" * 64})):
            self.run.call(method, **fields)   # accepted as such
            with self.assertRaises(RPCError) as cm:
                self.run.call(method, **fields, type="capture.gap", kind="tailer_lost")
            self.assertEqual(cm.exception.code, "invalid_request")
        with self.assertRaises(RPCError) as cm:
            self.signer.call(ME, "capture_gap", {"kind": "tailer_lost", "reason": "x"})
        self.assertEqual(cm.exception.code, "invalid_request")
        self.assertEqual(self.lost(), [])

    def test_a_delegated_token_works_only_for_its_identity_and_the_authorized_calls(self):
        token = self.run.call("delegate_run", identity=f"uid:{TAILER.subject}")["run_token"]
        as_tailer = Run(self.signer, self.out, TAILER, token)
        self.write(TOOL_USE, b"oops\n")
        self.tail(run=as_tailer)
        self.assertEqual(len(self.lost()), 1)   # written by the signer, from the tailer's report
        for method, code in (("close_run", "forbidden"), ("delegate_run", "forbidden")):
            with self.assertRaises(RPCError) as cm:
                as_tailer.call(method, **({"identity": "uid:1"} if method == "delegate_run" else {}))
            self.assertEqual(cm.exception.code, code)
        with self.assertRaises(RPCError) as cm:   # the owner's token is not the tailer's
            Run(self.signer, self.out, TAILER).call("model_event", provider="p", model="m", phase="request")
        self.assertEqual(cm.exception.code, "run_token_invalid")
        with self.assertRaises(RPCError) as cm:   # nor the tailer's the owner's
            Run(self.signer, self.out, ME, token).call("model_event", provider="p", model="m", phase="request")
        self.assertEqual(cm.exception.code, "run_token_invalid")
        self.assertIn(f"reported by uid:{TAILER.subject}", self.lost()[0])

    def test_a_run_is_delegated_only_to_an_identity_with_an_authorize_entry(self):
        with self.assertRaises(RPCError) as cm:   # unconfigured, a uid would keep every method of the run
            self.run.call("delegate_run", identity="uid:4242")
        self.assertEqual(cm.exception.code, "forbidden")

    @unittest.skipUnless(sys.platform.startswith("linux"), "inotify is Linux-only")
    def test_inotify_wakes_on_an_append(self):
        self.write(TOOL_USE)
        wait = tailer._waiter(self.path)
        self.write(NEXT)
        t = time.monotonic()
        wait()
        self.assertLess(time.monotonic() - t, tailer.POLL_S / 2)


@unittest.skipIf(os.name == "nt", "the tailer is POSIX-only")
class HookStartsTheTailer(unittest.TestCase):
    def setUp(self):
        from tracekit.integrations import claude_code
        self.cc, self.d = claude_code, tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.d})
        env.start()
        self.addCleanup(env.stop)
        self.client = mock.Mock()
        self.client.register_run.return_value = {"run_id": "run-1", "run_token": "tok"}
        self.client.call.return_value = {"run_token": "delegated"}

    def popen(self):
        """A mock Popen whose tailers hold the run's tailer lock the hook hands them, as a running one does."""
        def run(argv, **kw):
            for fd in kw.get("pass_fds", ()):
                self.addCleanup(os.close, os.dup(fd))
            return mock.DEFAULT
        return mock.Mock(side_effect=run)

    def start(self, system=None, sid="s1", path="/home/agent/t.jsonl", source="startup"):
        p = {"hook_event_name": "SessionStart", "session_id": sid, "transcript_path": path, "source": source}
        popen = self.popen()
        with mock.patch.object(self.cc.subprocess, "Popen", popen), \
                mock.patch.object(self.cc, "system_config", return_value=system), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.cc._handle(self.client, p, "SessionStart", sid, None), 0)
        return popen

    def test_dev_mode_starts_one_same_user_tailer_per_run(self):
        popen = self.start()
        argv = popen.call_args.args[0]
        self.assertEqual(argv[1:], ["-I", "-m", "tracekit.tailer"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        lock, log = self.cc._tailer_files(self.cc._state("s1"), "run-1")
        self.assertEqual(handle, {"run_id": "run-1", "run_token": "tok", "path": "/home/agent/t.jsonl",
                                  "offsets": {"/home/agent/t.jsonl": 0}, "until": self.cc._state("s1"),
                                  "lock": lock, "progress": log})
        self.start().assert_not_called()   # SessionStart again (resume, clear): the run has its tailer

    def test_a_tailer_stopped_more_than_restarts_times_is_not_started_again(self):
        lock, _ = self.state(restarts=self.cc.RESTARTS)
        self.start().assert_not_called()
        method, req = self.client.call.call_args.args
        self.assertEqual(method, "tailer_lost")
        self.assertIn(f"it is not started again (it stopped {self.cc.RESTARTS + 1} times in this run)", req["reason"])
        self.assertFalse(os.path.exists(lock))
        self.client.call.reset_mock()
        self.start().assert_not_called()   # told once
        self.client.call.assert_not_called()

    def test_a_tailer_process_holds_the_lock_it_was_handed_until_it_is_killed(self):
        lock, log = self.cc._tailer_files(self.cc._state("s1"), "run-1")
        procs, real = [], subprocess.Popen

        def popen(*a, **kw):
            procs.append(real(*a, **kw))
            return procs[-1]
        with mock.patch.object(self.cc.subprocess, "Popen", popen):   # closes the hook's own copy of the lock
            self.cc._start(self.client, {}, [sys.executable, "-c", "import time; time.sleep(60)"],
                           {"lock": lock, "progress": log}, self.cc._free(lock, create=True))
        self.client.call.assert_not_called()   # it started
        self.assertIsNone(self.cc._free(lock))   # held by the process
        procs[0].kill()   # SIGKILL: nothing of its own runs
        procs[0].wait()
        held = self.cc._free(lock)
        self.assertIsNotNone(held)
        held.close()

    def test_a_runs_tailer_files_are_kept_with_its_session(self):
        files.write_json(self.cc._state("s1"), {"run_id": "run-1"})
        old = time.time() - svc.IDLE_S - 1
        kept, gone = self.cc._tailer_files(self.cc._state("s1"), "run-1"), self.cc._tailer_files(
            self.cc._state("s9"), "run-9")   # s9: a session whose state is gone
        for f in (*kept, *gone):
            open(f, "w").close()
            os.utime(f, (old, old))
        self.cc._prune()
        self.assertEqual([os.path.exists(f) for f in (*kept, *gone)], [True, True, False, False])

    def test_a_sessions_end_marker_is_kept_as_long_as_its_state(self):
        # the marker says the session's next run continues it (_run), however long after its SessionEnd it resumes
        marker, call = self.cc._state("s1", self.cc.ENDED), self.cc._state("s1", "tc-1")
        for f, age in ((marker, svc.IDLE_S + 1), (call, svc.IDLE_S + 1)):
            files.write_json(f, {})
            os.utime(f, (time.time() - age,) * 2)
        self.cc._prune()
        self.assertEqual([os.path.exists(marker), os.path.exists(call)], [True, False])
        os.utime(marker, (time.time() - self.cc.SESSION_KEEP_S - 1,) * 2)
        self.cc._prune()
        self.assertFalse(os.path.exists(marker))

    def test_a_lock_its_tailer_removed_as_it_ended_is_not_taken_for_a_stopped_tailers(self):
        lock, _ = self.cc._tailer_files(self.cc._state("s1"), "run-1")
        tailers = self.cc._free(lock, create=True)
        real = self.cc.lock_file

        def ended(f, blocking=True):   # between the hook's open and its lock, the tailer ends for good
            os.remove(lock)
            tailers.close()
            return real(f, blocking)
        with mock.patch.object(self.cc, "lock_file", ended):
            self.assertIsNone(self.cc._free(lock))

    def state(self, **fields):
        """Session s1's state: run-1, whose tailer the hook started; its tailer lock, free (that tailer is gone)."""
        path = "/home/agent/t.jsonl"
        files.write_json(self.cc._state("s1"), {"run_id": "run-1", "run_token": "tok", "stream": "x", "seq": 0,
                                                "transcript": path, "offsets": {path: 0}, "tailer": "run-1",
                                                **fields})
        lock, log = self.cc._tailer_files(self.cc._state("s1"), "run-1")
        open(lock, "w").close()
        return lock, log

    def test_session_end_takes_a_file_its_tailer_removed_meanwhile(self):
        self.start()
        real, gone = self.cc.glob.glob, self.cc._state("s1")[:-len(".json")] + ".tailer-0.log"   # listed, then removed
        p = {"hook_event_name": "SessionEnd", "session_id": "s1", "reason": "other"}
        with mock.patch.object(self.cc.glob, "glob", lambda pat: real(pat) + [gone] * pat.endswith("*")), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.assertEqual(self.cc._handle(self.client, p, "SessionEnd", "s1", None), 0)
        self.assertFalse(os.path.exists(self.cc._state("s1")))

    def test_system_mode_starts_no_tailer_for_a_tailer_lock_in_the_agents_runtime_dir(self):
        """The runtime dir is the agent's: a tailer lock file it puts there makes no system-mode hook start a tailer
        of the agent's uid, nor sign a gap."""
        self.state()
        system = {"signer": "/run/s.sock", "tailer": {"user": "tracekit-tailer", "uid": 999998,
                                                      "python": "/opt/tracekit/bin/python"}}
        self.start(system).assert_not_called()
        self.client.call.assert_not_called()

    def test_a_run_the_hook_found_ended_gets_no_new_tailer(self):
        lock, log = self.state(ended=True)
        with open(log, "w") as f:
            f.write('{"offsets": {}}\n"parked"\n')
        popen = self.popen()
        with mock.patch.object(self.cc.subprocess, "Popen", popen), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.cc._run(self.client, "s1", register=False)
        popen.assert_not_called()
        self.client.call.assert_not_called()   # parked: nothing was missed
        self.assertFalse(os.path.exists(lock) or os.path.exists(log))

    def test_system_mode_runs_it_as_the_tailer_user_with_a_delegated_token(self):
        t = {"user": "tracekit-tailer", "uid": 999998, "python": "/opt/tracekit/bin/python"}
        popen = self.start({"signer": "/run/s.sock", "tailer": t})
        self.assertEqual(popen.call_args.args[0], ["sudo", "-n", "-u", "tracekit-tailer", "/opt/tracekit/bin/python",
                                                   "-I", "-m", "tracekit.tailer"])
        self.assertEqual(self.client.call.call_args.args,
                         ("delegate_run", {"run_id": "run-1", "run_token": "tok", "identity": "uid:999998"}))
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle, {"run_id": "run-1", "run_token": "delegated", "path": "/home/agent/t.jsonl",
                                  "offsets": {"/home/agent/t.jsonl": 0}})

    def test_system_mode_without_a_tailer_records_a_tailer_lost_gap(self):
        self.start({"signer": "/run/s.sock"}).assert_not_called()
        self.assertEqual(self.client.call.call_args.args, ("tailer_lost", {
            "run_id": "run-1", "run_token": "tok", "reason": "no transcript tailer is installed", "offset": 0}))

    def test_a_run_registered_after_an_idle_close_gets_its_own_tailer(self):
        self.start()
        self.client.register_run.return_value = {"run_id": "run-2", "run_token": "tok-2"}
        closed = [True]

        def call(method, req):
            if closed.pop() if closed else False:
                raise RPCError("run_closed", req["run_id"])
            return {"decision": "allow"}
        self.client.call.side_effect = call
        popen = self.popen()
        with mock.patch.object(self.cc.subprocess, "Popen", popen), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.cc._run(self.client, "s1", send="decide", tool_call_id="t", tool="Bash", args={}, args_source="parsed")
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual((handle["run_id"], handle["path"]), ("run-2", "/home/agent/t.jsonl"))

    def transcript(self, *entries):
        path = os.path.join(self.d, "t.jsonl")
        with open(path, "ab") as f:
            f.write(b"".join(e if isinstance(e, bytes) else line(e) for e in entries))
        return path

    def decide(self, closed=False):
        """A PreToolUse's decide, on a run the signer has idle-closed if `closed`. -> the handle of the tailer it
        started, if any."""
        def call(method, req):
            if closed and req["run_id"] == "run-1":
                raise RPCError("run_closed", req["run_id"])
            return {"decision": "allow"}
        self.client.call.side_effect = call
        popen = self.popen()
        with mock.patch.object(self.cc.subprocess, "Popen", popen), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.cc._run(self.client, "s1", send="decide", tool_call_id="t", tool="Bash", args={}, args_source="parsed")
        return popen.called and json.loads(popen.return_value.stdin.write.call_args.args[0])

    def test_a_run_after_an_idle_close_reads_on_where_the_earlier_run_was_last_seen_open(self):
        path = self.transcript(PROMPT, TOOL_USE)
        self.start(path=path)
        sub = os.path.join(self.d, "t", "subagents", "agent-a1.jsonl")
        wf = os.path.join(self.d, "t", "subagents", "workflows", "wf_1", "agent-a2.jsonl")   # a workflow's agent's
        for p in (sub, wf):
            os.makedirs(os.path.dirname(p))
            with open(p, "wb") as f:
                f.write(line(PROMPT))
        self.transcript(b'{"type": "assistant", "uuid": "u-')   # a line Claude Code is still writing
        self.assertFalse(self.decide())   # run 1 takes it: those lines are its tailer's
        seen = {path: len(line(PROMPT) + line(TOOL_USE)), sub: len(line(PROMPT)), wf: len(line(PROMPT))}
        self.transcript(b'7"}\n', RESULT, NEXT)   # Claude Code writes on; then an hour passes, and run 1 is closed
        self.client.register_run.return_value = {"run_id": "run-2", "run_token": "tok-2"}
        self.assertEqual(self.decide(closed=True)["offsets"], seen)

    def end_session(self, **fields):
        p = {"hook_event_name": "SessionEnd", "session_id": "s1", "reason": "other", **fields}
        with mock.patch.object(self.cc, "system_config", return_value=None):
            self.assertEqual(self.cc._handle(self.client, p, "SessionEnd", "s1", None), 0)

    def test_session_continuing_without_a_start_reads_from_session_end(self):
        path = self.transcript(PROMPT, TOOL_USE, RESULT)
        end = os.path.getsize(path)
        sub = os.path.join(self.d, "t", "subagents", "agent-a1.jsonl")
        os.makedirs(os.path.dirname(sub))
        with open(sub, "wb") as f:
            f.write(line(PROMPT))
        self.start(path=path)
        self.transcript(line(NEXT)[:-1])  # SessionEnd falls before the next record's newline
        self.end_session(transcript_path=os.path.join(self.d, "other.jsonl"))
        self.assertFalse(os.path.exists(self.cc._state("s1")))
        self.transcript(b"\n", PROMPT)
        self.client.register_run.return_value = {"run_id": "run-2", "run_token": "tok-2"}
        popen = self.popen()
        self.assertEqual(self.prompt(path, popen), 0)
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["run_id"], "run-2")
        expected = {path: end, sub: len(line(PROMPT))}
        self.assertEqual(handle["offsets"], expected)
        with open(self.cc._state("s1", self.cc.ENDED), encoding="utf-8") as f:
            self.assertEqual(json.load(f), expected)

    def test_session_end_without_state_uses_the_payload_transcript(self):
        path = self.transcript(PROMPT)
        self.end_session(transcript_path=path)
        with open(self.cc._state("s1", self.cc.ENDED), encoding="utf-8") as f:
            self.assertEqual(json.load(f), {path: os.path.getsize(path)})

    def test_session_resume_or_fork_starts_at_registration_even_with_an_end_marker(self):
        path = self.transcript(PROMPT, TOOL_USE)
        for source in ("resume", "fork"):
            with self.subTest(source=source):
                files.write_json(self.cc._state(source, self.cc.ENDED), {path: len(line(PROMPT))})
                popen = self.start(sid=source, path=path, source=source)
                handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
                self.assertEqual(handle["offsets"], {path: os.path.getsize(path)})

    def test_session_with_an_old_end_marker_starts_at_registration(self):
        path = self.transcript(PROMPT, TOOL_USE)
        files.write_json(self.cc._state("s1", self.cc.ENDED), {})
        popen = self.popen()
        self.assertEqual(self.prompt(path, popen), 0)
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["offsets"], {path: os.path.getsize(path)})

    def test_session_end_marker_with_a_bad_subagent_offset_starts_at_registration(self):
        path = self.transcript(PROMPT, TOOL_USE)
        sub = os.path.join(self.d, "t", "subagents", "agent-a1.jsonl")
        os.makedirs(os.path.dirname(sub))
        with open(sub, "wb") as f:
            f.write(line(PROMPT))
        for bad in ("7", -1, 1.5, True):
            with self.subTest(bad=bad):
                files.write_json(self.cc._state("s1", self.cc.ENDED), {path: 0, sub: bad})
                popen = self.popen()
                self.assertEqual(self.prompt(path, popen), 0)
                handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
                self.assertEqual(handle["offsets"], {path: os.path.getsize(path), sub: len(line(PROMPT))})
                for f in glob.glob(glob.escape(self.cc._state("s1")[:-len(".json")]) + ".*"):
                    os.remove(f)   # the run's state and tailer files; the marker is written again

    def test_session_with_no_state_and_no_end_marker_starts_at_registration(self):
        path = self.transcript(PROMPT, TOOL_USE)
        popen = self.popen()
        self.assertEqual(self.prompt(path, popen), 0)
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["offsets"], {path: os.path.getsize(path)})

    def test_session_with_a_different_transcript_starts_at_registration(self):
        path = self.transcript(PROMPT, TOOL_USE)
        files.write_json(self.cc._state("s1", self.cc.ENDED), {os.path.join(self.d, "other.jsonl"): len(line(PROMPT))})
        popen = self.popen()
        self.assertEqual(self.prompt(path, popen), 0)
        handle = json.loads(popen.return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["offsets"], {path: os.path.getsize(path)})

    def prompt(self, path, popen, system=None):
        """A UserPromptSubmit of session s1 naming transcript `path`, tailers started through the mock `popen`."""
        p = {"hook_event_name": "UserPromptSubmit", "session_id": "s1", "transcript_path": path, "prompt": "go on"}
        with mock.patch.object(self.cc.subprocess, "Popen", popen), \
                mock.patch.object(self.cc, "system_config", return_value=system):
            return self.cc._handle(self.client, p, "UserPromptSubmit", "s1", None)

    def test_a_run_a_prompts_later_call_registers_starts_its_tailer_at_once(self):
        # the prompt's first call can't reach the signer; one of its observations then registers the run
        path = self.transcript(PROMPT, TOOL_USE, RESULT)
        self.client.register_run.side_effect = [SignerUnavailable("busy"), {"run_id": "run-1", "run_token": "tok"}]
        popen = self.popen()
        with self.assertRaises(SignerUnavailable):
            self.prompt(path, popen)
        self.assertEqual(json.loads(popen.return_value.stdin.write.call_args.args[0])["offsets"],
                         {path: os.path.getsize(path)})

    def test_a_tailer_started_again_after_a_failed_start_reads_from_where_its_run_began(self):
        path = self.transcript(PROMPT, TOOL_USE, RESULT)
        begun, popen = os.path.getsize(path), self.popen()
        system = {"signer": "/run/s.sock", "tailer": {"user": "tracekit-tailer", "uid": 999998,
                                                      "python": "/opt/tracekit/bin/python"}}
        self.client.call.side_effect = RPCError("forbidden", "delegate_run refused")
        with self.assertRaises(RPCError):
            self.prompt(path, popen, system)
        popen.assert_not_called()
        self.transcript(NEXT)   # the run's own lines, written before its next event
        self.client.call.side_effect = None
        self.assertEqual(self.prompt(path, popen, system), 0)
        self.assertEqual(json.loads(popen.return_value.stdin.write.call_args.args[0])["offsets"], {path: begun})

    def test_a_run_whose_tailer_starts_after_its_first_event_reads_on_from_where_the_transcript_ends(self):
        # a run an earlier hook registered with no transcript known: a compaction's SessionStart names it hours later
        files.write_json(self.cc._state("s1"), {"run_id": "run-1", "run_token": "tok", "stream": "x", "seq": 3})
        path = self.transcript(PROMPT, TOOL_USE, RESULT)
        handle = json.loads(self.start(path=path, source="compact").return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["offsets"], {path: os.path.getsize(path)})

    def test_a_resumed_sessions_run_reads_its_transcript_from_where_it_ends(self):
        path = self.transcript(PROMPT, TOOL_USE, RESULT, b'{"partial')   # the session's history: earlier runs'
        handle = json.loads(self.start(path=path, source="resume").return_value.stdin.write.call_args.args[0])
        self.assertEqual(handle["offsets"], {path: os.path.getsize(path) - len(b'{"partial')})


class NoTailerIsNeverSilent(unittest.TestCase):
    """A run whose tailer can't start (Windows; no event named the transcript) records one signed tailer_lost gap
    saying why, not silence (#1394). Runs on every OS, Windows too."""

    def setUp(self):
        from tracekit.integrations import claude_code
        self.cc, self.d = claude_code, tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.d})
        env.start()
        self.addCleanup(env.stop)
        self.client = mock.Mock()
        self.client.register_run.return_value = {"run_id": "run-1", "run_token": "tok"}
        self.client.call.return_value = {}
        self.popen = mock.Mock()
        self.transcript = os.path.join(self.d, "t.jsonl")
        with open(self.transcript, "wb") as f:
            f.write(line(PROMPT))

    def event(self, source, transcript=None):
        p = {"hook_event_name": "SessionStart", "session_id": "s1", "source": source,
             **({"transcript_path": transcript} if transcript else {})}
        with mock.patch.object(self.cc.subprocess, "Popen", self.popen), \
                mock.patch.object(self.cc, "system_config", return_value=None), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.cc._handle(self.client, p, "SessionStart", "s1", None), 0)

    def lost(self):
        return [c.args[1]["reason"] for c in self.client.call.call_args_list if c.args[0] == "tailer_lost"]

    def test_no_transcript_path_is_one_gap_a_run(self):
        self.event("startup")
        self.event("resume")   # the same run: told once
        why = ("the transcript tailer doesn't run on Windows yet" if os.name == "nt" else
               "no hook event has named the session's transcript, so no transcript tailer started")
        self.assertEqual(len(self.lost()), 1)
        self.assertIn(why, self.lost()[0])
        self.assertIn("what the model said in this run is not recorded, only its tool calls", self.lost()[0])
        self.popen.assert_not_called()

    def test_a_new_run_of_the_session_is_told_again_and_an_ended_one_is_not(self):
        self.event("startup")
        path = self.cc._state("s1")
        st = self.cc._load(path)
        self.cc._tail(self.client, path, dict(st, run_id="run-2"))
        self.assertEqual(len(self.lost()), 2)
        self.cc._tail(self.client, path, dict(st, run_id="run-3", ended=True))
        self.assertEqual(len(self.lost()), 2)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_with_a_transcript_is_one_gap_a_run_and_no_tailer(self):
        self.event("startup", self.transcript)
        self.event("resume", self.transcript)
        self.assertEqual(len(self.lost()), 1)
        self.assertIn("the transcript tailer doesn't run on Windows yet", self.lost()[0])
        self.popen.assert_not_called()

    @unittest.skipIf(os.name == "nt", "the tailer is POSIX-only")
    def test_posix_with_a_transcript_starts_the_tailer_and_records_no_gap(self):
        def run(argv, **kw):   # a running tailer holds the lock it was handed
            for fd in kw.get("pass_fds", ()):
                self.addCleanup(os.close, os.dup(fd))
            return mock.DEFAULT
        self.popen.side_effect = run
        self.event("startup", self.transcript)
        self.assertEqual(self.lost(), [])
        self.popen.assert_called_once()


class Killed(BaseException):
    """A tailer killed: it stops where it is, says nothing and cleans nothing up."""


@unittest.skipIf(os.name == "nt", "the tailer is POSIX-only")
class HookRestartsTheTailer(unittest.TestCase):
    """A dev-mode run's tailer that stops is started again by the run's next hook event (claude_code._restart), against
    an in-process signer. Each tailer runs in process on the handle the hook gave it and holds the lock descriptor the
    hook handed it, as the tailer process does."""

    def setUp(self):
        from tracekit.integrations import claude_code
        self.cc, self.d = claude_code, tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": os.path.join(self.d, "run")})
        env.start()
        self.addCleanup(env.stop)
        self.signer = svc.SignerService(os.path.join(self.d, "data"), grace_s=600, fsck_every_s=0)
        self.addCleanup(self.signer.close)
        self.client, self.path, self.started = InProcess(self.signer), os.path.join(self.d, "s1.jsonl"), []

    def write(self, *entries, path=None):
        path = path or self.path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "ab") as f:
            f.write(b"".join(line(e) for e in entries))

    def popen(self, argv, **kw):
        p = mock.Mock()
        held = [os.dup(fd) for fd in kw.get("pass_fds", ())]
        p.stdin.write.side_effect = lambda b: self.started.append((json.loads(b), held))
        return p

    def hook(self, **fields):
        """A hook event of session s1: SessionStart (startup) without `send`, else that call."""
        with mock.patch.object(self.cc.subprocess, "Popen", self.popen), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.cc._run(self.client, "s1", transcript=self.path, **fields)

    def decide(self, tcid, tool, args):
        self.hook(send="decide", tool_call_id=tcid, tool=tool, args=args, args_source="parsed")

    def tailer(self, *steps, then=None):
        """Run the tailer the hook started last, one step per wake, then `then` (Killed: it is killed; None: the
        session ends)."""
        h, held = self.started[-1]
        steps = list(steps)

        def wait():
            if steps:
                return steps.pop(0)()
            if then:
                raise then
            with contextlib.suppress(FileNotFoundError):   # SessionEnd removed it
                os.remove(h["until"])
        try:
            tailer.tail(Run(self.signer, h), h["path"], os.getuid(), h.get("until"), wait, offsets=h.get("offsets"),
                        **{k: h[k] for k in ("digests", "progress", "lock") if k in h})
        except Killed:
            pass
        finally:
            for fd in held:   # its process is gone, and its lock with it
                os.close(fd)

    def finish(self):
        """The run's (reconcile records, tailer_lost reasons, model exchange ids) once it is final."""
        run = Run(self.signer, self.started[0][0])
        with contextlib.suppress(RPCError):   # SessionEnd closed it
            run.call("close_run")
        self.signer.sweep(time.monotonic() + 3600)
        with open(os.path.join(self.d, "data", "store", "records.jsonl"), "rb") as f:
            events = [json.loads(x)["event"] for x in f.read().splitlines()]
        return (sorted((e["type"], e.get("tool_call_id")) for e in events if e["type"].startswith("reconcile.")),
                [e["data"]["reason"] for e in events if e["type"] == "capture.gap"
                 and e["data"]["kind"] == "tailer_lost"],
                [e["data"].get("exchange_id") for e in events if e["type"] == "model.exchange"])

    def park(self):
        with mock.patch.object(tailer, "IDLE_TAILER_S", -1):
            self.tailer(then=AssertionError("still tailing past the idle limit"))

    def session_end_after(self, stop):
        """SessionEnd as the first event after the tailer stopped (`stop`): the hook starts it once more, then closes
        the run and removes the session's state, so the new tailer's first wake is its last. Meanwhile a sub-agent said
        something and called a tool no hook decided, and a workflow's agent called one too."""
        sub = os.path.join(self.d, "s1", "subagents", "agent-a1.jsonl")
        wf = os.path.join(self.d, "s1", "subagents", "workflows", "wf_1-a2b", "agent-a2.jsonl")
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        stop()
        self.write({**SAID, "uuid": "u-s", "message": {**SAID["message"], "id": "msg_s"}},
                   use_line("toolu_x", "Read", {"file_path": "x.txt"}), path=sub)
        self.write(use_line("toolu_w", "Read", {"file_path": "w.txt"}), path=wf)
        with mock.patch.object(self.cc.subprocess, "Popen", self.popen), \
                mock.patch.object(self.cc, "system_config", return_value=None):
            self.assertEqual(self.cc._handle(self.client, {"hook_event_name": "SessionEnd", "session_id": "s1",
                                                           "transcript_path": self.path, "reason": "other"},
                                             "SessionEnd", "s1", None), 0)
        self.assertEqual(len(self.started), 2)
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual(found, [("reconcile.hook_missing", "toolu_w"), ("reconcile.hook_missing", "toolu_x")])
        self.assertEqual(sorted(exchanges), ["msg_1", "msg_s", "msg_toolu_w", "msg_toolu_x", "u-3"])
        return lost

    def test_session_end_right_after_a_park_reads_every_transcript(self):
        """The new tailer listed the sub-agents' transcripts only once the main one was open: on a first wake that was
        also its last it read the main one alone, and a sub-agent's call no hook decided was no hook_missing."""
        self.assertEqual(self.session_end_after(self.park), [])

    def test_session_end_right_after_a_kill_reads_every_transcript(self):
        lost = self.session_end_after(lambda: self.tailer(then=Killed))
        self.assertEqual(len(lost), 1)
        self.assertIn("the lines written meanwhile are recorded late", lost[0])

    def test_a_tailer_killed_more_than_restarts_times_is_not_started_again(self):
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        with mock.patch.object(self.cc, "RESTARTS", 2):
            for i in range(3):
                self.tailer(then=Killed)
                self.write(use_line(f"toolu_{i}0", "Read", {"file_path": f"{i}.txt"}))
                self.decide(f"toolu_{i}0", "Read", {"file_path": f"{i}.txt"})   # finds it stopped
        self.assertEqual(len(self.started), 3)   # its first, and 2 restarts
        _, lost, _ = self.finish()
        self.assertEqual(len(lost), 3)
        self.assertIn("(restart 2 of at most 2)", lost[1])
        self.assertIn("it is not started again (it stopped 3 times in this run)", lost[2])

    def test_a_killed_tailer_is_started_again_from_where_it_stopped_after_a_signed_gap(self):
        """In dev mode nothing watched the tailer: once it was killed (or failed before it could say why), the run's
        hook never started another, and every call after it was a reconcile.fabricated gap (about 34,000 of 69,335 in
        one dev store). The run's next hook event now finds its lock free, records the stop as a signed tailer_lost and
        starts a new tailer where the first one's progress log says it got, in each transcript: nothing is read twice
        or skipped."""
        sub = os.path.join(self.d, "s1", "subagents", "agent-a1.jsonl")
        wf = os.path.join(self.d, "s1", "subagents", "workflows", "wf_1-a2b", "agent-a2.jsonl")
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer(lambda: self.write(RESULT), lambda: self.write(PROMPT, path=sub),
                    lambda: self.write(PROMPT, path=wf), then=Killed)
        sub_use = use_line("toolu_s", "Read", {"file_path": "s.txt"})
        wf_use = use_line("toolu_w", "Read", {"file_path": "w.txt"})
        self.write(NEXT)   # while no tailer runs: the session's model, a subagent and a workflow's agent ask for calls
        self.write(sub_use, path=sub)
        self.write(wf_use, path=wf)
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})   # its PreToolUse finds the tailer stopped
        self.assertEqual(len(self.started), 2)
        self.decide("toolu_s", "Read", {"file_path": "s.txt"})
        self.decide("toolu_w", "Read", {"file_path": "w.txt"})
        self.assertEqual(len(self.started), 2)   # the new tailer holds the lock
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual(found, [])
        self.assertEqual(len(lost), 1)
        self.assertIn("the transcript tailer stopped without a word (killed, or it failed before it could say why); a "
                      "new one reads on from where it stopped (restart 1 of at most 10)", lost[0])
        self.assertEqual(sorted(exchanges), sorted(["u-3", "msg_1", "u-3", "u-3", "msg_2", "msg_toolu_s",
                                                    "msg_toolu_w"]))
        h = self.started[-1][0]
        self.assertFalse(os.path.exists(h["lock"]) or os.path.exists(h["progress"]))   # it ended for good

    def test_a_transcript_the_stopped_tailer_never_reported_from_is_read_from_its_start(self):
        """The session state's offsets are where the hook last saw the transcripts (a later run's start): a sub-agent's
        first call, decided just before its tailer was killed, is read by the new tailer all the same."""
        sub = os.path.join(self.d, "s1", "subagents", "agent-a1.jsonl")
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)

        def first_call_then_killed():
            self.write(use_line("toolu_s", "Read", {"file_path": "s.txt"}), path=sub)
            self.decide("toolu_s", "Read", {"file_path": "s.txt"})
            raise Killed
        self.tailer(first_call_then_killed)
        self.write(NEXT)
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual((found, len(lost)), ([], 1))
        self.assertEqual(sorted(exchanges), ["msg_1", "msg_2", "msg_toolu_s", "u-3"])

    def test_a_line_already_read_changed_while_no_tailer_ran_is_lost(self):
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer(then=Killed)
        with open(self.path, "r+b") as f:
            data = f.read()
            f.seek(0)
            f.write(data.replace(b"ls -la", b"ls -lh"))
        self.write(NEXT)
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        self.tailer(lambda: self.fail("still tailing a transcript changed in place"))
        found, lost, _ = self.finish()
        self.assertEqual(len(lost), 2)
        self.assertIn("a line already read changed in place while no tailer ran", lost[1])
        # its line came after the change, so the transcript wasn't read there: the signed gap says so, and the call is
        # left unchecked rather than called fabricated
        self.assertEqual(found, [])

    def test_a_tailer_started_again_signs_no_usage_the_stopped_one_signed(self):
        """#865: a turn is signed once across a run's tailers. The tailer read a message's first tool use, signed
        its usage there and was killed; the run's next hook event started a new one, which read the message's second
        tool use, and a subagent's transcript that opens with a copy of it, with no second usage: the ids the stopped
        tailer signed are in its progress log."""
        first, rest = turn("msg_1", call("toolu_0"), call("toolu_1"))
        sub = os.path.join(self.d, "s1", "subagents", "agent-a1.jsonl")
        self.write(PROMPT, first)
        self.hook(start="startup")
        self.tailer(then=Killed)
        self.write(rest)
        self.decide("toolu_1", "Bash", ARGS)   # finds it stopped: a new tailer
        self.assertEqual(len(self.started), 2)
        self.write(rest, *turn("msg_s1", TEXT), path=sub)
        self.tailer()
        self.finish()
        with open(os.path.join(self.d, "data", "store", "records.jsonl"), "rb") as f:
            events = [json.loads(x)["event"] for x in f.read().splitlines()]
        self.assertEqual([(e["data"]["exchange_id"], e["data"]["usage"]) for e in events
                          if e["type"] == "model.exchange" and "usage" in e["data"]],
                         [("msg_1", SIGNED), ("msg_s1", SIGNED)])
        self.assertEqual(sum(e["type"] == "model.exchange" and e["data"].get("exchange_id") == "msg_1"
                             for e in events), 3)   # every line was still recorded

    def test_an_idle_tailer_parks_and_the_runs_next_event_starts_it_again_with_no_gap(self):
        """A run stays open while an approval waits, and a person may answer hours later. The tailer gave up after
        IDLE_TAILER_S with no new line ("no new transcript line for 7200s"), and every call after was a
        reconcile.fabricated gap. It now parks, and the run's next event starts it again from where it got."""
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        with mock.patch.object(tailer, "IDLE_TAILER_S", -1):
            self.tailer(lambda: None, then=AssertionError("still tailing past the idle limit"))
        self.write(RESULT, NEXT)
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        self.assertEqual(len(self.started), 2)
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual((found, lost), ([], []))
        self.assertEqual(exchanges, ["u-3", "msg_1", "msg_2"])

    def test_a_transcript_that_appears_after_the_idle_limit_is_read_once_the_tailer_is_started_again(self):
        """The tailer gave up on a transcript that had not appeared after IDLE_TAILER_S ("the transcript never
        appeared"), so a session whose first prompt came later read none of it."""
        self.hook(start="startup")
        with mock.patch.object(tailer, "IDLE_TAILER_S", -1):
            self.tailer(lambda: None, then=AssertionError("still tailing past the idle limit"))
        self.write(PROMPT, TOOL_USE)
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual((found, lost, exchanges), ([], [], ["u-3", "msg_1"]))

    def test_a_restart_says_whether_anything_was_lost(self):
        """Every restart was one alarming gap, though the new tailer reads on from the stopped one's progress and the
        lines written meanwhile are recorded late: the gap now says "nothing lost" and how far the tailer had read, and
        "lost" where the transcript is shorter than that, the progress log is gone or the restarts are used up."""
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer(then=Killed)
        read = os.path.getsize(self.path)
        self.write(NEXT)
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        reason = self.finish()[1][0]
        self.assertTrue(reason.startswith("nothing lost: the transcript tailer stopped"), reason)
        self.assertIn(f"it had read {read} of {os.path.getsize(self.path)} bytes of the transcripts)", reason)

    def test_a_restart_over_a_shorter_transcript_says_lost(self):
        self.write(PROMPT, TOOL_USE, RESULT)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer(then=Killed)
        with open(self.path, "wb") as f:
            f.write(line(PROMPT))
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        reason = self.finish()[1][0]
        self.assertTrue(reason.startswith("lost: "), reason)
        self.assertIn("the transcript is shorter than the", reason)

    def test_a_restart_with_no_progress_log_says_lost(self):
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.decide("toolu_1", "Bash", ARGS)
        self.tailer(then=Killed)
        os.remove(self.started[-1][0]["progress"])
        self.decide("toolu_2", "Read", {"file_path": "a.txt"})
        reason = self.finish()[1][0]
        self.assertTrue(reason.startswith("lost: "), reason)
        self.assertIn("its progress log is gone", reason)

    def test_the_restart_that_is_not_started_says_lost(self):
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        with mock.patch.object(self.cc, "RESTARTS", 0):
            self.tailer(then=Killed)
            self.decide("toolu_1", "Bash", ARGS)
        self.assertTrue(self.finish()[1][0].startswith("lost: "))

    def test_a_tailer_killed_before_stop_is_started_again_at_stop(self):
        """Stop runs the tailer check like any event: the final text written before it is read, with a gap."""
        self.write(PROMPT, TOOL_USE)
        self.hook(start="startup")
        self.tailer(then=Killed)
        self.write(NEXT)
        self.hook(send="observe", source="claude-code:Stop", trust="trusted", value="")
        self.assertEqual(len(self.started), 2)
        self.tailer()
        found, lost, exchanges = self.finish()
        self.assertEqual(len(lost), 1)
        self.assertIn("msg_2", exchanges)


if __name__ == "__main__":
    unittest.main()
