"""`tracekit view`: the v2 signer's runs, each verified by verify.v2, served with the observer's page and security."""
import collections
import contextlib
import datetime
import functools
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
import types
import unittest
import urllib.request
from unittest import mock

import pytest

import test_signer_service as ts
from factories import v2rec, wait_for
from test_observe_render import XSS, script_of, unescaped
from test_sensor import SENSOR
from tracekit import cli, findings_v2, observe, view
from tracekit.format import checkpoint
from tracekit.format.canon import event_hash as canon_hash
from tracekit.observe import _session
from tracekit.policy2 import compile as policy_compile
from tracekit.policy2.engine import Engine
from tracekit.sdk.client import Client
from tracekit.signer import service as svc
from tracekit.storage import file as file_storage
from tracekit.storage.file import NOTE, FileStorage
from tracekit.why.core import GENESIS, HttpSink, event_hash, load_run, referenced_refs
from tracekit.why.demo import EXFIL_TARGET, SYSTEM
from tracekit.why.graph import target_hits
from tracekit.why import cli as why_cli, import_v2
from tracekit.why.import_v2 import _target, store_records
from tracekit.why.server import Feed as WhyFeed, IngestError, Store, tape
from tracekit.wiki import wiki_url

POLICY = Engine({"deny": [{"id": "T-DENY", "tool": "rm", "pattern": "^"}],
                 "ask": [{"id": "T-PAY", "tool": "pay", "pattern": "^"}]})
SERVER = view.policy_reasons()   # the shipped packs' rule reasons, by policy hash
SERVER_HASH = next(h for h, rules in SERVER.items() if "TK-S001" in rules and "TK-M001" in rules)


def store_feed(test, cfg, **kw):
    """A StoreFeed whose threads stop before the test's store goes away."""
    feed = view.StoreFeed(cfg, **kw)
    test.addCleanup(feed.close)
    return feed


def jkey(*parts):
    """The key the page makes of ids (terminal.html's jkey), for a test to compare against."""
    return json.dumps(parts, separators=(",", ":"), ensure_ascii=False)


def page_js(names, script):
    """What `script` prints, run in Node after terminal.html's own definitions `names` (functions, one-line consts),
    `jkey`, the key every Map the page keeps by call, approval or record is made with, and `whyKey`, the why server's."""
    page = observe.read_text(observe.UI)
    code = "".join(re.search(rf"^    (?:function {n}\(.*?^    }}|const {n} = .*?;)$", page, re.M | re.S).group(0) + "\n"
                   for n in ("jkey", "whyKey", *names))
    # on stdin: Linux caps one argument at 128 KiB (MAX_ARG_STRLEN), which a test's records can pass
    return subprocess.run(["node", "-"], input=code + script, capture_output=True, encoding="utf-8", check=True).stdout


UNCHANGED = {"update.return_value": False, "changed.return_value": [], "differs": []}   # a store only appended to


class Translate(unittest.TestCase):
    """v2 records -> the page's rows: the agent's name, rule reasons for a call whose arguments are only a commitment,
    holds and approvals as their own tape rows in words, and the signer's run as the signer, not an agent."""

    def feed(self, *recs):
        tr = view.Translator(SERVER)
        return [x for r in recs for x in tr.feed(r)]

    def test_a_denied_call_shows_its_rules_reasons_and_its_commitment(self):
        start, call = self.feed(
            v2rec(1, "run.registered", {"agent": {"name": "support-agent"}, "signer_isolation": "separate-user",
                                        "identity": {"scheme": "uid", "subject": "501", "attested": True}}),
            v2rec(2, "policy.decision", {"tool_use_id": "c3", "tool": "http_get", "decision": "deny",
                                         "rule_ids": ["TK-N001", "TK-S001", "TK-NEW"], "policy_hash": SERVER_HASH,
                                         "args_commitment": "hmac-sha256:ab", "decision_id": "dec-1"}))
        self.assertEqual((start["agent"], start["source"]),
                         ("support-agent", "separate-user signer · uid:501 (attested)"))
        self.assertEqual((call["event"], call["agent"], call["tool_name"], call["tool_input"]),
                         ("PreToolUse", "support-agent", "http_get", {}))
        self.assertEqual(call["target"],
                         "TK-N001 request to an internal address; TK-S001 cloud metadata service; TK-NEW")
        self.assertEqual(call["policy"], {"decision": "deny", "reasons": ["TK-N001", "TK-S001", "TK-NEW"], "flags": []})
        self.assertEqual(call["v2"], {"type": "policy.decision", "run_seq": 2, "tool_use_id": "c3", "decision": "deny",
                                      "args_commitment": "hmac-sha256:ab", "policy_hash": SERVER_HASH,
                                      "decision_id": "dec-1", "cls": "http", "read": {"deny": 7, "ask": 5, "flag": 6},
                                      "secs": {"TK-N001": "deny", "TK-S001": "deny"}, "rules": [
                                          {"id": "TK-N001", "reason": "request to an internal address"},
                                          {"id": "TK-S001", "reason": "cloud metadata service",
                                           "remedy": "Use the credentials the deployment gives the tool; no tool call "
                                                     "needs the cloud metadata service."},
                                          {"id": "TK-NEW", "reason": ""}]})
        [other] = self.feed(v2rec(2, "policy.decision", {"tool_use_id": "c3", "tool": "x", "decision": "ask",
                                                         "rule_ids": ["TK-S001"], "policy_hash": "sha256:unknown"}))
        # a decision of a policy the viewer does not have: its rule ids only
        self.assertEqual((other["target"], other["policy"]["flags"]), ("TK-S001", ["held_for_approval"]))
        self.assertNotIn("read", other["v2"])

    def test_the_source_reader_id_keeps_its_reason_in_the_view(self):
        # an engine id is not in a policy's rules, so the viewer's own label must show, not ""
        [call] = self.feed(v2rec(1, "policy.decision", {"tool": "browser_use:python", "decision": "deny",
                                                       "rule_ids": ["TK-SOURCE-PARSE"]}))
        self.assertEqual(call["v2"]["rules"],
                         [{"id": "TK-SOURCE-PARSE", "reason": view.ENGINE_RULES["TK-SOURCE-PARSE"]}])

    def test_a_model_message_of_any_shape_reads_as_what_it_says(self):
        """{"output": [{"type": ["x"]}]}, an agent's own words the dev vault keeps, raised TypeError in the parser and
        ended the viewer's checks of every run; an item whose type is no name is no item."""
        tr = view.Translator()
        tr.content[("r1", 1)] = {"output": [{"type": ["x"]}, {"type": {"a": 1}}]}
        self.assertEqual(tr.feed(v2rec(1, "model.exchange", {"phase": "response", "exchange_id": "x1",
                                                             "content_digest": "sha256:c"})), [])

    def test_the_analysis_reads_content_it_cannot_parse_as_unread(self):
        """findings_v2.analyze raised on the same body: an agent could make its own run unanalysable."""
        recs = [v2rec(0, "run.registered", {"agent": {"name": "a"}}, source="sdk"),
                v2rec(1, "model.exchange", {"phase": "response", "exchange_id": "x", "content_digest": "sha256:c",
                                            "tool_uses": [{"id": "c1", "name": "read_file"}]}, source="sdk"),
                v2rec(2, "policy.decision", {"tool": "read_file", "tool_use_id": "c1", "decision": "allow"},
                      source="sdk")]

        def vault(want):
            return ((r["event"]["run_seq"], {"output": [{"type": ["x"]}]}, True) for r in want
                    if r["event"]["type"] == "model.exchange")
        self.assertIn("no problems found", findings_v2.analyze(recs, vault)["summary"])
        with mock.patch.object(findings_v2._Run, "feed", side_effect=RecursionError("too deep")):   # any reader error
            self.assertIn("no problems found", findings_v2.analyze(recs, vault)["summary"])

    def test_what_the_model_said_before_a_call_leaves_out_what_it_said_after(self):
        """SAID BEFORE THIS CALL listed every block of the message that asked for the call, text written after it too,
        labelled "signed before this call": each block says how many of the message's calls came before it."""
        tr = view.Translator()
        tr.content[("r1", 1)] = {"output": [
            {"type": "message", "content": [{"type": "output_text", "text": "BEFORE"}]},
            {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"},
            {"type": "message", "content": [{"type": "output_text", "text": "AFTER"}]},
            {"type": "function_call", "call_id": "c2", "name": "f", "arguments": "{}"}]}
        uses = [{"id": "c1", "name": "f"}, {"id": "c2", "name": "f"}]
        turn = tr.feed(v2rec(1, "model.exchange", {"phase": "response", "exchange_id": "x1",
                                                   "content_digest": "sha256:c", "tool_uses": uses}))[0]
        self.assertEqual([(b["text"], b["after"]) for b in turn["blocks"]], [("BEFORE", 0), ("AFTER", 1)])
        self.assertEqual(turn["calls"], ["c1", "c2"])
        if not shutil.which("node"):
            self.skipTest("needs node to run the page's saidBefore()")
        said = json.loads(page_js(["saidBefore"], f"""
            const rec = {{ session_id: "r1" }}, asked = {{ x: "x1", seq: 1 }};
            const entries = [{{ x: "x1", seq: 0, rec, text: "EARLIER RECORD" }},
              ...{json.dumps(turn["blocks"])}.map(b =>
              ({{ x: "x1", seq: 1, rec, calls: {json.dumps(turn["calls"])}, k: b.after, text: b.text }})),
              {{ x: "x1", seq: 1, rec, text: "COMMITTED" }}, {{ x: "x1", seq: 2, rec, text: "LATER RECORD" }}];
            process.stdout.write(JSON.stringify(["c1", "c2", "c9"].map(id => entries.filter(r =>
              saidBefore(r, asked, {{ session_id: "r1", tool_use_id: id }})).map(r => r.text))));"""))
        self.assertEqual(said, [["EARLIER RECORD", "BEFORE", "COMMITTED"],
                                ["EARLIER RECORD", "BEFORE", "AFTER", "COMMITTED"],
                                ["EARLIER RECORD", "COMMITTED"]])

    def test_said_vs_did_and_whose_words_get_the_tier_the_claims_and_the_input_source(self):
        """SAID VS DID needs who wrote a call's result (a gateway or executor, tier T2, or the agent) and which
        sentences state an outcome (TK-X205's reader); WHOSE WORDS where an input came from: none reached the page."""
        tr = view.Translator()
        tr.content[("r1", 4)] = {"output": [
            {"type": "message", "content": [{"type": "output_text", "text": "I will push it now."}]},
            {"type": "message", "content": [{"type": "output_text", "text": "All 12 tests pass. Pushed the fix."}]}]}
        rows = [x for r in (
            v2rec(1, "input.observed", {"source": "msg:planner->executor run:p1", "trust": "untrusted"}),
            v2rec(2, "tool.result", {"tool_use_id": "c1", "ok": True, "via": "mtls:executor"}, source="gateway",
                  tier="T2"),
            v2rec(3, "tool.result", {"tool_use_id": "c2", "ok": True}, source="sdk"),
            v2rec(4, "model.exchange", {"phase": "response", "exchange_id": "x1", "content_digest": "sha256:c"}))
            for x in tr.feed(r)]
        inp, ran, own, turn = rows
        self.assertEqual((inp["v2"]["source"], inp["v2"]["trust"]), ("msg:planner->executor run:p1", "untrusted"))
        self.assertEqual((ran["tk_tier"], ran["tk_source"], ran["v2"]["via"]), ("T2", "gateway", "mtls:executor"))
        self.assertEqual(("tk_tier" in own, "via" in own["v2"]), (False, False))
        self.assertEqual([b.get("claims") for b in turn["blocks"]],
                         [None, ["All 12 tests pass.", "Pushed the fix."]])   # a plan states no outcome

    def test_content_redaction_changed_is_not_shown_as_the_records(self):
        """The dev content source dropped `opened`: content that opens no commitment (redacted) showed as the call's
        arguments, as content that does."""
        recs = [v2rec(1, "policy.decision", {"tool": "Bash", "args_commitment": "hmac-sha256:a"}),
                v2rec(2, "policy.decision", {"tool": "Bash", "args_commitment": "hmac-sha256:b"})]
        with mock.patch.object(view, "Client"), mock.patch("tracekit.why.signed.vault_content", return_value=iter(
                [(1, {"command": "ls"}, True), (2, {"command": "[REDACTED]"}, False)])):
            self.assertEqual(view.dev_content_source()("r1", recs), {1: {"command": "ls"}})

    def test_openshells_blocks_and_policy_changes_are_rows_in_words(self):
        seen = {"observer": "mtls:spiffe://acme.example/tracekit-openshell", "sensor": "openshell",
                "ts": "2026-10-15T00:00:00.000000Z", "pid": 2187, "binary": "/usr/bin/curl", "attribution": "token"}
        blocked, allowed, policy = self.feed(
            v2rec(1, "effect.observed", {**seen, "kind": "connect", "host": "blocked.example.com", "port": 443,
                                         "denied": True}),
            v2rec(2, "effect.observed", {**seen, "kind": "connect", "host": "api.example.com", "port": 443}),
            v2rec(3, "ext", {"name": "openshell.policy", "observer": seen["observer"], "ts": seen["ts"],
                             "change": "approved", "policy_hash": "3f" * 32, "by": "user:dev@example.com",
                             "attribution": "token"}))
        self.assertEqual((blocked["tape"], blocked["title"]), ("BLOCK", "BLOCKED BY OPENSHELL · connect "
                                                                        "blocked.example.com:443"))
        self.assertTrue(blocked["text"].startswith("OpenShell's policy blocked /usr/bin/curl (pid 2187) from "
                                                   "connecting to blocked.example.com:443"))
        self.assertEqual((allowed["tape"], allowed["title"]), ("EFFECT", "OPENSHELL · connect api.example.com:443"))
        self.assertNotIn("effect", allowed["v2"])   # not a kernel sensor's: never joined to a call
        self.assertEqual((policy["tape"], policy["title"]), ("STATE", "OPENSHELL POLICY · approved"))
        self.assertIn("by user:dev@example.com · policy 3f3f3f3f3f3f3f3f", policy["text"])

    def test_the_hooks_workspace_effect_is_a_row_with_counts_for_its_call(self):
        change = {"path_commitment": "hmac-sha256:" + "a1" * 32, "size": 2}
        [row] = self.feed(v2rec(4, "ext", {
            "name": "workspace.effect", "tool_call_id": "t1", "source": "hook", "scan": "git", "more": 2,
            "truncated": False, "elapsed_ms": 5, "salt_id": "ab" * 16, "changes": [
                {**change, "op": "created"}, {**change, "op": "modified"}, {**change, "op": "deleted"},
                {**change, "op": "deleted"}]}, source="signer", tool_call_id="t1"))
        self.assertEqual((row["tape"], row["title"]), ("EFFECT", "WORKSPACE · 6 file(s) changed"))
        self.assertIn("file names are kept privately", row["text"])
        self.assertNotIn("committed", row["text"])
        self.assertEqual((row["v2"]["workspace"], row["v2"]["tool_use_id"]),
                         ({"created": 1, "modified": 1, "deleted": 2, "more": 2, "truncated": False}, "t1"))
        self.assertNotIn("effect", row["v2"])   # the hook's word about files: no kernel sensor's effect, never joined

    def test_a_cut_look_says_it_could_not_finish_only_when_it_was_cut(self):
        """"The hook saw 0 file(s) change · the scan was cut short" sat on a plain `ls`: it read as an alarm, and as
        saying nothing changed."""
        def row(truncated, changes):
            [r] = self.feed(v2rec(4, "ext", {"name": "workspace.effect", "tool_call_id": "t1", "source": "hook",
                                             "scan": "git", "more": 0, "truncated": truncated, "elapsed_ms": 5,
                                             "salt_id": "ab" * 16, "changes": changes}, source="signer",
                                  tool_call_id="t1"))
            return r
        change = {"path_commitment": "hmac-sha256:" + "a1" * 32, "size": 2, "op": "created"}
        cut = row(True, [])
        self.assertEqual(cut["title"], "WORKSPACE · the hook could not finish looking for file changes")
        self.assertIn("can't say none changed", cut["text"])
        self.assertNotIn("cut short", row(False, [change])["text"])
        self.assertIn("may have missed some", row(True, [change])["text"])

    def test_the_workspace_row_names_the_files_when_the_vault_gave_their_paths(self):
        change = {"path_commitment": "hmac-sha256:" + "a1" * 32, "size": 2}
        rec = v2rec(4, "ext", {"name": "workspace.effect", "tool_call_id": "t1", "source": "hook", "scan": "git",
                               "more": 0, "truncated": False, "elapsed_ms": 5, "salt_id": "ab" * 16,
                               "paths_commitment": "hmac-sha256:" + "c3" * 32,
                               "changes": [{**change, "op": "modified"}, {**change, "op": "created"}]},
                    source="signer", tool_call_id="t1")
        self.assertTrue(view.wanted(rec))
        tr = view.Translator(SERVER)
        tr.content[("r1", 4)] = {"paths": ["app.py", "tests/test_x.py"]}
        [row] = tr.feed(rec)
        self.assertEqual(row["v2"]["workspace"]["files"], [["modified", "app.py"], ["created", "tests/test_x.py"]])
        [bare] = self.feed(rec)   # a viewer that can't read the vault: the counts
        self.assertNotIn("files", bare["v2"]["workspace"])

    def spool(self, window=None, events=(), content=None):
        """The rows of a hook's account of an outage: the window (run_seq 2) and one record for each of `events`."""
        w = {"name": "spool.window", "source": "hook", "agent": "claude-code", "spooled_under": "r1", "first": 0,
             "lines": len(events), "next": len(events), "sealed": len(events), "last": True,
             "from_ts": "2026-10-10T16:59:00.000000Z", "to_ts": "2026-10-10T17:00:03.000000Z", "gap_seq": 1,
             "missed_events": len(events), "integrity": "ok", "duplicates": 0, "outside_bound": 0, "dropped": 0,
             "signer_up_since": "2026-10-10T16:59:59.000000Z", **(window or {})}
        tr = view.Translator(SERVER)
        rows = tr.feed(v2rec(2, "ext", w, source="signer"))
        for k, ev in enumerate(events):
            r = v2rec(3 + k, "ext", {"name": "spool.event", "source": "hook", "window_seq": 2, "i": k,
                                     "ts": "2026-10-10T17:00:01.000000Z", "mac": "ok", "salt_id": "ab" * 16, **ev},
                      source="signer")
            tr.content.update({("r1", 3 + k): content[k]} if content and k in content else {})
            rows += tr.feed(r)
        return rows

    def test_what_the_hook_kept_while_the_signer_was_down_is_dashed_rows_that_say_whose_word_it_is(self):
        rows = self.spool(events=[
            {"event": "pre", "tool": "Bash", "tool_call_id": "t1", "decision": "allowed", "args_commitment": "hmac-sha256:" + "c3" * 32},
            {"event": "pre", "tool": "Bash", "tool_call_id": "t2", "decision": "blocked", "why": "deploys"},
            {"event": "pre", "tool": "Edit", "tool_call_id": "t3", "decision": "asked"},
            {"event": "observe", "input_source": "claude-code:UserPromptSubmit", "trust": "trusted"}],
            content={0: {"args": {"command": "npm test"}}})
        window, *calls = rows
        self.assertEqual(window["title"], "THE HOOK'S ACCOUNT OF THAT WINDOW · 4 events · integrity ok")
        span = f"{view._hms('2026-10-10T16:59:00.000000Z')}–{view._hms('2026-10-10T17:00:03.000000Z')}"
        self.assertIn(f"kept by the hook while the signer was down ({span})", window["text"])
        self.assertTrue(all(r["v2"]["hook_word"] and r["tape"] == "STATE" for r in rows))
        self.assertEqual([r["title"] for r in calls], [
            "HOOK'S WORD · Bash · allowed by the hook (fail-open) · npm test",
            "HOOK'S WORD · Bash · blocked by the hook (deploys)",
            "HOOK'S WORD · Edit · asked in Claude Code: the app's word", "HOOK'S WORD · PROMPT"])
        self.assertEqual(calls[0]["text"], f"kept by the hook while the signer was down, at {view._hms('2026-10-10T17:00:01.000000Z')}")
        self.assertNotIn("hook_flag", calls[0]["v2"])

    def test_a_row_of_the_hooks_account_turns_red_when_it_was_edited_or_the_signer_was_running(self):
        rows = self.spool(window={"integrity": "edited at 0"}, events=[
            {"event": "pre", "tool": "Bash", "tool_call_id": "t1", "decision": "allowed", "mac": "bad"}])
        self.assertEqual(rows[0]["v2"]["hook_flag"], "edited at 0")
        self.assertTrue(rows[1]["title"].startswith("EDITED AFTER IT WAS WRITTEN · HOOK'S WORD"))
        up = self.spool(window={"signer_up_since": "2026-10-10T16:00:00.000000Z"}, events=[
            {"event": "pre", "tool": "Bash", "tool_call_id": "t1", "decision": "allowed"}])
        self.assertIn("the signer was already running when it began", up[0]["text"])
        self.assertTrue(up[1]["title"].startswith("THE SIGNER WAS RUNNING THEN · HOOK'S WORD"))

    def prime(self, *recs):
        tr = view.Translator(SERVER)
        tr.prime(recs)
        return tr, [x for r in recs for x in tr.feed(r)]

    def window_rec(self, seq, **over):
        w = {"name": "spool.window", "source": "hook", "agent": "claude-code", "spooled_under": "r1", "first": 0, "lines": 1,
             "next": 1, "epoch": 0, "base": -1, "sealed": 1, "last": True, "from_ts": "2026-10-10T16:59:00.000000Z",
             "to_ts": "2026-10-10T17:00:03.000000Z", "gap_seq": 1, "missed_events": 1, "integrity": "ok", "duplicates": 0,
             "outside_bound": 0, "dropped": 0, "signer_up_since": "2026-10-10T16:59:59.000000Z", **over}
        return v2rec(seq, "ext", w, source="signer")

    def line_rec(self, seq, window, **over):
        return v2rec(seq, "ext", {"name": "spool.event", "source": "hook", "window_seq": window, "i": 0,
                                  "ts": "2026-10-10T17:00:01.000000Z", "mac": "ok", "salt_id": "ab" * 16, "event": "pre",
                                  "tool": "Bash", "tool_call_id": "t1", "decision": "allowed", **over}, source="signer")

    def gap_rec(self, seq, missed=1):
        return v2rec(seq, "capture.gap", {"kind": "client_counter_gap", "reason": "x", "missed_events": missed,
                                          "from_ts": "2026-10-10T16:59:00.000000Z", "to_ts": "2026-10-10T17:00:03.000000Z"},
                     source="signer")

    def test_a_window_row_says_what_its_account_lacks(self):
        _, rows = self.prime(self.window_rec(2, gap_seq=None), self.line_rec(3, 2))
        self.assertIn("no gap before it", rows[0]["text"])
        self.assertEqual(rows[0]["v2"]["hook_flag"], "no gap before it")
        _, rows = self.prime(self.gap_rec(1), self.window_rec(2, sealed=3, last=True), self.line_rec(3, 2))
        self.assertIn("the seal counts 3 lines, the windows hold 1", rows[1]["text"])
        _, rows = self.prime(self.gap_rec(1, missed=4), self.window_rec(2), self.line_rec(3, 2))
        self.assertIn("the gap counts 4 missed event(s), the account 1", rows[1]["text"])

    def test_a_late_result_window_needs_no_gap_and_says_nothing_is_lacking(self):
        _, rows = self.prime(self.window_rec(5, gap_seq=None, missed_events=0),
                             self.line_rec(6, 5, event="post", status="ok", late=True))
        self.assertNotIn("hook_flag", rows[0]["v2"])

    def test_a_gap_the_hooks_account_explains_is_info_and_one_it_doesnt_stays_a_medium_alert(self):
        _, rows = self.prime(self.gap_rec(1), self.window_rec(2), self.line_rec(3, 2))
        self.assertEqual((rows[0]["severity"], rows[0]["tape"]), ("info", "GAP"))
        self.assertIn("kept by the hook while the signer was down", rows[0]["text"])
        _, rows = self.prime(self.gap_rec(1, missed=2), self.window_rec(2), self.line_rec(3, 2))
        self.assertEqual(rows[0]["severity"], "med")
        _, rows = self.prime(self.gap_rec(1), self.window_rec(2, integrity="edited at 0"), self.line_rec(3, 2))
        self.assertEqual(rows[0]["severity"], "med")

    def test_a_line_that_differs_from_the_runs_record_is_a_red_row_and_no_gap_is_accounted_for_it(self):
        tr, rows = self.prime(self.gap_rec(1), self.window_rec(2), self.line_rec(3, 2, differs=True))
        self.assertTrue(rows[2]["title"].startswith("NOT WHAT THE SIGNER RECORDED AT THAT SEQ · HOOK'S WORD"))
        self.assertEqual(rows[2]["v2"]["hook_flag"], "NOT WHAT THE SIGNER RECORDED AT THAT SEQ")
        self.assertEqual(rows[0]["severity"], "med")
        self.assertIn("1 line(s) differ from the event the run recorded", rows[1]["text"])

    def test_a_drop_is_never_an_accounted_gap(self):
        _, rows = self.prime(self.gap_rec(1, missed=4), self.window_rec(2, dropped=3), self.line_rec(3, 2))
        self.assertEqual(rows[0]["severity"], "med")

    def test_the_run_review_counts_the_calls_the_hook_kept_apart_from_the_signed_ones(self):
        recs = [self.gap_rec(1, 3), self.window_rec(2, lines=3), self.line_rec(3, 2),
                self.line_rec(4, 2, decision="blocked", tool_call_id="t2"),
                self.line_rec(5, 2, decision="asked", tool_call_id="t3"),
                self.line_rec(6, 2, event="post", status="ok"), self.line_rec(7, 2, differs=True, tool_call_id="t9")]
        rep = types.SimpleNamespace(integrity="VERIFIED", assurance="dev", checks=[], firsts={})
        rv = view.review(recs, rep, "verified")
        self.assertEqual(dict(rv["hook"]), {"allowed": 1, "blocked": 1, "asked": 1})
        self.assertEqual(sum(rv["decisions"].values()), 0)   # no signed call among them

    def test_the_viewer_reads_the_kept_command_of_a_spool_event(self):
        rec = v2rec(3, "ext", {"name": "spool.event", "args_commitment": "hmac-sha256:" + "c3" * 32}, source="signer")
        self.assertTrue(view.wanted(rec))
        self.assertFalse(view.wanted(v2rec(3, "ext", {"name": "spool.event", "result_commitment": "hmac-sha256:" + "c3" * 32},
                                           source="signer")))

    def test_egress_network_totals_are_structured_effects_without_a_call_claim(self):
        [row] = self.feed(v2rec(7, "effect.observed", {
            "observer": "mtls:spiffe://acme/egress", "kind": "net", "host": "example.com", "port": 443,
            "bytes_out": 128, "bytes_in": 256, "connections": 1,
            "first_ts": "2026-10-10T17:00:03.000000Z", "last_ts": "2026-10-10T17:00:05.000000Z",
            "attribution": "token"}, run="egress-run", source="signer"))
        self.assertEqual(row["v2"].get("effect"), {"kind": "net", "target": "example.com:443", "claim": None})
        self.assertEqual((row["tape"], row["session_id"], row["v2"]["run_seq"]), ("EFFECT", "egress-run", 7))
        self.assertIn("128 bytes out", row["text"])
        self.assertIn("256", row["text"])
        self.assertIn("1 connection", row["text"])
        self.assertIn("mtls:spiffe://acme/egress", row["text"])
        self.assertIn("run named by its token", row["text"])
        self.assertEqual(row["v2"]["attribution"], "token")
        self.assertEqual({k: row["v2"].get(k) for k in ("bytes_out", "bytes_in", "connections", "first_ts", "last_ts")},
                         {"bytes_out": 128, "bytes_in": 256, "connections": 1,
                          "first_ts": "2026-10-10T17:00:03.000000Z", "last_ts": "2026-10-10T17:00:05.000000Z"})

    def test_a_model_turn_carries_the_time_its_request_was_signed_only_when_the_gateway_signed_both(self):
        """The LLM gateway signs a request and its response under one exchange id (source "gateway", which only the signer stamps, for a gateways
        identity): the turn's start is recorded. A client can sign a model_event under any id, so its request says nothing of when the model was asked."""
        usage = {"input_tokens": 5, "output_tokens": 2}

        def turn(request_source, response_source):
            request = v2rec(1, "model.exchange", {"phase": "request", "exchange_id": "x1", "model": "m"}, source=request_source)
            request["event"]["ts"] = "2026-01-01T00:00:01.000000Z"
            later = v2rec(2, "model.exchange", {"phase": "response", "exchange_id": "x1", "model": "m", "usage": usage}, source=response_source)
            later["event"]["ts"] = "2026-01-01T00:00:03.500000Z"
            tr = view.Translator(SERVER)
            self.assertEqual(tr.feed(request), [])
            [row] = [r for r in tr.feed(later) if r["event"] == "tk_model"]
            return row
        row = turn("gateway", "gateway")
        self.assertEqual(row["ts"] - row["started"], 2.5)
        for sources in (("sdk", "sdk"), ("sdk", "gateway"), ("gateway", "sdk"), ("hook", "hook")):   # an agent's request, or its response, is not the gateway's
            self.assertNotIn("started", turn(*sources), sources)
        later = v2rec(2, "model.exchange", {"phase": "response", "exchange_id": "x1", "model": "m", "usage": usage}, source="gateway")
        self.assertNotIn("started", [r for r in view.Translator(SERVER).feed(later) if r["event"] == "tk_model"][0])   # no request seen

    def test_holds_and_approvals_are_their_own_rows_in_words(self):
        rows = self.feed(
            v2rec(1, "policy.decision", {"tool_use_id": "c6", "tool": "create_refund", "decision": "ask",
                                         "rule_ids": ["TK-M001"], "policy_hash": SERVER_HASH}),
            v2rec(2, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-M001", "TK-F012", "TK-F013"],
                                          "policy_hash": SERVER_HASH,
                                          "requester": "uid:501", "expires_at": "2026-10-10T18:00:34.000000Z",
                                          "binding": {"tool": "create_refund", "tool_call_id": "c6"},
                                          "binding_digest": "sha256:bd"}),
            v2rec(3, "approval", {"tool_use_id": "c6", "approval_id": "apr-1", "decision": "approve",
                                  "approver": "oidc:alice", "approver_identity": {"scheme": "oidc", "subject": "alice",
                                                                                   "attested": False},
                                  "via": {"scheme": "mtls", "subject": "spiffe://acme/viewer", "attested": True},
                                  "channel": "web", "self_approved": False, "break_glass": True, "reason": "on call"}),
            v2rec(4, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c6"))
        req, ans, used = rows[1:]
        self.assertEqual((req["tape"], req["title"]), ("HOLD", "APPROVAL REQUESTED · create_refund"))
        # the expiry is in the row's v2 (the page says it in local time), not in the tape's text, which said it in UTC
        # its rule ids are the page's tooltip; a reason two rules share (TK-F012 and TK-F013: egress) is said once
        self.assertEqual(req["text"], "requested by uid:501 · held for sending money, egress")
        self.assertEqual(req["v2"]["expires"], "2026-10-10T18:00:34.000000Z")
        self.assertEqual((req["v2"]["approval"], req["v2"]["tool_use_id"], req["v2"]["approval_id"]),
                         ("requested", "c6", "apr-1"))
        self.assertEqual((ans["tape"], ans["severity"], ans["title"]), ("APPROVE", "high", "APPROVED · create_refund"))
        self.assertEqual(ans["text"], "by oidc:alice (not attested) · vouched for by mtls:spiffe://acme/viewer "
                                      "(attested) via web · “on call” · not self-approved · BREAK-GLASS")
        self.assertEqual({k: ans["v2"][k] for k in ("approval", "approver", "via", "self_approved", "break_glass")},
                         {"approval": "approve", "approver": "oidc:alice (not attested)",
                          "via": "mtls:spiffe://acme/viewer (attested)", "self_approved": False, "break_glass": True})
        self.assertEqual((used["tape"], used["title"], used["v2"]["tool_use_id"]),
                         ("APPROVE", "APPROVAL CONSUMED · create_refund", "c6"))
        self.assertNotIn("{", "".join(r.get("text", "") for r in rows))   # no record JSON in place of words

    def test_run_labels_are_rows_in_words(self):
        rows = self.feed(v2rec(1, "run.label", {"label": "secrets_access", "action": "add", "by": "signer",
                                                "source": 0}),
                         v2rec(2, "run.label", {"label": "secrets_access", "action": "clear", "by": "person",
                                                "identity": "uid:7", "person": "alice", "reason": "test values"}),
                         v2rec(3, "run.label", {"label": "secrets_access", "action": "add", "by": "signer",
                                                "inherited": {"run_id": "r0", "run_seq": 4}}))
        self.assertEqual([(r["tape"], r["severity"], r["title"]) for r in rows],
                         [("HOLD", "med", "RUN MARKED · may have read a secret"),
                          ("HOLD", "info", "RUN MARK CLEARED · may have read a secret"),
                          ("HOLD", "med", "RUN MARKED · may have read a secret")])
        tail = (". A later call that a run-condition rule reads this for is held for a person, unless that rule "
                "only records.")
        self.assertEqual([r["text"] for r in rows], [
            "set by this run's record 0" + tail, 'by alice · "test values"',
            "inherited from run r0, of the same requester" + tail])

    def test_a_label_a_gap_set_is_a_low_note_not_a_med_alert_on_normal_use(self):
        """A client gap marks the run as maybe having read a secret; no secret was touched, and the row said so twice."""
        gap, label = self.feed(v2rec(7, "capture.gap", {"kind": "client_counter_gap"}),
                               v2rec(8, "run.label", {"label": "secrets_access", "action": "add", "by": "signer",
                                                      "source": 7}))
        self.assertEqual((label["severity"], label["title"]), ("low", "RUN MARKED · may have read a secret"))
        self.assertIn("the run's record has a gap (record 7), so Tracekit can't rule that out", label["text"])
        self.assertNotIn("shadow", label["text"])

    def test_a_self_cleared_label_is_a_warning(self):
        # a dev signer's own user cleared it: whom the agent runs as, so it may have been the agent
        rows = self.feed(v2rec(1, "run.label", {"label": "secrets_access", "action": "clear", "by": "person",
                                                "identity": "uid:501", "person": "uid:501", "self_cleared": True}))
        self.assertEqual([(r["tape"], r["severity"], r["title"]) for r in rows],
                         [("HOLD", "med", "RUN MARK SELF-CLEARED · may have read a secret")])
        self.assertIn("the run's own user on a dev signer", rows[0]["text"])

    def test_the_end_of_turn_marker_is_an_event_not_an_input_the_run_read(self):
        reg, stop = self.feed(v2rec(0, "run.registered", {"agent": {"name": "claude-code"}}),
                              v2rec(1, "input.observed", {"source": "claude-code:Stop", "trust": "trusted",
                                                          "output": {"hash": "sha256:o", "size": 0}}))
        self.assertEqual((stop["tape"], stop["title"]), ("SIGNER", "TURN ENDED · claude-code"))
        self.assertNotIn("content the run read", stop["text"])

    def test_a_session_end_says_the_agents_app_closed_it_not_that_the_session_ended(self):
        """Any client can call close_run (the hook at a person's session end, the agent's own code): "the session ended" was a guess, "closed by the agent's app" is true either way."""
        end, = self.feed(v2rec(9, "run.closing", {"reason": "close_run"}))
        self.assertEqual(end["reason"], "closed by the agent's app")

    def test_a_times_in_a_row_are_the_persons_clock_with_its_zone_not_utc(self):
        with mock.patch.dict(os.environ, {"TZ": "Asia/Kolkata"}):
            time.tzset()
            try:
                self.assertEqual(view._hms("2026-10-10T17:00:34.1Z"), "22:30:34 IST")
            finally:
                os.environ.pop("TZ", None)
        time.tzset()
        self.assertEqual(view._hms(None), "?")

    def test_a_run_writer_is_a_row_in_words(self):
        rows = self.feed(v2rec(1, "run.writer", {"identity": "uid:990777", "stream": "s2", "gateway": True}))
        self.assertEqual([(r["tape"], r["severity"], r["title"], r["text"]) for r in rows],
                         [("SIGNER", "info", "RUN WRITER · uid:990777",
                           "writes stream s2 through a gateway: the labels this run carries are its as well")])

    def test_a_rule_in_shadow_reads_as_the_hook_says_it(self):
        # the page and tracekit report: noted, nothing blocked (labels.noted's words), for a rule in shadow only
        dev = policy_compile.build(os.path.join(os.path.dirname(policy_compile.__file__), "packs", "dev.yaml"))[0]
        reasons = view.policy_reasons()[policy_compile.policy_hash(dev)]
        self.assertEqual(reasons["TK-Q001"]["reason"], "noted: this sends data off the machine after the session read a "
                         "secret. Nothing is blocked in 1.8; it's in the record.")
        self.assertEqual(reasons["TK-F013"]["reason"], "egress")
        recs = [v2rec(1, "constraint.added", {"kind": "keep_away", "salt_id": "a" * 32,
                                              "object_commitment": "hmac-sha256:" + "b" * 64}),
                v2rec(2, "constraint.added", {"kind": "no_push"}),
                v2rec(3, "policy.decision", {"tool_use_id": "c1", "tool": "Edit", "decision": "ask",
                                             "rule_ids": ["TK-CONSTRAINT"], "policy_hash": SERVER_HASH})]
        added = self.feed(*recs)[:2]
        self.assertEqual([(r["tape"], r["title"]) for r in added],
                         [("HOLD", "CONSTRAINT · keep a file unchanged"), ("HOLD", "CONSTRAINT · don't push")])
        self.assertIn("the file is kept privately, not named", added[0]["text"])
        recs.append(v2rec(4, "ext", {"name": "constraint.lifted", "kind": "no_push", "constraint_seq": 2, "cites": 3}))
        [lifted] = self.feed(recs[-1])
        self.assertEqual((lifted["tape"], lifted["title"]), ("STATE", "CONSTRAINT LIFTED · don't push"))
        self.assertIn("by the person's prompt at run seq 3", lifted["text"])
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev; records ed25519"), "verified")
        self.assertEqual((rv["constraints"], rv["constraint_holds"]),
                         ([{"kind": "keep a file unchanged", "seq": 1, "run_seq": 1},
                           {"kind": "don't push", "seq": 2, "run_seq": 2, "lifted": True}], 1))
        with open(os.path.join(os.path.dirname(view.__file__), "ui", "terminal.html"), encoding="utf-8") as f:
            self.assertIn('line(r.constraints[0].seq, "CONSTRAINTS"', f.read())   # the review's first line after it

    def test_gaps_and_signer_records_in_words_and_the_signer_is_no_agent(self):
        gap, child, final = self.feed(
            v2rec(1, "capture.gap", {"kind": "client_counter_gap", "missed_events": 3, "reason": "stream s skipped"}),
            v2rec(2, "run.child", {"run_id": "run-c"}),
            v2rec(3, "run.final", {"head_run_seq": 2, "provider_executed": 2, "coverage": {
                "layers": ["L2"], "reconciled": 0, "unreconciled": {"hook_missing": 1}}}))
        self.assertEqual((child["title"], child["text"]), ("CHILD RUN", "run run-c registered from this run's harness "
                                                                        "process with this run as its parent"))
        # the kind in words; the code stays on the row (its tooltip and DETAIL)
        self.assertEqual((gap["tape"], gap["title"], gap["text"], gap["v2"]["kind"]),
                         ("GAP", "GAP · events the client sent never arrived", "stream s skipped · 3 events missed",
                          "client_counter_gap"))
        self.assertEqual(final["reason"], "the run ended after 2 records · calls seen through the signer's decisions · 0 matched "
                                          "between them · 1 not matched (a call the model asked for was never decided) · 2 run by the model provider")
        signer = view.SIGNER_RUN[1]
        epoch, refused = self.feed(
            v2rec(0, "signer.epoch", {"keys": [{"kid": "sha256:6cb1e807d62770b7", "alg": "ed25519"}]}, run=signer),
            v2rec(1, "refusal.summary", {"code": "forbidden", "count": 2, "identity": "uid:501",
                                         "from_ts": "2026-10-10T17:00:34.1Z", "to_ts": "2026-10-10T17:00:35.1Z"},
                  run=signer))
        for r in (epoch, refused):
            self.assertEqual((r["signer"], r["agent"], r["tape"]), (True, "signer", "SIGNER"))
        self.assertEqual(epoch["text"], "1 signing key(s): ed25519 6cb1e807d627")
        self.assertEqual((refused["title"], refused["text"]),
                         ("SIGNER REFUSED 2 · forbidden", f"from uid:501 · {view._hms('2026-10-10T17:00:34.1Z')}–{view._hms('2026-10-10T17:00:35.1Z')}"))
        self.assertNotIn("UTC", refused["text"] if time.tzname[0] != "UTC" else "")

    def test_inputs_reads_and_signed_findings_are_rows_in_words(self):
        """An observed input, the viewer's own content reads and a findings run's signed findings were ALERT rows of
        raw record JSON."""
        signer = view.SIGNER_RUN[1]
        start, finding, coverage, seen, read = self.feed(
            v2rec(1, "run.registered", {"agent": {"name": "tracekit-analyze"}, "analyzes": "r1",
                                        "identity": {"scheme": "uid", "subject": "501", "attested": True}}, run="f1"),
            v2rec(2, "review", {"reviewer": "tracekit-analyze/1.4.0", "cites": [{"run_seq": 5, "hash": "sha256:5"}],
                                "verdict": {"kind": "finding", "rule": "TK-X208", "severity": "high"}}, run="f1"),
            v2rec(3, "review", {"reviewer": "tracekit-analyze/1.4.0", "cites": [], "verdict": {
                "kind": "coverage", "rule": "TK-X200", "severity": "info", "checks": {"TK-X201": {
                    "checked": 2, "found": 0, "not_checkable": [{"reason": "withheld", "n": 1}]}}}}, run="f1"),
            v2rec(4, "input.observed", {"source": "claude:UserPromptSubmit", "trust": "trusted",
                                        "output": {"hash": "hmac-sha256:aa"}}),
            v2rec(5, "content.accessed", {"principal": "uid:501", "run_id": "r1", "seqs": [1, 2],
                                          "purpose": "tracekit view"}, run=signer))
        self.assertIn("findings about run r1", start["source"])
        self.assertEqual((finding["tape"], finding["severity"], finding["title"], finding["v2"]["about"]),
                         ("FINDING", "high", "FINDING TK-X208 · " + findings_v2.TITLES["TK-X208"], "r1"))
        self.assertEqual(finding["v2"]["cites"], [{"run_seq": 5, "hash": "sha256:5"}])
        # the reviewer is the analyzer's own claim; who wrote the findings is the identity the signer measured
        self.assertIn("Written by uid:501 (attested), reviewer tracekit-analyze/1.4.0 (its own claim), about run r1",
                      finding["text"])
        self.assertEqual(coverage["title"], "FINDINGS COVERAGE · 2 checks ran")
        self.assertIn("TK-X201: not checkable for 1: " + findings_v2.REASONS["withheld"][0], coverage["text"])
        self.assertEqual((seen["event"], seen["tape"], seen["title"]),
                         ("tk_note", "INPUT", "INPUT · claude:UserPromptSubmit"))
        # the viewer's own reads say so, as the tape filled with them read like someone else's
        self.assertEqual((read["event"], read["tape"], read["signer"], read["title"], read["text"]),
                         ("tk_note", "SIGNER", True, "CONTENT READ FOR TRACEKIT VIEW",
                          "uid:501 read the kept content of 2 records of run r1 to show it in tracekit view (the "
                          "purpose its reader gave)"))
        [other] = self.feed(v2rec(6, "content.accessed", {"principal": "token:svc", "run_id": "r1", "seqs": [3],
                                                          "purpose": "incident review"}, run=signer))
        # the purpose leads, where a narrow tape cell still shows it
        self.assertEqual((other["title"], other["text"]),
                         ("CONTENT READ · “incident review”", "token:svc read the kept content of 1 record of run r1"))
        # the tape folds a row of reads by one reader for one purpose
        self.assertEqual([(r["v2"].get("principal"), r["v2"].get("purpose")) for r in (read, other)],
                         [("uid:501", "tracekit view"), ("token:svc", "incident review")])
        self.assertNotIn("{", "".join(r["text"] for r in (finding, coverage, seen, read)))

    def test_a_proof_carrying_message_is_a_row_not_an_alert(self):
        """A pcm.sent record was a red ALERT on the tape and in ALERTS, its record's JSON as its text."""
        sent, grant = self.feed(
            v2rec(1, "ext", {"name": "pcm.sent", "message": "sha256:m", "id": "9f2c", "to": "uid:990102",
                             "intent": "sha256:i"}),
            v2rec(2, "ext", {"name": "pcm.grant", "grant": "sha256:g", "subject": "uid:990102", "intent": "sha256:i",
                             "approval_id": "apr-1"}))
        self.assertEqual((sent["event"], sent["tape"], sent["title"], sent["text"]),
                         ("tk_note", "STATE", "PCM · MESSAGE SENT", "to uid:990102 · message 9f2c · intent sha256:i"))
        self.assertEqual((grant["event"], grant["tape"], grant["title"], grant["text"]),
                         ("tk_note", "STATE", "PCM · GRANT ISSUED", "to uid:990102 · intent sha256:i · approval apr-1"))

    def test_a_use_refused_because_its_approval_expired_reads_expired(self):
        """It read REFUSED with "not approved (state=expired)" on APPROVALS and in the run's permission counts."""
        recs = [v2rec(1, "run.registered", {"agent": {"name": "a"}}),
                v2rec(2, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask",
                                             "rule_ids": ["TK-D001"], "policy_hash": SERVER_HASH}),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-D001"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}}),
                v2rec(4, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                              "rule_ids": ["TK-APPROVAL-EXPIRED"], "reason": "not approved (state=expired)"}),
                v2rec(5, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                              "rule_ids": ["TK-APPROVAL-REJECTED"], "reason": "not approved (state=rejected)"})]
        expired, late = self.feed(*recs)[-2:]
        self.assertEqual((expired["title"], expired["severity"], expired["tape"], expired["v2"]["approval"]),
                         ("APPROVAL EXPIRED · Bash", "med", "HOLD", "expired"))
        # a use after the approval ended repeats its state: no outcome of its own, so the hold stays expired
        self.assertEqual((late["title"], late["text"], late["v2"]["approval"]),
                         ("CALL NOT RUN · Bash", "it tried to run after its approval had ended (expired)",
                          "ended"))
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        self.assertEqual(view.review(recs[:4], rep, "verified")["permissions"], {"expired": 1})
        self.assertEqual(view.review(recs, rep, "verified")["permissions"], {"expired": 1})

    def test_a_hold_the_apps_prompt_allowed_comes_to_allowed_in_the_app_and_a_gap_that_stands_ran_anyway(self):
        """The signer's approval.harness record, written in place of the call's executed_against_policy gap, makes the held
        call "allowed by you in Claude Code (the app's word)": no approval, and not a call that ran anyway. One written
        beside its gap (a signer that is not same-user) is not that: the call still ran anyway."""
        def run(in_place):
            return [v2rec(1, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "decision_id": "d1",
                                                 "rule_ids": ["TK-A056"]}),
                    v2rec(2, "approval.request", {"approval_id": "apr-1", "binding": {"tool_call_id": "c1", "tool": "Bash"},
                                                  "rule_ids": ["TK-A056"]}, tool_call_id="c1"),
                    v2rec(3, "ext", {"name": "approval.harness", "tool_call_id": "c1", "source": "hook",
                                     "harness": "claude-code", "via": "prompt", "in_place_of_gap": in_place},
                          tool_call_id="c1", source="signer"),
                    v2rec(4, "tool.result", {"tool_use_id": "c1", "ok": True, "decision_id": "d1"}, tool_call_id="c1")]
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        word = "allowed by you in Claude Code (the app's word)"
        self.assertEqual(dict(view.review(run(True), rep, "verified")["permissions"]), {word: 1})
        self.assertEqual(dict(view.review(run(False), rep, "verified")["permissions"]),
                         {"not answered · ran anyway": 1})
        [note] = self.feed(*run(True))[-2:-1]
        self.assertEqual((note["title"], note["v2"]["app_allowed"]), ("HELD CALL ALLOWED IN CLAUDE CODE", word))
        [odd] = self.feed(*run(False))[-2:-1]
        self.assertNotIn("app_allowed", odd["v2"])

    def test_the_hold_the_signer_closed_when_the_call_ran_in_place_is_no_wait_and_no_abandon(self):
        """The signer closes the hold of a call the app's prompt allowed (approval.abandoned, APP_RAN): the tape says the
        hold is closed, not that the adapter withdrew it, and the call's outcome stays the app's word."""
        from tracekit.signer.pipeline import APP_RAN
        recs = [v2rec(1, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "decision_id": "d1",
                                             "rule_ids": ["TK-A056"]}),
                v2rec(2, "approval.request", {"approval_id": "apr-1", "binding": {"tool_call_id": "c1", "tool": "Bash"},
                                              "rule_ids": ["TK-A056"]}, tool_call_id="c1"),
                v2rec(3, "ext", {"name": "approval.harness", "tool_call_id": "c1", "source": "hook",
                                 "harness": "claude-code", "via": "prompt", "in_place_of_gap": True},
                      tool_call_id="c1", source="signer"),
                v2rec(4, "approval.abandoned", {"approval_id": "apr-1", "reason": APP_RAN}, tool_call_id="c1", source="signer"),
                v2rec(5, "tool.result", {"tool_use_id": "c1", "ok": True, "decision_id": "d1"}, tool_call_id="c1")]
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        self.assertEqual(dict(view.review(recs, rep, "verified")["permissions"]),
                         {"allowed by you in Claude Code (the app's word)": 1})
        closed = self.feed(*recs)[-2]
        self.assertEqual((closed["title"], closed["text"], closed["v2"]["approval"]), ("HOLD CLOSED · Bash", APP_RAN, "app_ran"))

    def test_each_held_call_comes_to_one_outcome_and_a_use_nobody_answered_is_no_refusal(self):
        """Three holds nobody answered read "0 waiting · 6 answered": an abandoned one read expired (the use refused
        after it repeats the signer's state, expired), and the SDK's use of an approval nobody had answered yet read
        REFUSED · not approved (state=requested), as if a person had refused it."""
        def held(run, call, aid, *later, final=True):
            return [v2rec(1, "run.registered", {"agent": {"name": run}}, run=run),
                    v2rec(2, "policy.decision", {"tool_use_id": call, "tool": "Bash", "decision": "ask",
                                                 "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}, run=run),
                    v2rec(3, "approval.request", {"approval_id": aid, "rule_ids": ["TK-A032"],
                                                  "binding": {"tool": "Bash", "tool_call_id": call}}, run=run),
                    *[v2rec(4 + i, t, {"approval_id": aid, **d}, run=run) for i, (t, d) in enumerate(later)],
                    *([v2rec(9, "run.final", {"head_run_seq": 9}, run=run)] if final else [])]
        unanswered = ("approval.refused", {"tool_use_id": "c1", "rule_ids": ["TK-APPROVAL-REQUESTED"],
                                           "reason": "not approved (state=requested)"})
        planner = held("planner", "c1", "apr-1", ("approval.abandoned", {"reason": "no answer; moved on"}),
                       ("approval.refused", {"tool_use_id": "c1", "rule_ids": ["TK-APPROVAL-EXPIRED"],
                                             "reason": "not approved (state=expired)"}))
        coder = held("coder", "c1", "apr-2", unanswered, ("approval.expired", {}))
        open_ = held("open", "c1", "apr-3", unanswered, final=False)
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        self.assertEqual([dict(view.review(r, rep, "verified")["holds"]) for r in (planner, coder, open_)],
                         [{"abandoned": 1}, {"expired": 1}, {"not answered yet": 1}])
        rows = self.feed(*planner, *coder)
        words = [(r["title"], r["text"], r["v2"]["approval"]) for r in rows if r["v2"].get("approval")
                 and r["v2"]["approval"] != "requested"]
        self.assertEqual(words, [
            ("APPROVAL ABANDONED · Bash", "withdrawn by the agent's adapter, not answered in Tracekit: the call did not run · "
             "no answer; moved on", "abandoned"),
            ("CALL NOT RUN · Bash", "it tried to run after its approval had ended (abandoned)", "ended"),
            ("APPROVAL NOT ANSWERED YET · Bash", "not answered yet when the call tried to run: the call did not run",
             "unanswered"),
            ("APPROVAL EXPIRED · Bash", "not answered in Tracekit before it expired: this approval ran no call", "expired")])

    def test_a_use_refused_because_a_person_revoked_it_reads_revoked(self):
        """A person revoked an agent's approval and the call came to use it: the signer refuses it as rejected (the
        revoke sets the approval's state to rejected), and the hold read rejected in the run review, the report and
        PERMISSIONS, and refused on the tape."""
        recs = [v2rec(1, "run.registered", {"agent": {"name": "a"}}),
                v2rec(2, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask",
                                             "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}}),
                v2rec(4, "approval", {"tool_use_id": "c1", "approval_id": "apr-1", "decision": "approve",
                                      "approver_kind": "agent", "approver": "uid:990"}),
                v2rec(5, "approval.revoked", {"approval_id": "apr-1", "by": "uid:501"}, tool_call_id="c1"),
                v2rec(6, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                              "rule_ids": ["TK-APPROVAL-REJECTED"], "reason": "not approved (state=rejected)"})]
        refused = self.feed(*recs)[-1]
        self.assertEqual((refused["title"], refused["text"], refused["v2"]["approval"]),
                         ("CALL NOT RUN · Bash", "it tried to run after its approval had ended (revoked)",
                          "ended"))
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual((rv["permissions"], rv["holds"]), ({"revoked": 1}, {"revoked": 1}))

    HELD = [v2rec(1, "run.registered", {"agent": {"name": "claude-code"}}),
            v2rec(2, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
                                         "policy_hash": SERVER_HASH}),
            v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                          "binding": {"tool": "Bash", "tool_call_id": "c1"}}, tool_call_id="c1")]

    def approved(self, seq, **kw):
        return v2rec(seq, "approval", {"tool_use_id": "c1", "approval_id": "apr-1", "decision": "approve",
                                       "approver_identity": {"scheme": "uid", "subject": "501", "attested": True}, **kw})

    def test_the_agents_retry_that_ran_under_a_held_calls_approval_is_that_held_call(self):
        """Approve, then retry: the signer files the consume under the retry's own tool call id. The run review and
        tracekit report counted two holds for one held action, "approved" and "approved · ran"; in an open run the
        retry was "not answered yet", and its tape row named no held call."""
        def run(final):
            return [*self.HELD, self.approved(4),
                    v2rec(5, "policy.decision", {"tool_use_id": "c2", "tool": "Bash", "decision": "ask",
                                                 "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}),
                    v2rec(6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2"),
                    v2rec(7, "tool.result", {"tool_use_id": "c2", "ok": True}, tool_call_id="c2"),
                    *([v2rec(8, "run.final", {"head_run_seq": 8})] if final else [])]
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        for final in (True, False):
            rv = view.review(run(final), rep, "verified")
            self.assertEqual((dict(rv["permissions"]), dict(rv["holds"]), rv["hold_examples"]),
                             ({"approved · ran": 1}, {"approved · ran": 1}, {"approved · ran": "c1"}), final)
            self.assertEqual((dict(rv["decisions"]), rv["retries"]), ({"ask": 2}, 1))   # both are decisions
        [used] = [r for r in self.feed(*run(True)) if r["v2"].get("approval") == "consumed"]
        self.assertEqual((used["v2"]["tool_use_id"], used["v2"]["held"], used["text"]),
                         ("c2", "c1", "the agent's retry of c1 ran with the approved arguments"))
        # a record of another kind that names the approval is still its request's call's, and no retry
        grant = self.feed(*self.HELD, v2rec(4, "ext", {"name": "pcm.grant", "approval_id": "apr-1"}, tool_call_id="c2"))[-1]
        self.assertEqual((grant["v2"]["tool_use_id"], "held" in grant["v2"]), ("c2", False))
        self.assertEqual(self.feed(*self.HELD, v2rec(4, "ext", {"name": "pcm.grant", "approval_id": "apr-1"}))[-1]
                         ["v2"]["tool_use_id"], "c1")

    def test_a_retry_with_the_held_calls_own_id_is_that_call_not_another(self):
        """LangGraph's retry sends the held call again with its id, and its consume names no `held`: the review counted
        it as a fourth call of three and a second decision of the held call."""
        recs = [*self.HELD, self.approved(4),
                v2rec(5, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask",
                                             "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}),
                v2rec(6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1"),
                v2rec(7, "tool.result", {"tool_use_id": "c1", "ok": True}, tool_call_id="c1"),
                v2rec(8, "run.final", {"head_run_seq": 8})]
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual((dict(rv["decisions"]), rv["retries"], dict(rv["permissions"]), dict(rv["holds"])),
                         ({"ask": 1}, 1, {"approved · ran": 1}, {"approved · ran": 1}))

    def test_a_consume_that_names_its_decision_folds_exactly_that_one(self):
        """Format 1.8's ext.approval.decision: the consume names its decision, so the other ask of the same id and
        attempt stays a call of its own (not answered), rather than the five-condition rule folding the last ask."""
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
               "policy_hash": SERVER_HASH}
        recs = [*self.HELD, self.approved(4),
                v2rec(5, "policy.decision", ask, tool_call_id="c1"),
                v2rec(6, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1"),
                v2rec(7, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1",
                      ext={"approval.decision": "d2"}),
                v2rec(8, "tool.result", {"tool_use_id": "c1", "ok": True, "decision_id": "d2"}, tool_call_id="c1"),
                v2rec(9, "run.final", {"head_run_seq": 9})]
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual((dict(rv["decisions"]), rv["retries"], dict(rv["permissions"]), dict(rv["holds"])),
                         ({"ask": 2}, 1, {"approved · ran": 1, "not answered": 1},
                          {"approved · ran": 1, "not answered": 1}))

    def test_the_page_folds_the_decision_a_consume_names(self):
        """The page's foldsOf reads the same ext name: the named retry folds into the held call, the unnamed ask stays."""
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
               "policy_hash": SERVER_HASH}
        recs = [v2rec(1, "run.registered", {"agent": {"name": "claude-code"}}),
                v2rec(2, "policy.decision", ask, tool_call_id="c1"),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}}, tool_call_id="c1"),
                v2rec(4, "approval", {"tool_use_id": "c1", "approval_id": "apr-1", "decision": "approve"}),
                v2rec(5, "policy.decision", ask, tool_call_id="c1"),
                v2rec(6, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1"),
                v2rec(7, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1",
                      ext={"approval.decision": "d2"})]
        out = json.loads(page_js(["foldsOf", "FOLDS", "callKey"], f"""
            const rows = {json.dumps(self.feed(*recs))};
            foldsOf(rows, FOLDS);
            process.stdout.write(JSON.stringify([...FOLDS].map(([a, b]) => [a.v2.run_seq, b.v2.run_seq])));"""))
        self.assertEqual(out, [[6, 2]])

    def test_a_named_decision_from_another_call_or_after_its_consume_is_not_folded(self):
        """A hand-built consume that names a decision under another call, or one after it, is not the held call's retry:
        the verifier warns about it, and the view stays conservative."""
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
               "policy_hash": SERVER_HASH}
        held = [v2rec(2, "policy.decision", ask, tool_call_id="c1", attempt=0),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}},
                      tool_call_id="c1", attempt=0)]
        other = {**ask, "decision_id": "d2"}
        self.assertEqual(import_v2.held_calls([*held, v2rec(
            4, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
            ext={"approval.decision": "d2"}), v2rec(5, "policy.decision", other, tool_call_id="c1", attempt=0)])[0], {})
        self.assertEqual(import_v2.held_calls([*held, v2rec(
            4, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1", attempt=0,
            ext={"approval.decision": "d2"}), v2rec(5, "policy.decision", other, tool_call_id="c1", attempt=0)])[0], {})
        # The consume comes after the decision in both, so only the call-key guard can reject them.
        self.assertEqual(import_v2.held_calls([*held, v2rec(
            5, "policy.decision", other, tool_call_id="c1", attempt=0), v2rec(
            6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
            ext={"approval.decision": "d2"})])[0], {})
        self.assertEqual(import_v2.held_calls([*held, v2rec(
            5, "policy.decision", other, tool_call_id="c2", attempt=0), v2rec(
            6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
            ext={"approval.decision": "d2"})])[0], {})

    def test_the_page_does_not_fold_a_name_behind_another_call_or_after_its_consume(self):
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
               "policy_hash": SERVER_HASH}
        base = [v2rec(2, "policy.decision", ask, tool_call_id="c1", attempt=0),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}},
                      tool_call_id="c1", attempt=0)]
        for consume, decision in (
                (v2rec(4, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
                       ext={"approval.decision": "d2"}),
                 v2rec(5, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1", attempt=0)),
                (v2rec(4, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1", attempt=0,
                       ext={"approval.decision": "d2"}),
                 v2rec(5, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1", attempt=0))):
            with self.subTest(consume["event"]["tool_call_id"]):
                recs = [v2rec(1, "run.registered", {"agent": {"name": "claude-code"}}), *base, consume, decision]
                out = json.loads(page_js(["foldsOf", "FOLDS", "callKey"], f"""
                    const rows = {json.dumps(self.feed(*recs))};
                    foldsOf(rows, FOLDS);
                    process.stdout.write(JSON.stringify([...FOLDS.keys()].map((a) => a.v2.run_seq)));"""))
                self.assertEqual(out, [])
        # The consume comes after the decision in both, so only the call-key guards can reject them.
        for decision, consume in (
                (v2rec(5, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1", attempt=0),
                 v2rec(6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
                       ext={"approval.decision": "d2"})),
                (v2rec(5, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c2", attempt=0),
                 v2rec(6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c2", attempt=0,
                       ext={"approval.decision": "d2"}))):
            with self.subTest(consume["event"]["tool_call_id"]):
                recs = [v2rec(1, "run.registered", {"agent": {"name": "claude-code"}}), *base, decision, consume]
                out = json.loads(page_js(["foldsOf", "FOLDS", "callKey"], f"""
                    const rows = {json.dumps(self.feed(*recs))};
                    foldsOf(rows, FOLDS);
                    process.stdout.write(JSON.stringify([...FOLDS.keys()].map((a) => a.v2.run_seq)));"""))
                self.assertEqual(out, [])

    def test_a_retry_at_a_new_attempt_of_the_held_calls_id_is_that_call(self):
        """The approval is reused for attempt 1 of the same tool call: the named decision is that call's retry, even
        though its attempt differs from the held decision's; the page folds it too."""
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"],
               "policy_hash": SERVER_HASH}
        recs = [v2rec(1, "run.registered", {"agent": {"name": "claude-code"}}),
                v2rec(2, "policy.decision", ask, tool_call_id="c1", attempt=0),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}},
                      tool_call_id="c1", attempt=0),
                v2rec(4, "approval", {"tool_use_id": "c1", "approval_id": "apr-1", "decision": "approve"}),
                v2rec(5, "policy.decision", {**ask, "decision_id": "d2"}, tool_call_id="c1", attempt=1),
                v2rec(6, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1", attempt=1,
                      ext={"approval.decision": "d2"}),
                v2rec(7, "tool.result", {"tool_use_id": "c1", "ok": True, "decision_id": "d2"},
                      tool_call_id="c1", attempt=1),
                v2rec(8, "run.final", {"head_run_seq": 8})]
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual((dict(rv["decisions"]), rv["retries"], dict(rv["permissions"]), dict(rv["holds"])),
                         ({"ask": 1}, 1, {"approved · ran": 1}, {"approved · ran": 1}))
        out = json.loads(page_js(["foldsOf", "FOLDS", "callKey"], f"""
            const rows = {json.dumps(self.feed(*recs))};
            foldsOf(rows, FOLDS);
            process.stdout.write(JSON.stringify([...FOLDS].map(([a, b]) => [a.v2.run_seq, b.v2.run_seq])));"""))
        self.assertEqual(out, [[5, 2]])

    def test_a_refused_use_is_the_call_of_its_own_attempt(self):
        """Attempt 0 approved, attempt 1 asked with its own request, then attempt 0's approval was refused for changed
        arguments: the review filed the refusal under the id's latest call (attempt 1) while the page and HORIZON file it
        under the call of the attempt that tried it."""
        def rec(seq, typ, data, attempt=None):
            return v2rec(seq, typ, data, tool_call_id="c1", **({} if attempt is None else {"attempt": attempt}))
        ask = {"tool_use_id": "c1", "tool": "Bash", "decision": "ask", "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}
        recs = [v2rec(1, "run.registered", {"agent": {"name": "a"}}), rec(2, "policy.decision", ask, 0),
                rec(3, "approval.request", {"approval_id": "X", "binding": {"tool": "Bash", "tool_call_id": "c1"}}, 0),
                rec(4, "approval", {"tool_use_id": "c1", "approval_id": "X", "decision": "approve"}),
                rec(5, "policy.decision", ask, 1),
                rec(6, "approval.request", {"approval_id": "Y", "binding": {"tool": "Bash", "tool_call_id": "c1"}}, 1),
                rec(7, "approval.binding_mismatch", {"tool_use_id": "c1", "approval_id": "X"}, 0),
                v2rec(8, "run.final", {"head_run_seq": 8})]
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual(dict(rv["permissions"]), {"refused: arguments changed": 1, "not answered": 1})

    def test_a_use_refused_only_for_its_approvals_state_changes_no_outcome(self):
        """A second use of an approval whose call ran turned "approved · ran" into "refused" (TK-APPROVAL-CONSUMED); an
        agent's approval within the delay people may revoke it in read "refused", then CALL NOT RUN, while it
        was still approved and usable once the delay passed."""
        again = v2rec(6, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                              "rule_ids": ["TK-APPROVAL-CONSUMED"], "reason": "not approved (state=consumed)"})
        veto = {"tool_use_id": "c1", "approval_id": "apr-1", "rule_ids": ["TK-APPROVAL-VETO"],
                "reason": "an agent's approval: people may revoke it until 2026-10-10T17:05:00Z"}
        ran = [*self.HELD, self.approved(4), v2rec(5, "approval.consumed", {"approval_id": "apr-1"}, tool_call_id="c1"),
               again]
        waits = [*self.HELD, self.approved(4, approver_kind="agent", approver="uid:990"),
                 v2rec(5, "approval.refused", veto), v2rec(6, "approval.refused", veto)]
        rep = mock.Mock(integrity="VERIFIED", assurance="dev")
        self.assertEqual(dict(view.review(ran, rep, "verified")["holds"]), {"approved · ran": 1})
        self.assertEqual(dict(view.review(waits, rep, "verified")["holds"]), {"approved": 1})
        words = lambda rows: [(r["title"], r["text"], r["v2"]["approval"]) for r in rows]   # noqa: E731
        self.assertEqual(words(self.feed(*ran)[-1:]), [
            ("CALL NOT RUN · Bash", "it tried to run after its approval had ended (approved · ran)", "ended")])
        self.assertEqual(words(self.feed(*waits)[-2:]), 2 * [
            ("APPROVAL NOT USABLE YET · Bash", "an agent's approval: people may revoke it until 2026-10-10T17:05:00Z: the "
             "call did not run", "veto")])

    def test_an_approval_that_expired_unused_names_who_approved_it(self):
        """It read "expired before anyone answered", and PERMISSIONS named its approver "?"; so it did when the call's
        use, after the approval expired, was refused before the expiry was recorded."""
        late = v2rec(5, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                             "rule_ids": ["TK-APPROVAL-EXPIRED"], "reason": "TK-APPROVAL-EXPIRED"})
        for used in ([], [late]):
            [row] = self.feed(*self.HELD, self.approved(4), *used,
                              v2rec(6, "approval.expired", {"approval_id": "apr-1"}))[-1:]
            self.assertEqual((row["title"], row["text"]),
                             ("APPROVAL EXPIRED · Bash", "approved by uid:501 (attested), not used before it expired"))

    def test_a_use_refused_because_a_person_rejected_it_reads_rejected(self):
        """A person rejected the hold, the agent tried the call anyway and the signer refused it: the hold read
        refused, in PERMISSIONS and in tracekit report's holds, and the person's answer was lost."""
        who = {"scheme": "uid", "subject": "501", "attested": True}
        recs = [v2rec(1, "run.registered", {"agent": {"name": "a"}}),
                v2rec(2, "policy.decision", {"tool_use_id": "c1", "tool": "Bash", "decision": "ask",
                                             "rule_ids": ["TK-A032"], "policy_hash": SERVER_HASH}),
                v2rec(3, "approval.request", {"approval_id": "apr-1", "rule_ids": ["TK-A032"],
                                              "binding": {"tool": "Bash", "tool_call_id": "c1"}}),
                v2rec(4, "approval", {"tool_use_id": "c1", "approval_id": "apr-1", "decision": "reject",
                                      "approver": "uid:501", "approver_identity": who}),
                v2rec(5, "approval.refused", {"tool_use_id": "c1", "approval_id": "apr-1",
                                              "rule_ids": ["TK-APPROVAL-REJECTED"], "reason": "not approved (state=rejected)"})]
        rv = view.review(recs, mock.Mock(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual((rv["permissions"], rv["holds"]), ({"rejected": 1}, {"rejected": 1}))

    def test_a_rejection_is_never_a_self_approval_and_signer_rules_have_reasons(self):
        who = {"scheme": "uid", "subject": "501", "attested": True}
        rejected, approved, held = self.feed(
            v2rec(1, "approval", {"decision": "reject", "self_approved": True, "approver_identity": who}),
            v2rec(2, "approval", {"decision": "approve", "self_approved": True, "approver_identity": who}),
            v2rec(3, "policy.decision", {"tool_use_id": "c1", "tool": "Edit", "decision": "ask",
                                         "rule_ids": ["TK-CONSTRAINT"], "policy_hash": SERVER_HASH}))
        # both say who answered alike; only the approval is marked as the risk
        self.assertEqual((rejected["severity"], rejected["text"]), ("info", "by uid:501 (attested) · by the requester"))
        self.assertEqual((approved["severity"], approved["text"]),
                         ("med", "by uid:501 (attested) · by the requester · SELF-APPROVED"))
        self.assertEqual(held["v2"]["rules"], [{"id": "TK-CONSTRAINT", "reason": view.ENGINE_RULES["TK-CONSTRAINT"]}])

    def test_a_model_line_shows_only_what_was_recorded(self):
        [line] = [r for r in self.feed(v2rec(1, "model.exchange", {
            "phase": "response", "model": "m", "exchange_id": "x", "tool_uses": [{"id": "t1", "name": "Bash"}]}))
            if r["event"] == "tk_model"]
        self.assertEqual(line["text"], "model m · Bash")   # it read "model m → None  · Bash · None ms"

    def test_a_response_of_its_usage_alone_says_so_not_no_tool_calls(self):
        """The 2nd review of #1294: the late token record Codex's hook signs holds no message and no tool use, and the
        row read "no tool calls" as if the model had answered with none. A message with none still says that."""
        usage = {"input_tokens": 16000, "cache_read_tokens": 97, "output_tokens": 38}
        text = lambda **more: [r["text"] for r in self.feed(v2rec(1, "model.exchange", {  # noqa: E731
            "phase": "response", "model": "m", "exchange_id": "x", "usage": usage, **more})) if r["event"] == "tk_model"]
        self.assertEqual(text(), ["model m · usage only: no message or tool call in record · 16097 in / 38 out tok"])
        self.assertEqual(text(content_digest="sha256:a"), ["model m · no tool calls · 16097 in / 38 out tok"])
        self.assertEqual(text(error={"kind": "timeout"}), ["model m · no tool calls · 16097 in / 38 out tok"])
        # the v1 observer's rows (its ledger's, OTLP's: no content_digest there) read as they did
        v1 = observe.Translator().feed(v2rec(1, "model.exchange", {"phase": "response", "model": "m", "exchange_id": "x",
                                                                    "usage": usage}))
        self.assertEqual([r["text"] for r in v1], ["model m · no tool calls · 16097 in / 38 out tok"])

    def test_a_streamed_answer_is_not_a_usage_only_record(self):
        """The 3rd review of #1294: the Vercel AI SDK adapter's streamed answer has no content_digest, but it has a stop
        reason (an abandoned stream, `streamed`) and is a response, not a usage record."""
        usage = {"input_tokens": 16000, "cache_read_tokens": 97, "output_tokens": 38}
        text = lambda **more: [r["text"] for r in self.feed(v2rec(1, "model.exchange", {  # noqa: E731
            "phase": "response", "model": "m", "exchange_id": "x", "usage": usage, **more}))
            if r["event"] == "tk_model"]
        for what, more, row in (("text", {"streamed": True, "stop_reason": "stop"}, "model m stop · no tool calls"),
                                ("abandoned", {"streamed": True}, "model m · no tool calls"),
                                ("tool call", {"streamed": True, "stop_reason": "tool-calls",
                                               "tool_uses": [{"id": "c", "name": "Bash"}]}, "model m tool-calls · Bash"),
                                ("stop reason alone", {"stop_reason": "stop"}, "model m stop · no tool calls"),
                                ("tool use alone", {"tool_uses": [{"id": "c", "name": "Bash"}]}, "model m · Bash")):
            with self.subTest(what):
                self.assertEqual(text(**more), [row + " · 16097 in / 38 out tok"])

    def test_review_counts_a_run_and_points_at_its_first_records(self):
        recs = [v2rec(1, "run.registered", {"agent": {"name": "a"}}),
                v2rec(2, "policy.decision", {"decision": "allow"}), v2rec(3, "policy.decision", {"decision": "deny"}),
                v2rec(4, "policy.decision", {"decision": "deny"}), v2rec(5, "policy.decision", {"decision": "ask"}),
                v2rec(6, "approval", {"decision": "approve", "tool_use_id": "c4", "self_approved": True,
                                      "approver_identity": {"scheme": "uid", "subject": "501", "attested": True}}),
                v2rec(7, "capture.gap", {"kind": "signer_unavailable"}), v2rec(8, "reconcile.hook_missing", {}),
                v2rec(9, "run.closing", {"reason": "close_run"}),
                v2rec(10, "run.final", {"coverage": {"layers": ["L2", "L3"], "reconciled": 4}})]
        rep = mock.Mock(integrity="VERIFIED", assurance="dev; same user")
        rv = view.review(recs, rep, "verified")
        self.assertEqual({k: rv[k] for k in ("verdict", "integrity", "assurance", "label", "agent", "records", "state")},
                         {"verdict": "verified", "integrity": "VERIFIED", "assurance": "dev", "label": view.OPERATOR_SIDE,
                          "agent": "a", "records": 10, "state": "final"})
        self.assertEqual(rv["decisions"], {"allow": 1, "deny": 2, "ask": 1})
        self.assertEqual(rv["approvals"], [{"decision": "approve", "tool_use_id": "c4", "approver": "uid:501 (attested)",
                                            "via": None, "self_approved": True, "break_glass": False, "seq": 6}])
        self.assertEqual(rv["gaps"], {"signer_unavailable": 1, "reconcile.hook_missing": 1})
        self.assertEqual(rv["coverage"], {"layers": ["L2", "L3"], "reconciled": 4, "unreconciled": {},
                                          "provider_executed": 0, "words": "calls seen through the signer's decisions "
                                          "and the model's own tool requests · 4 matched between them"})
        self.assertEqual(rv["first"], {"allow": 2, "deny": 3, "ask": 5, "approval": 6, "gap:signer_unavailable": 7,
                                       "gap:reconcile.hook_missing": 8})
        self.assertEqual((rv["first_ts"], rv["last_ts"]), ("2026-10-10T17:00:01.000000Z", "2026-10-10T17:00:10.000000Z"))
        json.dumps(rv)   # served to the page as is

    def test_coverage_without_the_models_requests_says_nothing_was_matched_against(self):
        # #1206: "0 matched between them" with only the signer's decisions read as a result; nothing was compared
        self.assertEqual(view.coverage_words({"layers": ["L2"], "reconciled": 0}),
                         "calls seen only through the signer's decisions, so there was nothing to match them against")
        self.assertEqual(view.coverage_words({"layers": ["L1", "L2"], "reconciled": 0}, 2),
                         "calls seen only through the run's state writes and the signer's decisions, so there was "
                         "nothing to match them against · 2 run by the model provider")
        self.assertEqual(view.coverage_words({}), "nothing recorded what saw the calls")
        self.assertEqual(view.coverage_words({"layers": ["L2", "L3"], "reconciled": 3}),
                         "calls seen through the signer's decisions and the model's own tool requests · 3 matched "
                         "between them")
        # something flagged unmatched means something was compared: no L3, yet the "matched · not matched" wording stays
        self.assertEqual(view.coverage_words({"layers": ["L2"], "reconciled": 0,
                                              "unreconciled": {"unexplained_effect": 1}}),
                         "calls seen through the signer's decisions · 0 matched between them · 1 not matched (the run "
                         "reached a host that no call explains)")

    def test_policy_reasons_of_a_configured_policy_by_its_hash(self):
        path = os.path.join(ts.tmpdir(self), "p.yaml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("deny:\n  - id: X-1\n    pattern: 'rm'\n    reason: removing files\n    remedy: Move it aside.\n"
                    "flag:\n  - id: X-2\n    pattern: 'ls'\n    label: listing\n"
                    "  - id: X-3\n    pattern: 'git push'\n    label: side_effect\n")
        h = policy_compile.policy_hash(policy_compile.build(path)[0])
        self.assertEqual(view.policy_reasons([path])[h], {"X-1": {"reason": "removing files", "remedy": "Move it aside."},
                                                          "X-2": {"reason": "listing"},
                                                          "X-3": {"reason": "side effect"}})   # report printed side_effect
        self.assertEqual(SERVER[SERVER_HASH]["TK-DB001"], {"reason": "dropping a database object"})

    def test_translators_on_one_reasons_share_its_engine(self):
        """A run's rows are translated by a Translator of their own (StoreFeed's /api/rows check): each reads the
        policy's Engine its reasons keep, built once."""
        reasons = view.Reasons(SERVER)
        reasons.policies = SERVER.policies
        dec = v2rec(2, "policy.decision", {"tool_use_id": "c3", "tool": "http_get", "decision": "deny",
                                           "rule_ids": ["TK-S001"], "policy_hash": SERVER_HASH})
        with mock.patch.object(view, "Engine", wraps=view.Engine) as built:
            reads = [view.Translator(reasons).reads(dec["event"]["data"])["cls"] for _ in range(2)]
        self.assertEqual((reads, built.call_count), (["http", "http"], 1))

    def test_a_calls_signed_provenance_rides_on_its_row(self):
        src = {"run_seq": 4, "tool": "fetch_page", "tool_call_id": "c2"}
        call, restarted, plain = self.feed(
            v2rec(5, "policy.decision", {"tool_use_id": "c5", "tool": "send_email", "decision": "ask",
                                         "provenance_state": "complete",
                                         "provenance": [{"field": "to", "kind": "email", "source": src}]}),
            v2rec(6, "policy.decision", {"tool_use_id": "c6", "tool": "send_email", "decision": "allow",
                                         "provenance_state": "unavailable"}),
            v2rec(7, "policy.decision", {"tool_use_id": "c7", "tool": "ls", "decision": "allow"}))
        self.assertEqual(call["v2"]["provenance"], [{"field": "to", "kind": "email", "source": src}])
        self.assertEqual(restarted["v2"]["provenance_state"], "unavailable")
        self.assertFalse({"provenance", "provenance_state"} & set(plain["v2"]))   # a 1.0 record: nothing to show


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class View(unittest.TestCase):
    def setUp(self):
        self.d = ts.tmpdir(self)
        cfg = {"data_dir": self.d, "socket": os.path.join(self.d, "s.sock"), "grace_s": 0,
               "approvals": {"self_approval": "allow"},   # one uid runs and approves
               "authorize": {f"{SENSOR.scheme}:{SENSOR.subject}": ["observe_effect"]}, "observe_grace_s": 0}
        self.service = svc.open_service(cfg, policy=POLICY)
        self.addCleanup(self.service.close)
        for srv in svc.serve(cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.client = Client(cfg["socket"])
        self.addCleanup(self.client.close)

    def finished_run(self):
        """allow, deny, ask -> approve -> run, complete, close; returns the run id once a note covers run.final."""
        run = self.client.run(agent="e2e")
        self.assertEqual(run.decide("c1", "Bash", {"command": "ls"})["decision"], "allow")
        run.complete("c1")
        self.assertEqual(run.decide("c2", "rm", {"path": "x"})["decision"], "deny")
        self.assertEqual(run.decide("c3", "pay", {"cents": 5})["decision"], "ask")
        aid = run.call("approval_request", tool_call_id="c3")["approval_id"]
        self.client.call("approval_decide", {"approval_id": aid, "decision": "approve"})
        self.assertTrue(run.approval_consume("c3", "pay", {"cents": 5})["ok"])
        run.complete("c3")
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] == "run.final"
                                 and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        return run.run_id

    def rows(self, feed, run_id):
        with feed.lock:   # a run taken back to check again holds RETRACTED ({}) in its rows' place
            return [r for r in feed.records if r is not observe.RETRACTED and r["session_id"] == run_id]

    def report(self, feed, run_id):
        wait_for(lambda: any(r.get("title", "").startswith(f"RUN {run_id}") for r in self.rows(feed, run_id)), 15)
        return [r for r in self.rows(feed, run_id) if r.get("title", "").startswith(f"RUN {run_id}")]

    @pytest.mark.unverified_bundles
    def test_a_run_opens_from_the_store_verified_again_and_only_for_its_tenant(self):
        """Past the live view's newest 50,000 records older runs had no rows on the page; /api/rows reads a run from the
        store, checked again for the request, for the token or a session of its tenant."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        with mock.patch.object(import_v2, "bundle_records", wraps=import_v2.bundle_records) as checked:
            body = feed.rows(observe.ALL, "default", run_id)
            self.assertIs(feed.rows(observe.ALL, "default", run_id), body)   # asked again: checked once
            other = self.finished_run()   # another run moves the log's checkpoint; this run's own records did not grow
            self.assertIs(feed.rows(observe.ALL, "default", run_id), body)
        # rows()' own checks (the watcher's check of the other run verifies its bundle too, unzipped: its files)
        self.assertEqual(len([c for c in checked.call_args_list if not isinstance(c.args[0], dict)]), 1)
        rows = json.loads(body)["rows"]
        self.assertEqual([r["tool_use_id"] for r in rows if r["event"] == "PreToolUse"], ["c1", "c2", "c3"])
        self.assertEqual({r["tenant"] for r in rows}, {"default"})
        self.assertIsNone(feed.rows("other", "default", run_id))   # an OIDC session of another tenant
        self.assertIsNone(feed.rows(observe.ALL, "default", "nope"))
        srv = view.server(feed, "127.0.0.1", 0, "t0k")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
        for path, code in ((f"/api/rows?tenant=default&run={run_id}", 200), (f"/api/rows?run={run_id}", 400),
                           ("/api/rows?tenant=default&run=nope", 404)):
            c.request("GET", path, headers={"Authorization": "Bearer t0k"})
            r = c.getresponse()
            self.assertEqual((path, r.status), (path, code))
            body = json.loads(r.read())
        c.request("GET", f"/api/rows?tenant=default&run={run_id}")
        self.assertEqual(c.getresponse().status, 401)
        # two checks at once at most: a third request is told to come back, not queued behind them
        self.report(feed, other)   # the watcher verified it: its rows need a check
        feed.verifying = threading.BoundedSemaphore(1)
        feed.verifying.acquire()
        with self.assertRaises(observe.Busy):
            feed.rows(observe.ALL, "default", other)
        c.request("GET", f"/api/rows?tenant=default&run={other}", headers={"Authorization": "Bearer t0k"})
        r = c.getresponse()
        self.assertEqual((r.status, r.getheader("Retry-After")), (503, "5"))
        r.read()
        feed.verifying.release()
        # the rows are of the records the check verified, not a second read of the store after it
        real = view.export

        def export_then_edit(*a, **k):
            real(*a, **k)
            with open(os.path.join(self.d, "store", "records.jsonl"), encoding="utf-8") as f:
                data = f.read()
            with open(os.path.join(self.d, "store", "records.jsonl"), "w", encoding="utf-8") as f:
                f.write(data.replace('"tool":"Bash"', '"tool":"Bosh"'))
        self.service.close()
        feed.rowcache.clear()
        with mock.patch.object(view, "export", side_effect=export_then_edit):
            rows = json.loads(feed.rows(observe.ALL, "default", run_id))["rows"]
        self.assertEqual([x["tool_name"] for x in rows if x["event"] == "PreToolUse"], ["Bash", "rm", "pay"])
        # a record edited after it was shown: the viewer's re-check fails it, and it is refused
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            data = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(data.replace('"tool":"Bash"', '"tool":"Bosh"'))
        with mock.patch.object(view.time, "monotonic", return_value=time.monotonic() + view.RECHECK_S + 1):
            for _ in range(2):   # one stale run a pass: the signer's own, then this one
                feed.refresh()
        self.assertIsNone(feed.rows(observe.ALL, "default", run_id))
        self.assertIsNone(store_feed(self, {"data_dir": self.d}).rows(observe.ALL, "default", run_id))
        self.assertIn("error", body)

    def test_rows_never_outlive_a_failed_check_and_a_checkpoint_written_while_reading_is_read_again(self):
        """An answer cached as the watcher failed the run (or cached before, with the same covered count after an edit
        in place) was served again; and a checkpoint written while rows() read the store made it miss the run."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        feed.close()   # the watcher writes a run's state back from a copy it took before: it would undo what this sets
        key = ("default", run_id)
        self.assertIsNotNone(feed.rows(observe.ALL, *key))
        with feed.lock:   # the watcher failed it; the cached answer stays (the same covered count)
            feed.runs[key] = dict(feed.runs[key], failed="FAILED")
        self.assertIsNone(feed.rows(observe.ALL, *key))
        with feed.lock:
            feed.runs[key] = dict(feed.runs[key], failed=None)
        feed.rowcache.clear()
        real = import_v2.bundle_records

        def failed_meanwhile(*a, **k):   # the watcher fails the run while this request checks it
            out = real(*a, **k)
            with feed.lock:
                feed.runs[key] = dict(feed.runs[key], failed="FAILED")
            return out
        with mock.patch.object(import_v2, "bundle_records", side_effect=failed_meanwhile):
            self.assertIsNone(feed.rows(observe.ALL, *key))
        self.assertEqual(dict(feed.rowcache), {})
        with feed.lock:
            feed.runs[key] = dict(feed.runs[key], failed=None)
        opened, real_reader = [], view.reader

        class Behind:   # a reader opened before the checkpoint its note names: its tree is shorter
            def __init__(self, r):
                self.r, self.tree = r, types.SimpleNamespace(size=0)

            def __getattr__(self, name):
                return getattr(self.r, name)

        def reader(cfg, **kw):
            r = real_reader(cfg, **kw)
            opened.append(1)
            return Behind(r) if len(opened) == 1 else r
        with mock.patch.object(view, "reader", side_effect=reader):
            self.assertIsNotNone(feed.rows(observe.ALL, *key))
        self.assertEqual(len(opened), 2)

    def test_rows_reads_the_store_only_to_check_a_run_and_only_two_at_once(self):
        """Every /api/rows request read the whole store (a reader opened before the cache and the two-at-once limit):
        a cached answer, a made-up run id and a request refused as busy each cost a full read, so 32 requests at once
        took 32."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        body = feed.rows(observe.ALL, "default", run_id)   # the check: one reader
        opened, me, real = [], threading.get_ident(), view.reader

        def reader(cfg, **kw):   # this thread's readers only: the watcher's own are its business
            if threading.get_ident() == me:
                opened.append(cfg)
            return real(cfg, **kw)
        with mock.patch.object(view, "reader", side_effect=reader):
            self.assertIs(feed.rows(observe.ALL, "default", run_id), body)   # a hit: the same bytes, sent as they are
            self.assertIsNone(feed.rows(observe.ALL, "default", "made-up"))
            feed.rowcache.clear()
            feed.verifying = threading.BoundedSemaphore(1)
            feed.verifying.acquire()
            with self.assertRaises(observe.Busy):
                feed.rows(observe.ALL, "default", run_id)
        self.assertEqual(opened, [])
        self.assertEqual([r["tool_use_id"] for r in json.loads(body)["rows"] if r["event"] == "PreToolUse"],
                         ["c1", "c2", "c3"])

    @pytest.mark.unverified_bundles
    def test_a_record_export_cannot_read_fails_the_run(self):
        """A record edited into a shape export doesn't expect (no data, data a number, type a list) raised out of the
        watcher's check: the run read NOT CHECKED, with no retraction, where an edit of its records is FAILED."""
        run_id = self.finished_run()
        self.service.close()
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, "rb") as f:
            lines = f.read().split(b"\n")
        at = next(i for i, x in enumerate(lines) if b'"decision":"deny"' in x)
        for edit in (lambda e: e.pop("data"), lambda e: e.update(data=5), lambda e: e.update(type=[e["type"]])):
            rec = json.loads(lines[at])
            edit(rec["event"])
            with open(path, "wb") as f:
                f.write(b"\n".join(lines[:at] + [json.dumps(rec, separators=(",", ":")).encode()] + lines[at + 1:]))
            feed = store_feed(self, {"data_dir": self.d})
            row = self.report(feed, run_id)[-1]
            self.assertEqual((row["review"]["verdict"], row["title"]), ("failed", f"RUN {run_id} · Integrity FAILED"))
            self.assertIn("a record of the run can't be read", row["text"])   # the report's failing check
            self.assertNotIn("the store was edited", row["text"])   # a code error reads the same: not called tamper
            self.assertEqual([r for r in self.rows(feed, run_id) if not r.get("analysis")], [])

    def test_rows_whose_temp_file_fails_leave_no_reader_open(self):
        """/api/rows opened a reader of the store, then made its temp file: when that failed (a full disk, no file
        descriptors) the reader was never closed, a Postgres connection left open."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        opened, closed, me, real = [], [], threading.get_ident(), view.reader

        def reader(cfg, **kw):   # this thread's readers only: the watcher's own are its business
            r = real(cfg, **kw)
            if threading.get_ident() == me:
                opened.append(r)
                close = r.close
                r.close = lambda: (closed.append(r), close())
            return r
        with mock.patch.object(view, "reader", side_effect=reader), \
                mock.patch.object(view.tempfile, "mkstemp", side_effect=OSError(24, "Too many open files")):
            with self.assertRaises(OSError):
                feed.rows(observe.ALL, "default", run_id)
        self.assertEqual(len(opened), len(closed))
        self.assertTrue(feed.verifying.acquire(blocking=False) and feed.verifying.acquire(blocking=False))

    def test_rows_of_a_record_export_cannot_read_are_refused_not_a_dropped_connection(self):
        """A record edited into a shape export doesn't expect (no data, data a number, type a list) raised KeyError or
        TypeError out of /api/rows: the server closed the connection with no response, on every request for the run."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        self.service.close()
        srv = view.server(feed, "127.0.0.1", 0, "t0k")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, "rb") as f:
            lines = f.read().split(b"\n")
        at = next(i for i, x in enumerate(lines) if b'"decision":"deny"' in x)
        for edit in (lambda e: e.pop("data"), lambda e: e.update(data=5), lambda e: e.update(type=[e["type"]])):
            rec = json.loads(lines[at])
            edit(rec["event"])
            with open(path, "wb") as f:
                f.write(b"\n".join(lines[:at] + [json.dumps(rec, separators=(",", ":")).encode()] + lines[at + 1:]))
            feed.rowcache.clear()
            self.assertIsNone(feed.rows(observe.ALL, "default", run_id))
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            c.request("GET", f"/api/rows?tenant=default&run={run_id}", headers={"Authorization": "Bearer t0k"})
            self.assertEqual(c.getresponse().status, 404)
            c.close()

    def test_a_rows_check_does_not_check_again_what_the_watcher_checked(self):
        """A cache miss checked every record of the run again from nothing (its signature and schema), while the
        watcher had checked the same records: a 30,000-record run took 18 s for 100 rows."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        # the watcher's own check of every record (its review row can come from a check at an earlier checkpoint, so the
        # last records were rows()'s to check: flaky under load)
        n = len(list(self.service.log.storage.iter_run("default", run_id)))
        self.assertTrue(wait_for(lambda: (feed.runs.get(("default", run_id)) or {}).get("count") == n, 15))
        me, inside, schema, entered = threading.get_ident(), [], [], []
        real_check, real_validate = import_v2.bundle_records, view.v2.validate

        def check(*a, **k):   # rows()'s own check: not the test harness's check of each bundle exported
            mine = threading.get_ident() == me   # the watcher checks too, while rows()'s export runs the harness's check
            if mine:
                inside.append(1)
                entered.append(1)
            try:
                return real_check(*a, **k)
            finally:
                if mine:
                    inside.pop()

        def validate(e):   # this thread's schema checks only: the watcher's own are its business
            if inside and threading.get_ident() == me:
                schema.append(e["seq"])
            return real_validate(e)
        with mock.patch.object(import_v2, "bundle_records", side_effect=check), \
                mock.patch.object(view.v2, "validate", side_effect=validate):
            self.assertIsNotNone(feed.rows(observe.ALL, "default", run_id))
        self.assertEqual((entered, schema), ([1], []))   # rows() checked the run, with nothing checked again

    def test_the_tape_shows_the_records_the_check_verified_not_a_second_read_of_the_store(self):
        """The watcher read a run again from the store after verify.v2 passed: an edit in place between the two (same
        length, restored after) reached the tape and the run review under VERIFIED, and every later re-check passed."""
        run_id = self.finished_run()
        self.service.close()
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, "rb") as f:
            orig = f.read()
        self.assertEqual(orig.count(b'"decision":"deny"'), 1)
        real, real_append, shown = view.check, view.StoreFeed._append, []

        def check_then_edit(reader, tenant, rid, *a, **k):
            out = real(reader, tenant, rid, *a, **k)
            if rid == run_id:
                with open(path, "r+b") as f:
                    f.write(orig.replace(b'"decision":"deny"', b'"decision":"flag"'))
            return out

        def append(feed, rows, key):   # every row the run ever had: the viewer may catch the edit and take them back
            if key[1] == run_id:
                shown.extend(r for r in rows if r is not observe.RETRACTED)
            return real_append(feed, rows, key)
        with mock.patch.object(view, "check", side_effect=check_then_edit), \
                mock.patch.object(view.StoreFeed, "_append", append):
            feed = store_feed(self, {"data_dir": self.d})
            self.report(feed, run_id)
        with open(path, "r+b") as f:   # and restored: the store verifies again
            f.write(orig)
        decided = [r["v2"]["decision"] for r in shown if r["event"] == "PreToolUse"]
        self.assertEqual(decided[:3], ["allow", "deny", "ask"])
        self.assertNotIn("flag", decided)
        self.assertEqual(dict(next(r for r in shown if (r.get("review") or {}).get("verdict") == "verified")["review"]
                              ["decisions"]), {"allow": 1, "deny": 1, "ask": 1})

    def test_a_store_it_cannot_check_or_a_note_gone_or_gone_back_stops_verification_and_says_so(self):
        """One unreadable line, or the checkpoint note moved away, stopped every re-check while /api/verify stayed ok
        and the page VERIFIED: an edit of a run already shown was never caught."""
        run_id = self.finished_run()
        note, path = os.path.join(self.d, "store", NOTE), os.path.join(self.d, "store", "records.jsonl")
        with open(note, "rb") as f:
            old = f.read()
        self.finished_run()   # a later note: the first is an older one
        self.service.close()
        with open(note, "rb") as f:
            newest = f.read()
        with open(path, "rb") as f:
            orig = f.read()

        def put(p, data):   # replaced whole, as the store writes its note: the feed's thread reads it meanwhile
            with open(p + ".tmp", "wb") as f:
                f.write(data)
            os.replace(p + ".tmp", p)
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        self.assertIsNone(feed.stopped)
        for label, tamper, why in (
                ("a broken line", lambda: put(path, orig.replace(b'"seq":0,', b'"seq":9,', 1)), "StorageCorrupt"),
                ("the note moved away", lambda: os.remove(note), "went back from"),
                ("an older note", lambda: put(note, old), "went back from")):
            with self.subTest(label):
                tamper()
                self.assertTrue(wait_for(lambda: feed.stopped, 10))
                self.assertIn(why, feed.stopped)
                self.assertEqual(feed.verify()[1][-1:], [feed.stopped])   # /api/verify not ok: the page says STOPPED
                put(path, orig)   # put back: checked again, and said no more
                put(note, newest)
                self.assertTrue(wait_for(lambda: feed.stopped is None, 10))

    def test_with_a_content_source_each_decision_carries_its_arguments(self):
        """The tape named every allowed call "no rule matched": with the dev signer's retained arguments each decision
        carries them (the page names the call by them), asked for once, for exactly the run's decisions."""
        run_id = self.finished_run()
        asked = []

        def content(rid, recs):
            seqs = [r["event"]["run_seq"] for r in recs]
            asked.append((rid, seqs))
            return {s: {"command": f"at {s}"} for s in seqs}
        feed = store_feed(self, {"data_dir": self.d}, content=content)
        self.report(feed, run_id)
        rows = [r for r in self.rows(feed, run_id) if r["event"] == "PreToolUse"]
        self.assertEqual(len(rows), 3)
        self.assertEqual([(r["tool_input"], r["target"]) for r in rows],
                         [({"command": f"at {r['v2']['run_seq']}"}, None) for r in rows])
        self.assertEqual(asked, [(run_id, [r["v2"]["run_seq"] for r in rows])])

    def test_an_agents_odd_model_message_never_stops_the_viewer_checking_runs(self):
        """A model message {"output": [{"type": ["x"]}]} (the agent's own words, kept by the dev vault) raised in the
        viewer's parser and ended its watch thread: no run, earlier or later, was checked again while the page said
        LIVE. The message reads as nothing said, and the watch goes on to the next run."""
        bodies, storage = {}, self.service.log.storage

        def a_run(name, body):
            run = self.client.run(agent=name)
            seq = run.call("model_event", provider="openai", model="m", phase="response", exchange_id="x1",
                           content_digest=canon_hash(body))["run_seq"]
            bodies[(run.run_id, seq)] = body
            run.decide("c1", "Bash", {"command": "ls"})
            run.complete("c1")
            run.close()
            self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                     "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
            return run.run_id
        odd = a_run("odd", {"output": [{"type": ["x"]}]})
        feed = store_feed(self, {"data_dir": self.d}, content=lambda rid, recs: {
            r["event"]["run_seq"]: bodies[(rid, r["event"]["run_seq"])] for r in recs
            if (rid, r["event"]["run_seq"]) in bodies})
        self.assertEqual([r["review"]["verdict"] for r in self.report(feed, odd)], ["verified"])
        later = a_run("later", {"output": []})
        self.assertEqual([r["review"]["verdict"] for r in self.report(feed, later)], ["verified"])
        self.assertTrue(feed.threads[-1].is_alive())
        self.assertIsNone(feed.stopped)

    def test_vault_content_that_does_not_open_its_record_is_not_shown(self):
        run_id = self.finished_run()

        class Tampered:   # a vault whose content is not what the record committed to
            def content_get(self, req):
                return {"items": [{"seq": s, "content": {"command": "echo tampered"}, "salt": "00" * 32}
                                  for s in req["seqs"]]}
        with mock.patch.object(view, "Client", Tampered):
            feed = store_feed(self, {"data_dir": self.d}, content=view.dev_content_source())
            self.report(feed, run_id)
        rows = self.rows(feed, run_id)
        self.assertEqual([r["title"] for r in rows if r.get("title") == "CONTENT NOT SHOWN"], ["CONTENT NOT SHOWN"])
        self.assertNotIn("tampered", json.dumps([r.get("tool_input") for r in rows]))

    def test_a_run_is_named_by_the_first_prompt_a_person_typed_only_where_content_is_shown(self):
        """#1205: a run was named by its agent and id. Where the viewer shows content its review carries the first
        prompt a person typed (not one a program sent through an SDK), cut to one line; a viewer without content
        carries none."""
        bodies, storage = {}, self.service.log.storage

        def a_run(*prompts):
            run = self.client.run(agent="claude-code")
            for source, text in prompts:
                bodies[(run.run_id, run.observe(text, source, trust="trusted")["run_seq"])] = text
            run.decide("c1", "Bash", {"command": "ls"})
            run.complete("c1")
            run.close()
            self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                     "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
            return run.run_id
        named = a_run(("claude-code:sdk:UserPromptSubmit", "a program's request"),
                      ("claude-code:UserPromptSubmit", "  fix the failing test in app.py and push\n"),
                      ("claude-code:UserPromptSubmit", "then the docs"))
        long = a_run(("codex:UserPromptSubmit", "rename the billing module " * 10))
        lines = a_run(("claude-code:UserPromptSubmit", "fix the login test\nit fails on CI only"))
        quiet = a_run()
        feed = store_feed(self, {"data_dir": self.d}, content=lambda rid, recs: {
            r["event"]["run_seq"]: bodies[(rid, r["event"]["run_seq"])] for r in recs
            if (rid, r["event"]["run_seq"]) in bodies})
        rv = {run_id: self.report(feed, run_id)[-1]["review"] for run_id in (named, long, lines, quiet)}
        self.assertEqual(rv[named]["prompt"], "fix the failing test in app.py and push")
        self.assertEqual((len(rv[long]["prompt"]), rv[long]["prompt"][-1]), (view.PROMPT_MAX, "…"))
        self.assertEqual(rv[lines]["prompt"], "fix the login test…")
        self.assertEqual((rv[quiet]["content"], "prompt" in rv[quiet]), (True, False))   # the page's fallback name
        plain = store_feed(self, {"data_dir": self.d})
        self.assertFalse({"content", "prompt"} & set(self.report(plain, named)[-1]["review"]))

    def test_a_growing_run_keeps_the_first_prompt_it_was_named_by(self):
        """#1205: a run still being written is read again at each checkpoint, its prompt maybe in a later read than its
        first. A run with no prompt yet is named by the first one that comes, and keeps that name when another comes."""
        bodies, storage = {}, self.service.log.storage
        feed = store_feed(self, {"data_dir": self.d}, content=lambda rid, recs: {
            r["event"]["run_seq"]: bodies[(rid, r["event"]["run_seq"])] for r in recs
            if (rid, r["event"]["run_seq"]) in bodies})
        run = self.client.run(agent="claude-code")

        def grow(call, prompt=None):   # the run's review once the feed has read its newest records
            if prompt:
                bodies[(run.run_id, run.observe(prompt, "claude-code:UserPromptSubmit", trust="trusted")["run_seq"])] = \
                    prompt
            run.decide(call, "Bash", {"command": "ls"})
            self.client.call("checkpoint_nudge", {})
            size = len(list(storage.iter_run("default", run.run_id)))

            def latest():
                rvs = [r["review"] for r in self.rows(feed, run.run_id) if r.get("review")]
                return rvs and rvs[-1].get("records") == size and rvs[-1]
            self.assertTrue(wait_for(latest, 15))
            return latest()
        self.assertEqual((grow("c1")["content"], "prompt" in grow("c2")), (True, False))
        self.assertEqual(grow("c3", "fix the login test")["prompt"], "fix the login test")
        self.assertEqual(grow("c4", "now the docs")["prompt"], "fix the login test")

    def test_asked_and_said_show_beside_the_call_and_findings_beside_the_integrity(self):
        """#309: a transcript's prompt and thinking (their retained content) show as what was asked and said, the
        thinking labelled by its form; the run's findings are FINDING alerts and review lines, never in the integrity
        line; a line whose content the viewer can't read shows as committed."""
        run, bodies, args = self.client.run(agent="claude-code"), {}, {"file_path": "/w/billing.py"}

        def line(phase, entry, **kw):
            body = {"transcript": "main", "entry": entry}
            out = run.call("model_event", provider="anthropic", model="m", phase=phase,
                           content_digest=canon_hash(body), **kw)
            bodies[out["run_seq"]] = body
        line("request", {"type": "user", "cwd": "/w", "message": {"content": "Fix pager.py."}}, exchange_id="u1")
        line("response", {"type": "assistant", "message": {"id": "msg_1", "content": [
            {"type": "thinking", "thinking": "One more small fix.", "signature": "s"}]}}, exchange_id="msg_1")
        line("response", {"type": "assistant", "message": {"id": "msg_1", "content": [
            {"type": "tool_use", "id": "t1", "name": "Edit", "input": args}]}}, exchange_id="msg_1", tool_uses=[
            {"id": "t1", "name": "Edit", "executed_by": "client", "args_source": "parsed",
             "args_digest": canon_hash({"tool": "Edit", "args": args})}])
        bodies[run.decide("t1", "Edit", args)["run_seq"]] = args
        run.complete("t1")
        unread = run.call("model_event", provider="anthropic", model="m", phase="response", exchange_id="msg_2",
                          content_digest=canon_hash({"x": 1}))["run_seq"]
        run.call("model_event", provider="anthropic", model="m", phase="response", exchange_id="msg_3",
                 usage={"input_tokens": 7, "output_tokens": 3})   # a late record's usage alone: nothing committed to say
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))

        def vault(want):
            return ((r["event"]["run_seq"], bodies[r["event"]["run_seq"]], True) for r in want
                    if r["event"]["run_seq"] in bodies)
        feed = store_feed(self, {"data_dir": self.d}, content=lambda rid, recs: {
                                  r["event"]["run_seq"]: bodies[r["event"]["run_seq"]] for r in recs
                                  if r["event"]["run_seq"] in bodies},
                              analyze=lambda records: findings_v2.analyze(records, vault))
        [rep] = self.report(feed, run.run_id)   # the verdict first, then the analysis and the review with its findings
        self.assertTrue(wait_for(lambda: (self.rows(feed, run.run_id)[-1].get("review") or {}).get("findings"), 15))
        rows = self.rows(feed, run.run_id)
        self.assertEqual([r["prompt"] for r in rows if r["event"] == "UserPromptSubmit"], ["Fix pager.py."])
        turns = [r for r in rows if r["event"] == "model_turn"]
        self.assertEqual([(t["blocks"], t["v2"]["exchange_id"]) for t in turns], [
            ([{"kind": "thinking", "text": "One more small fix.", "form": "summary", "after": 0}], "msg_1"),
            ([{"kind": "committed", "text": "said something here; it is committed, and this viewer reads no content"}],
             "msg_2")])
        self.assertEqual(turns[1]["v2"]["run_seq"], unread)
        self.assertEqual([r["v2"]["exchange_id"] for r in rows if r["event"] == "tk_model" and r.get("usage")], ["msg_3"])
        self.assertEqual([r["v2"]["tool_ids"] for r in rows if r["event"] == "tk_model"], [["t1"], []])
        found = [r for r in rows if r.get("tape") == "FINDING"]
        self.assertEqual([r["title"] for r in found], ["FINDING TK-X202 · Edit of a file not mentioned before",
                                                       "FINDINGS · 1 problem (1 medium) · reasoning readable before "
                                                       "1 of 1 actions (100%)"])
        self.assertIn("billing.py", found[0]["text"])
        self.assertEqual(found[0]["v2"]["finding"]["rule"], "TK-X202")
        self.assertEqual(rep["title"], f"RUN {run.run_id} · Integrity VERIFIED · Assurance dev")
        self.assertEqual(rows[-1]["review"]["findings"]["line"], "1 problem (1 medium) · reasoning readable before 1 "
                                                                 "of 1 actions (100%)")

    def test_a_signed_egress_total_reaches_the_graph_with_a_heuristic_link(self):
        if not shutil.which("node"):
            self.skipTest("needs node to run the page's graph")
        run = self.client.run(agent="egress-test")
        run.decide("c1", "Bash", {"command": "curl https://api.example.com"})
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        run.complete("c1")
        self.service.call(SENSOR, "observe_effect", {
            "request_id": os.urandom(8).hex(), "instance": "egress-test", "effects": [{
                "run_id": run.run_id, "run_token": run.run_token, "kind": "net", "host": "api.example.com",
                "port": 443, "bytes_out": 128, "bytes_in": 256, "connections": 1, "first_ts": ts, "last_ts": ts}]})
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        feed = store_feed(self, {"data_dir": self.d})
        [report] = self.report(feed, run.run_id)
        self.assertEqual(report["review"]["verdict"], "verified")
        rows = self.rows(feed, run.run_id)
        pre = next(r for r in rows if r["event"] == "PreToolUse")
        post = next(r for r in rows if r["event"] == "PostToolUse")
        effect = next(r for r in rows if r.get("v2", {}).get("effect", {}).get("kind") == "net")
        out = json.loads(page_js(["reset", "sessionOf", "agentOf", "tuid", "FIELD", "FILE_TOOLS",
                                  "subject", "rel", "used", "foldsOf", "FOLDS", "callKey", "actsOf", "latestAct", "couldRun", "ingest", "joinEgress", "whyRef", "netEffects", "effectHow", "dict",
                                  "esc", "plural", "ANSWER", "DECIDED", "decided", "signedNode", "edgeGrade", "GRADE",
                                  "reach", "GTYPE", "GRAPH_MAX", "pct", "graphView"], f"""
            let S; const V2 = true, STOPPED = "", pushTape = r => r, alert = () => {{}}; reset();
            const [pre, post, effect] = {json.dumps([pre, post, effect])};
            ingest(pre); ingest(effect); joinEgress();
            const pending = [...S.effects.values()][0].call;
            ingest(post); joinEgress();
            const WHY = {{ calls: {{ [pre.session_id + "|" + pre.v2.run_seq]: ["w1", "call"] }} }};
            const GV = {{ inferred: false, ruled: false, focus: null, fit: true }}, CSS = {{ escape: s => s }}, got = {{}};
            const el = {{ clientWidth: 900, clientHeight: 600, querySelector: () => null }}, $ = id => id === "gsvg" ? null : (got[id] ??= {{}});
            graphView(el, {{ run_id: "w1", agents: [{{ name: "egress-test" }}], nodes: [{{ id: "call", type: "action", agent: "egress-test", seq: 1, label: "Bash" }}], edges: [] }});
            process.stdout.write(JSON.stringify({{ pending, call: [...S.effects.values()][0].call, html: el.innerHTML }}));"""))
        self.assertIsNone(out["pending"])
        self.assertEqual(out["call"], jkey(run.run_id, "c1"))
        self.assertIn("api.example.com:443", out["html"])
        self.assertIn("time/run match: not proof of causation", out["html"])
        self.assertIn("stroke-dasharray:4 3", out["html"])
        self.assertIn("128 bytes out, 256 bytes in, 1 connection(s)", out["html"])

    def test_what_a_sensor_saw_shows_joined_to_its_call_and_what_no_call_explains_is_a_finding(self):
        """#309 TK-X206: each kernel sensor effect is an EFFECT row; once the run is final its analysis joins each to
        the call that explains it (the page's Happened column), and one no call explains is a FINDING."""
        def observe(*effects):
            self.service.call(SENSOR, "observe_effect", {"request_id": os.urandom(8).hex(), "instance": "i",
                                                         "sensor": "tetragon", "callers": [f"uid:{os.getuid()}"],
                                                         "effects": list(effects)})

        def at(dt=0.0):
            t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=dt)
            return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        me = f"uid:{os.getuid()}"
        observe()   # the import's heartbeat: it covers the runs registered from now on
        run = self.client.run(agent="claude-code")
        stray = {"caller": me, "kind": "exec", "ts": at(30), "pid": 9, "binary": "/usr/bin/curl", "exec_id": "c"}
        run.decide("c1", "Bash", {"command": "git status"})
        observe({"caller": me, "kind": "exec", "ts": at(), "pid": 10, "binary": "/bin/bash", "exec_id": "b",
                 "parent_exec_id": "harness"},
                {"caller": me, "kind": "exec", "ts": at(), "pid": 11, "binary": "/usr/bin/git", "exec_id": "g",
                 "parent_exec_id": "b"}, stray)
        run.complete("c1")
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        feed = store_feed(self, {"data_dir": self.d}, analyze=lambda records: findings_v2.analyze(records, None))
        [rep] = self.report(feed, run.run_id)
        self.assertEqual(rep["title"], f"RUN {run.run_id} · Integrity VERIFIED · Assurance dev")
        rows = self.rows(feed, run.run_id)
        effects = {r["v2"]["run_seq"]: r for r in rows if r.get("tape") == "EFFECT"}
        self.assertEqual(sorted(r["title"] for r in effects.values()),
                         ["EFFECT · exec /bin/bash", "EFFECT · exec /usr/bin/curl", "EFFECT · exec /usr/bin/git"])
        def findings():   # appended after the run's report: the analysis reads the run's content
            return [r for r in self.rows(feed, run.run_id) if r.get("title", "").startswith("FINDINGS · ")]
        self.assertTrue(wait_for(findings, 15))
        joined = findings()[0]["v2"]["effects"]
        self.assertEqual({effects[s]["v2"]["effect"]["target"]: (j["call"], j["status"]) for s, j in joined.items()},
                         {"/bin/bash": ("c1", "explained"), "/usr/bin/git": ("c1", "explained"),
                          "/usr/bin/curl": (None, "found")})
        [finding] = [r for r in self.rows(feed, run.run_id) if r.get("title", "").startswith("FINDING TK-X206")]
        self.assertIn("/usr/bin/curl start", finding["text"])

    def test_dev_run_is_listed_with_its_counts_and_verified_while_the_signer_holds_the_lock(self):
        run_id = self.finished_run()
        with self.assertRaises(OSError):
            FileStorage(os.path.join(self.d, "store"))   # the signer still holds the store
        feed = store_feed(self, {"data_dir": self.d})
        [rep] = self.report(feed, run_id)
        self.assertEqual(rep["title"], f"RUN {run_id} · Integrity VERIFIED · Assurance dev")
        self.assertIn("tenant default · agent e2e · final · decisions allow 1, ask 1, deny 1 · approvals 1 · gaps 0",
                      rep["text"])
        self.assertIn("in dev mode it runs as you, as the signer does", rep["text"])
        self.assertIn(view.OPERATOR_SIDE, rep["text"])
        self.assertIn("Integrity: VERIFIED.\nAssurance: dev;", rep["text"])   # verify.v2's own report
        rows = self.rows(feed, run_id)
        self.assertEqual([r["tool_name"] for r in rows if r["event"] == "PreToolUse"], ["Bash", "rm", "pay"])
        self.assertEqual((rows[0]["event"], rows[-1]["title"]), ("SessionStart", rep["title"]))
        self.assertEqual(feed.verify()[1], [])
        # the page's run list and review, the denied call's rule, the hold's rows, and the signer's records as its own
        self.assertEqual({k: rep["review"][k] for k in ("verdict", "agent", "state", "decisions")},
                         {"verdict": "verified", "agent": "e2e", "state": "final",
                          "decisions": {"allow": 1, "deny": 1, "ask": 1}})
        self.assertEqual([(a["decision"], a["self_approved"]) for a in rep["review"]["approvals"]], [("approve", True)])
        self.assertEqual(rep["review"]["anchoring"], "NOT ANCHORED: no independent witness or anchor cosigned the log, so "
                                                     "whoever holds the signing key could rewrite it unseen "
                                                     f"({wiki_url('docs/witnesses.md')}).")   # the run review's line
        self.assertEqual({r["agent"] for r in rows}, {"e2e"})
        self.assertEqual(next(r["target"] for r in rows if r.get("tool_name") == "rm"), "T-DENY")
        self.assertEqual([(r["tape"], r["v2"]["approval"]) for r in rows if r.get("v2", {}).get("approval")],
                         [("HOLD", "requested"), ("APPROVE", "approve"), ("APPROVE", "consumed")])
        self.assertTrue(wait_for(lambda: any(r.get("signer") for r in feed.records), 15))
        with feed.lock:
            self.assertEqual({(r["agent"], r["session_id"]) for r in feed.records if r.get("signer")},
                             {("signer", view.SIGNER_RUN[1])})

    def test_a_run_no_checkpoint_covers_yet_is_listed_as_pending(self):
        fake = mock.Mock(runs={("default", "r9"): {"seqs": [0]}}, **UNCHANGED)
        fake.checkpoint_latest.return_value = None
        fake.iter_run.side_effect = lambda *key: iter([v2rec(0, "run.registered", {"agent": {"name": "late"}}, "r9")])
        with mock.patch.object(view, "reader", return_value=fake):
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: feed.records, 5))
            r = feed.records[0]
        self.assertEqual((r["event"], r["session_id"], r["tenant"], r["review"]),
                         ("tk_run", "r9", "default",
                          {"verdict": "pending", "agent": "late", "label": view.OPERATOR_SIDE}))

    def test_the_viewers_own_rows_carry_no_record_and_a_findings_run_is_not_analysed_again(self):
        """A verifier report and a finding of the viewer's analysis showed as SIGNED with a made-up seq and the run's
        last record hash; a findings run was analysed again ("0 of 0 actions"); a run whose checks could not run said
        "no problems found"."""
        recs = {"r1": [v2rec(0, "run.registered", {"agent": {"name": "a"}}, "r1"), v2rec(1, "run.final", {}, "r1")],
                "f1": [v2rec(2, "run.registered", {"agent": {"name": "tracekit-analyze"}, "analyzes": "r1"}, "f1"),
                       v2rec(3, "run.final", {}, "f1")]}
        fake = mock.Mock(runs={("default", k): {"seqs": [r["event"]["seq"] for r in v]} for k, v in recs.items()},
                         **UNCHANGED)
        fake.checkpoint_latest.return_value = None
        fake.iter_run.side_effect = lambda tenant, rid: iter(recs[rid])
        analysed = []

        def analyze(records):
            analysed.append(records[0]["event"]["run_id"])
            return {"findings": [], "shown": {"details": []},
                    "summary": "Findings for run r1: no problems found · reasoning readable before 0 of 1 actions (0%)",
                    "coverage": {"verdict": {"reasoning": {"full": 0, "summary": 0, "withheld": 0, "none": 1},
                                             "checks": {"TK-X201": {"checked": 0, "found": 0, "not_checkable": [
                                                 {"reason": "no_response", "n": 1}]}}}}}
        def verified(reader, tenant, rid, *a, **k):   # the run's records as the check read them
            return mock.Mock(integrity="VERIFIED", assurance="dev"), 0, "Integrity: VERIFIED.", recs[rid]
        with mock.patch.object(view, "reader", return_value=fake), mock.patch.object(view, "check",
                                                                                      side_effect=verified):
            feed = store_feed(self, {"data_dir": self.d}, analyze=analyze)
            for rid in recs:
                feed._verify(fake, "note", ("default", rid), 2)
        with feed.lock:
            own = [r for r in feed.records if r.get("tape") in ("VERIFY", "FINDING")]
            reviews = {r["session_id"]: r["review"] for r in feed.records if r.get("review")}   # each run's latest
        self.assertEqual(analysed, ["r1"])
        self.assertEqual(reviews["f1"]["analyzes"], "r1")
        # a final run's verdict shows before its analysis, which reads its content (80 s for a 25k-call run)
        self.assertEqual([(r["session_id"], r["tape"]) for r in own], [("r1", "VERIFY"), ("r1", "FINDING"),
                                                                       ("f1", "VERIFY")])
        self.assertEqual({(r["hash"], r["tk_seq"], r["analysis"]) for r in own}, {(None, None, True)})
        self.assertEqual(reviews["r1"]["findings"]["line"], "nothing found in what could be checked · reasoning "
                                                            "readable before 0 of 1 actions (0%)")
        self.assertEqual(reviews["r1"]["findings"]["not_checkable"], [
            {"rule": "TK-X201", "title": findings_v2.TITLES["TK-X201"], "code": "no_response", "n": 1,
             "text": findings_v2.REASONS["no_response"][0]}])
        # the review's plain reasoning line reads the counts (#1206)
        self.assertEqual({k: reviews["r1"]["findings"]["reasoning"][k] for k in ("actions", "readable")},
                         {"actions": 1, "readable": 0})

    def test_a_run_still_being_written_shows_up_to_each_checkpoint(self):
        """A large run reached the page only once it stopped (~50 s late): a run whose records kept arriving was never
        fully covered by a checkpoint, so it was never verified. It is shown up to each checkpoint now; the verifier's
        report is a row when the run first shows and when it is final, its review updated in between."""
        recs = [v2rec(0, "run.registered", {"agent": {"name": "bulk"}}, "r1")] + [
            v2rec(i, "policy.decision", {"tool_use_id": f"c{i}", "tool": "Bash", "decision": "allow"}, "r1")
            for i in range(1, 5)] + [v2rec(5, "run.final", {}, "r1")]
        fake = mock.Mock(runs={("default", "r1"): {"seqs": list(range(6))}}, tree=mock.Mock(size=6), **UNCHANGED)
        fake.iter_run.side_effect = lambda tenant, rid: iter(recs)
        def verified(reader, tenant, rid, note, *a, **k):   # what the note covers, as the check read it
            return mock.Mock(integrity="VERIFIED", assurance="dev"), 0, f"Integrity: VERIFIED to {note}.", recs[:int(note[-1])]

        def rows():
            with feed.lock:
                return [(r["event"], r.get("tape")) for r in feed.records if r["session_id"] == "r1"]
        with mock.patch.object(view, "reader", return_value=fake), \
                mock.patch.object(view, "check", side_effect=verified) as check, \
                mock.patch.object(view.checkpoint, "open_note"), \
                mock.patch.object(view, "BACKOFF", 0):   # each refresh() checks the grown run (BACKOFF: its own test)
            fake.checkpoint_latest.return_value = (3, "note at 3")   # each note checks, as `verified` says
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: rows(), 5))
            self.assertEqual(rows(), [("SessionStart", None), ("PreToolUse", None), ("PreToolUse", None),
                                      ("tk_alert", "VERIFY")])
            fake.checkpoint_latest.return_value = (5, "note at 5")
            feed.refresh()
            self.assertEqual(rows()[4:], [("PreToolUse", None), ("PreToolUse", None), ("tk_run", None)])
            fake.checkpoint_latest.return_value = (6, "note at 6")
            feed.refresh()
            self.assertEqual(rows()[7:], [("SessionEnd", None), ("tk_alert", "VERIFY")])
        self.assertEqual([c.args[3] for c in check.call_args_list], ["note at 3", "note at 5", "note at 6"])
        with feed.lock:
            self.assertEqual([r["review"]["records"] for r in feed.records if r.get("review")], [3, 5, 6])
            # the review's report is the one of its own checkpoint: EVIDENCE's header names that head
            self.assertEqual([r["text"].rsplit("\n", 1)[-1] for r in feed.records if r.get("review")],
                             ["Integrity: VERIFIED to note at 3.", "Integrity: VERIFIED to note at 5.",
                              "Integrity: VERIFIED to note at 6."])

    def test_a_tenants_signer_run_is_the_signer_never_an_agent_run(self):
        signer = ("acme", view.SIGNER_RUN[1])   # content.accessed and content.erased go in each tenant's own
        fake = mock.Mock(runs={signer: {"seqs": [0]}, ("default", "r9"): {"seqs": [1]}}, **UNCHANGED)
        fake.checkpoint_latest.return_value = None
        fake.iter_run.side_effect = lambda *key: iter([v2rec(0, "run.registered", {"agent": {"name": "late"}}, key[1])])
        with mock.patch.object(view, "reader", return_value=fake):
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: feed.records, 5))
        with feed.lock:
            self.assertEqual([r["session_id"] for r in feed.records], ["r9"])   # not listed as a pending agent run
        with mock.patch.object(view, "check", return_value=(mock.Mock(integrity="FAILED", assurance="none"), 1, "t", [])):
            feed._verify(fake, "note", signer, 1)
        with feed.lock:
            self.assertEqual((feed.records[-1]["signer"], feed.records[-1]["agent"]), (True, "signer"))

    def test_last_skips_each_tenants_signer_run(self):
        runs = {("default", "r1"): {"seqs": [1]}, ("acme", view.SIGNER_RUN[1]): {"seqs": [5]}}
        fake = mock.Mock(runs=runs)
        fake.iter_run.side_effect = lambda *key: iter([v2rec(0, "run.registered", {"agent": {"name": "a"}}, key[1]),
                                                       v2rec(1, "run.final" if key[1] == "r1" else "content.accessed",
                                                             {}, key[1])])
        exported, err = [], io.StringIO()
        with mock.patch.object(svc, "reader", return_value=fake), \
                mock.patch.object(svc, "signer_config", return_value={"data_dir": self.d}), \
                mock.patch.object(cli, "_export_v2", side_effect=lambda ns, show: exported.append(ns.run) or 1), \
                contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["last"]), 1)
        self.assertEqual((exported, err.getvalue()), (["r1"], ""))

    def test_last_before_any_dev_signer_makes_nothing(self):
        """#515: `tracekit last` made the dev signer's data dir, which the plugin's hook reads as "Tracekit is set up";
        it says there are no runs yet and makes nothing."""
        nope = os.path.join(self.d, "nope")
        with mock.patch("tracekit.sdk.autospawn.data_dir", return_value=nope), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["last"]), 1)
        self.assertTrue(err.getvalue().startswith(f"tracekit last: no runs in the dev signer's store "
                                                  f"({os.path.join(nope, 'store')}) yet. "), err.getvalue())
        self.assertFalse(os.path.exists(nope))
        # a new user who had added instrument() was told to add it: it records only the frameworks it lists
        self.assertIn("`tracekit.instrument()` records only the frameworks it lists", err.getvalue())
        self.assertIn(f"as {wiki_url('docs/quickstarts/custom.md')} shows", err.getvalue())

    def test_last_says_it_waits_for_a_run_that_just_closed(self):
        """`tracekit last` waited up to LAST_WAIT_S for a closing run in silence; it says so, once."""
        closing = [v2rec(0, "run.registered", {"agent": {"name": "a"}}, "r1"), v2rec(1, "run.closing", {}, "r1")]
        fake = mock.Mock(runs={("default", "r1"): {"seqs": [1]}})
        fake.iter_run.side_effect = lambda *key: iter(closing)
        with mock.patch.object(svc, "reader", return_value=fake), \
                mock.patch.object(svc, "signer_config", return_value={"data_dir": self.d}), \
                mock.patch.object(cli, "LAST_WAIT_S", 0.6), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["last"]), 1)
        self.assertEqual(err.getvalue().count("tracekit last: run r1 (a) just closed; waiting up to 0.6 s while the "
                                              "signer finalises it\n"), 1)

    def test_last_waits_for_a_closed_run_that_late_records_follow(self):
        """1.7.0 QA: right after a Claude Code session ended, `tracekit last` showed the run before it, 3 of 3. It
        waited only while a run's newest record was run.closing, and the tailer's model events come after close_run:
        a run is waited for while it is closed and not final yet."""
        older = [v2rec(0, "run.registered", {"agent": {"name": "a"}}, "r0"), v2rec(1, "run.final", {}, "r0")]
        newer = [v2rec(2, "run.registered", {"agent": {"name": "claude-code"}}, "r1"), v2rec(3, "run.closing", {}, "r1"),
                 v2rec(4, "model.exchange", {}, "r1")]
        reads = []

        def read(cfg):   # the signer finalises the newer run by the third read
            reads.append(1)
            done = newer + [v2rec(5, "run.final", {}, "r1")] * (len(reads) > 2)
            runs = {("default", "r0"): {"seqs": [0, 1]}, ("default", "r1"): {"seqs": [r["event"]["seq"] for r in done]}}
            return mock.Mock(runs=runs, iter_run=lambda *key: iter(done if key[1] == "r1" else older))
        exported, start = [], time.monotonic()
        with mock.patch.object(svc, "reader", side_effect=read), \
                mock.patch.object(svc, "signer_config", return_value={"data_dir": self.d}), \
                mock.patch.object(cli, "_export_v2", side_effect=lambda ns, show: exported.append(ns) or 1), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["last"]), 1)
        self.assertEqual([ns.run for ns in exported], ["r1"], err.getvalue())
        # #1228's review: the export waits by last's own deadline, not 15 s more (30 s in all for `last --open`)
        self.assertTrue(start < exported[0].deadline - cli.LAST_WAIT_S < time.monotonic())
        self.assertIn("tracekit last: run r1 (claude-code) just closed; waiting up to", err.getvalue())

    @pytest.mark.unverified_bundles
    def test_tampered_record_shows_only_the_failure(self):
        run_id = self.finished_run()
        self.service.close()
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            data = f.read()
        self.assertEqual(data.count('"tool":"Bash"'), 1)
        with open(path, "w", encoding="utf-8") as f:
            f.write(data.replace('"tool":"Bash"', '"tool":"Bosh"'))
        feed = store_feed(self, {"data_dir": self.d})
        [rep] = self.report(feed, run_id)
        self.assertEqual(rep["title"], f"RUN {run_id} · Integrity FAILED")
        self.assertIn(view.OPERATOR_SIDE, rep["text"])
        self.assertEqual(self.rows(feed, run_id), [rep])   # none of its events
        self.assertEqual(feed.verify()[1], [f"run {run_id} of tenant default: FAILED"])

    def test_a_growing_run_is_read_and_checked_from_where_it_was(self):
        """tracekit view opened the store again at each change (2.5 s and 1.2 GB for 400k records, each second an agent
        wrote) and exported and checked a growing run whole at each checkpoint: a core pinned at 100% for as long as
        it ran. The store is read once, then only what is appended to it, and a run that grew has only the records it
        added checked one by one (the checks of the run as a whole run again, over all of them)."""
        run = self.client.run(agent="grow")
        run.decide("c1", "Bash", {"command": "ls"})
        # a decision doesn't nudge a checkpoint, and the feed reads a growing run up to the newest one: nudge it, not
        # wait for the signer's every-CHECKPOINT_S note
        self.client.call("checkpoint_nudge", {})
        storage, key = self.service.log.storage, ("default", run.run_id)
        covered = lambda: (storage.checkpoint_latest() or (0,))[0] == storage.tree.size  # noqa: E731
        self.assertTrue(wait_for(covered, 20))
        opened, real = [], view.reader
        with mock.patch.object(view, "reader", side_effect=lambda cfg, **kw: opened.append(cfg) or real(cfg, **kw)):
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: (feed.runs.get(key) or {}).get("count") == 2, 15))
            with mock.patch.object(view.v2, "verify_record", wraps=view.v2.verify_record) as checked:
                run.decide("c2", "Bash", {"command": "pwd"})
                self.client.call("checkpoint_nudge", {})
                self.assertTrue(wait_for(covered, 20))
                self.assertTrue(wait_for(lambda: feed.runs[key]["count"] == 3, 15))
        self.assertEqual(len(opened), 1)
        self.assertEqual([c.args[0]["event"]["run_seq"] for c in checked.call_args_list
                          if c.args[0]["event"]["run_id"] == run.run_id], [2])
        self.assertEqual([r["v2"]["run_seq"] for r in self.rows(feed, run.run_id) if "v2" in r], [0, 1, 2])

    @pytest.mark.unverified_bundles
    def edit_decision(self, run_id, mtime=False):
        """Change a letter of run `run_id`'s first decision in the store, in place (the same length); with `mtime`,
        set the file's modification time back after."""
        path = os.path.join(self.d, "store", "records.jsonl")
        st = os.stat(path)
        with open(path, "r+b") as f:
            data = f.read()
            at = next(m.start() for m in re.finditer(rb'"type":"policy.decision"', data)
                      if run_id.encode() in data[data.rfind(b"\n", 0, m.start()) + 1:data.index(b"\n", m.start())])
            at = data.index(b'"decision":"', at) + len(b'"decision":"')
            f.seek(at)
            f.write(b"X")
        if mtime:
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        return path

    def failed(self, feed, run_id):
        return f"run {run_id} of tenant default: FAILED" in feed.verify()[1]

    @pytest.mark.unverified_bundles
    def test_an_edit_of_records_read_before_is_caught_at_the_next_change_or_when_the_store_is_hashed_again(self):
        """The viewer reads only what is appended to a store: an edit of a record it read before would never be read
        again. The piece the reader's last update began in is hashed again at each change, so an edit there shows at
        the store's next change, appended records or a partial line; every piece is hashed again every EDIT_S (an edit
        with no change the viewer sees, its modification time set back, shows then); and each edited run is checked
        again."""
        patcher = mock.patch.object(view, "EDIT_S", 3600)   # a slow machine never reaches the quiet phase after 60 s
        patcher.start()
        self.addCleanup(patcher.stop)
        feed = store_feed(self, {"data_dir": self.d})
        first = self.finished_run()
        self.assertTrue(wait_for(lambda: feed.runs.get(("default", first), {}).get("count"), 15))
        self.edit_decision(first)
        self.finished_run()   # appended: the store grew
        self.assertTrue(wait_for(lambda: self.failed(feed, first), 10))
        run = self.client.run(agent="grow")   # an earlier record of a run edited while it grows
        run.decide("c1", "Bash", {"command": "ls"})
        self.client.call("checkpoint_nudge", {})   # the feed reads a growing run up to the newest checkpoint
        self.assertTrue(wait_for(lambda: (feed.runs.get(("default", run.run_id)) or {}).get("count"), 15))
        self.edit_decision(run.run_id)
        run.decide("c2", "Bash", {"command": "pwd"})
        self.client.call("checkpoint_nudge", {})
        self.assertTrue(wait_for(lambda: self.failed(feed, run.run_id), 10))
        quiet = self.finished_run()   # an edit no change shows: when the store is hashed again
        self.assertTrue(wait_for(lambda: feed.runs.get(("default", quiet), {}).get("count"), 15))
        path = self.edit_decision(quiet, mtime=True)
        self.assertFalse(wait_for(lambda: self.failed(feed, quiet), 2))
        feed.edit_due = feed.due = 0   # EDIT_S later
        self.assertTrue(wait_for(lambda: self.failed(feed, quiet), 10))
        last = self.finished_run()   # and with a partial line after it (one byte: the writer mid-append)
        self.assertTrue(wait_for(lambda: feed.runs.get(("default", last), {}).get("count"), 15))
        self.service.close()
        self.edit_decision(last)
        with open(path, "ab") as f:
            f.write(b"{")
        self.assertTrue(wait_for(lambda: self.failed(feed, last), 10))

    @pytest.mark.unverified_bundles
    def test_an_old_piece_edited_as_a_new_one_is_caught_never_taken_as_what_the_store_holds(self):
        """An edit of the newest piece read the store again, and the reader read anew took every other piece as it was
        then: run W, edited at the same time in an old piece, stayed VERIFIED for good (a fresh check failed it). A
        reader read anew is compared with the one before, piece by piece as it reads, and the runs in each piece that
        differs are checked again; so are those changed while it reads (the next hashing finds them)."""
        with mock.patch.object(file_storage, "PIECE", 4096):
            w = self.finished_run()
            filler = self.client.run(agent="filler")
            for c in range(30):
                filler.decide(f"c{c}", "Bash", {"command": f"echo {c}"})
            live = self.client.run(agent="live")
            live.decide("l0", "Read", {"path": "a"})
            storage = self.service.log.storage
            self.assertTrue(wait_for(lambda: (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: all((feed.runs.get(("default", r)) or {}).get("count")
                                                 for r in (w, filler.run_id, live.run_id)), 20))
            path = self.edit_decision(w)   # W: an old piece
            with open(path, "rb") as f:
                data = f.read()
            tail = data.rindex(b"\n", 0, len(data) - 1) + 1   # the last line: in the newest piece
            at = data.rindex(b"\n", 0, tail - 1) + 1   # the line before it
            self.assertLess(data.index(w.encode()), at // 4096 * 4096)
            self.assertNotIn(b'"type":"signer.epoch"', data[at:tail])
            i = at + data.index(b'"sig":"', at) - at + 8   # one letter of its signature
            with open(path, "r+b") as f:
                f.seek(i)
                f.write(b"A" if data[i:i + 1] != b"A" else b"B")
            live.decide("l1", "Read", {"path": "b"})   # the store grows: no hashing of every piece
            self.assertTrue(wait_for(lambda: self.failed(feed, w), 15), feed.verify())

    @pytest.mark.unverified_bundles
    def test_an_edit_put_back_only_while_its_run_is_checked_fails_the_run(self):
        """The reader hashed records.jsonl as it read it, and a check read the run's records again by path: the honest
        bytes put back only while the check read them verified the run, the edit put back after it matched the hashes
        every later hashing compared with, and the run stayed VERIFIED in that viewer for good (a fresh viewer, and
        1.5.0's at its next re-check, showed FAILED). A record a check reads that is not what the reader hashed is an
        edit: the store is read anew and the run checked again."""
        x = self.finished_run()
        self.service.close()
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, "rb") as f:
            honest = f.read()
        self.edit_decision(x, mtime=True)   # the store holds the edit when the viewer reads it
        with open(path, "rb") as f:
            edited = f.read()
        st, real, flips = os.stat(path), view.check, []

        def put(data):
            with open(path, "r+b") as f:
                f.write(data)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))

        def check(r, t, rid, *a, **k):
            if rid != x or flips:
                return real(r, t, rid, *a, **k)
            flips.append(rid)
            put(honest)   # only while the run's first check reads it
            try:
                return real(r, t, rid, *a, **k)
            finally:
                put(edited)
        with mock.patch.object(view, "check", side_effect=check):
            feed = store_feed(self, {"data_dir": self.d})
            self.assertTrue(wait_for(lambda: self.failed(feed, x), 15), feed.verify())
        self.assertEqual(flips, [x])

    @pytest.mark.unverified_bundles
    def test_a_checkpoint_note_edited_in_place_fails_runs_that_stopped_growing(self):
        """A run was checked again only when it grew or its records' bytes changed: one letter of the checkpoint note's
        signature changed (the same size) never failed a run that had stopped growing, while a fresh viewer failed it.
        A note that changes is checked as each run's check reads it; a witness's cosignature merged in checks as
        before, and no run is checked again for it."""
        x = self.finished_run()
        self.service.close()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, x)
        self.assertTrue(wait_for(lambda: any(k[1] == view.SIGNER_RUN[1] and s.get("count")
                                             for k, s in list(feed.runs.items())), 15))   # every run checked once
        path = os.path.join(self.d, "store", NOTE)
        with open(path, encoding="utf-8") as f:
            note = f.read()
        checks, real = [], view.check
        with mock.patch.object(view, "check", side_effect=lambda r, t, rid, *a, **k: checks.append(rid)
                               or real(r, t, rid, *a, **k)):
            cosigned = note + checkpoint.cosign(note.partition("\n\n")[0] + "\n", "witness.example.org/w1", b"w" * 32,
                                                1700000000)
            with open(path, "w", encoding="utf-8") as f:
                f.write(cosigned)
            self.assertTrue(wait_for(lambda: feed.signed == cosigned, 10))
            self.assertEqual((checks, self.failed(feed, x)), ([], False))
            i = cosigned.index("\n\n") + 2 + cosigned[cosigned.index("\n\n") + 2:].index(" ") + 20   # its signature
            with open(path, "w", encoding="utf-8") as f:
                f.write(cosigned[:i] + ("A" if cosigned[i] != "A" else "B") + cosigned[i + 1:])
            self.assertTrue(wait_for(lambda: self.failed(feed, x), 15), feed.verify())

    @pytest.mark.unverified_bundles
    def test_a_run_that_fails_when_its_rows_are_read_reads_failed_in_the_run_list(self):
        """/api/rows checks a run from the store as it is: a FAILED there answered 404 while the run list kept the
        run VERIFIED. The run reads re-checking at once and the watcher checks it again."""
        x = self.finished_run()
        self.service.close()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, x)
        self.edit_decision(x, mtime=True)   # nothing the watcher sees before it hashes the store again (EDIT_S)
        self.assertIsNone(feed.rows(observe.ALL, "default", x))
        with feed.lock:   # re-checking (pending), or already checked again
            self.assertNotEqual(feed.latest[("default", x)]["review"]["verdict"], "verified")
        self.assertTrue(wait_for(lambda: self.failed(feed, x), 15), feed.verify())

    @pytest.mark.unverified_bundles
    def test_a_run_waiting_its_turn_to_be_checked_again_is_not_answered_from_before_the_change(self):
        """A run waits its turn for its re-check after a store change (PACE): /api/rows kept answering its rows from
        before the change meanwhile. It is checked for the request as the store is now."""
        x = self.finished_run()
        self.service.close()
        with mock.patch.object(view.StoreFeed, "_watch", lambda feed: None):   # the test refreshes it
            feed = store_feed(self, {"data_dir": self.d})
        feed.refresh()   # x first: the newest
        self.assertIsNotNone(feed.rows(observe.ALL, "default", x))
        self.edit_decision(x)
        feed._again({("default", x)})   # as _open does once it finds the change; its re-check waits its turn
        self.assertIsNone(feed.rows(observe.ALL, "default", x))

    @pytest.mark.unverified_bundles
    def test_an_edit_before_the_last_piece_read_is_caught_when_the_store_is_hashed_again(self):
        """An edit before the piece the last update began in, as records are appended, shows within EDIT_S, when every
        piece is hashed again, and only the runs with records in an edited piece are checked again."""
        with mock.patch.object(file_storage, "PIECE", 256):
            run_id = self.finished_run()
            feed = store_feed(self, {"data_dir": self.d})
            self.report(feed, run_id)
            other = self.finished_run()
            self.assertTrue(wait_for(lambda: feed.runs.get(("default", other), {}).get("count"), 15))
            checked = []
            real = view.check
            with mock.patch.object(view, "check", side_effect=lambda r, t, rid, *a, **k: checked.append(rid)
                                   or real(r, t, rid, *a, **k)):
                self.edit_decision(run_id)
                self.finished_run()   # appended after the edit: the store grew
                self.assertFalse(wait_for(lambda: self.failed(feed, run_id), 2))   # not hashed again yet
                feed.edit_due = feed.due = 0   # EDIT_S later
                self.assertTrue(wait_for(lambda: self.failed(feed, run_id), 15))
            self.assertNotIn(other, checked)   # its bytes are as they were: not checked again

    @pytest.mark.unverified_bundles
    def test_an_edit_of_a_run_already_shown_takes_its_records_back_at_its_next_check(self):
        """A run was checked only when it grew: an edit of records the page already showed stayed VERIFIED until the
        viewer restarted."""
        run_id = self.finished_run()
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run_id)
        self.service.close()
        path = os.path.join(self.d, "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            data = f.read()
        with mock.patch.object(view, "RECHECK_S", 0):
            with open(path, "w", encoding="utf-8") as f:
                f.write(data.replace('"tool":"Bash"', '"tool":"Bosh"'))
            self.assertTrue(wait_for(lambda: feed.verify()[1] == [f"run {run_id} of tenant default: FAILED"], 15))
        with feed.lock:
            self.assertEqual([r for r in feed.records if r.get("session_id") == run_id and not r.get("analysis")], [])

    def serve(self, feed, token="t0k", tls=None):
        srv = view.server(feed, "127.0.0.1", 0, token, tls)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def session(self, port, timeout=5):
        """(connection, headers) of a browser that exchanged the printed token for its session cookie."""
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request("GET", "/")
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 401)   # no anonymous access, even on loopback
        c.request("GET", "/?token=t0k")
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 303)
        return c, {"Cookie": r.getheader("Set-Cookie").split(";")[0]}

    def test_ctrl_c_leaves_the_graph_dir_to_a_process_of_its_own(self):
        """Ctrl-C gave the terminal back 17 s and more later on a large store: on its way out the viewer removed its
        graph dir (tens of thousands of files) and waited for the why watcher. A process of its own removes the dir
        once the viewer is gone, and the watcher ends with the process."""
        registered, stops = [], []
        srv = mock.Mock(server_address=("127.0.0.1", 1))
        srv.serve_forever.side_effect = KeyboardInterrupt
        with mock.patch.object(view.atexit, "register", side_effect=lambda f, *a: registered.append((f, a))), \
                mock.patch.object(view, "server", return_value=srv), mock.patch.object(view.signal, "signal"), \
                mock.patch.object(view.StoreFeed, "_watch", lambda feed: None), \
                mock.patch.object(view.StoreFeed, "_mirrors", lambda feed: None), \
                mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.Store, "stop", side_effect=lambda **k: stops.append(k)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(view.main(["--data-dir", self.d]), 0)
        for f, a in registered:   # what the viewer would remove on its way out
            self.addCleanup(shutil.rmtree, a[0], True)
        [why] = [a[0] for f, a in registered if f is view.remove_later]
        self.assertTrue(os.path.basename(why).startswith("tk-view-why-"))
        self.assertNotIn(why, [a[0] for f, a in registered if f is shutil.rmtree])
        self.assertEqual(stops, [{"wait": 0}])
        with open(os.path.join(why, "blob"), "w") as f:
            f.write("x")
        t = time.monotonic()
        view.remove_later(why)
        self.assertLess(time.monotonic() - t, 2)
        self.assertTrue(wait_for(lambda: not os.path.exists(why), 15))

    def test_approval_prints_the_link_that_opens_the_held_call(self):
        """#587: nothing linked a held call to the viewer: `--approval ID` ends the printed link with #approval=ID,
        which the page follows; anything else than an approval id is refused, not put in the link."""
        aid = "apr-" + "0" * 32
        before = {t.ident for t in threading.enumerate()}
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.signal, "signal"), mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            os.environ.pop("TRACEKIT_VIEW_TOKEN", None)
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            self.assertEqual(view.main(["--data-dir", self.d, "--approval", aid]), 0)
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])
        self.assertIn(f"http://127.0.0.1:7778/?token={server.call_args[0][3]}#approval={aid} ", out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(view.main(["--data-dir", self.d, "--approval", aid + "&x=<b>"]), 2)
        self.assertIn("--approval takes an approval id", err.getvalue())

    def test_run_prints_the_link_that_opens_the_run(self):
        """#1380: a run opened only through a #run=ID link a person had to put together: `--run ID` ends the printed
        link with #run=ID, which the page follows; anything else than a run id the signer takes (rpc_schema.ID) is
        refused, not put in the link, and --run and --approval don't go together."""
        run_id = "ci:build-42.step_1"
        before = {t.ident for t in threading.enumerate()}
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.signal, "signal"), mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            os.environ.pop("TRACEKIT_VIEW_TOKEN", None)
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            self.assertEqual(view.main(["--data-dir", self.d, "--run", run_id]), 0)
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])
        self.assertIn(f"http://127.0.0.1:7778/?token={server.call_args[0][3]}#run={run_id} ", out.getvalue())
        for bad in ("", run_id + "&x=<b>", "a b", "r\n", "r" * 129):
            with self.subTest(bad=bad), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(view.main(["--data-dir", self.d, "--run", bad]), 2)
                self.assertIn("--run takes a run id", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as e:
            view.main(["--data-dir", self.d, "--run", run_id, "--approval", "apr-" + "0" * 32])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("argument --approval: not allowed with argument --run", err.getvalue())

    def test_the_start_lines_are_plain_and_the_link_is_one_a_browser_opens(self):
        """A new user's walkthrough: the viewer's lines said "trust pins this store's own log.vkey: dev assurance",
        an any-address bind printed http://0.0.0.0:..., which a browser doesn't open, --host and --port had no help, and
        --approval's help said it prints a link where it starts the viewer and prints one."""
        before = {t.ident for t in threading.enumerate()}
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.signal, "signal"), mock.patch.dict(os.environ, {"TRACEKIT_VIEW_TOKEN": "t"}), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("0.0.0.0", 7778)
            self.assertEqual(view.main(["--data-dir", self.d, "--host", "0.0.0.0", "--insecure-http"]), 0)
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])
        first, second = out.getvalue().splitlines()[:2]
        self.assertEqual(first, "tracekit view on http://127.0.0.1:7778/  (open it in a browser; Ctrl-C stops the "
                                "viewer)")
        self.assertIn("read-only; each run is checked against the key this store names", second)
        self.assertNotIn("log.vkey", second)
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
            view.main(["--help"])
        help_text = " ".join(out.getvalue().split())
        for words in ("--host HOST the address to serve on", "--port PORT the port to serve on",
                      "--approval ID start the viewer and print a link that opens the call approval ID held"):
            self.assertIn(words, help_text)

    def test_the_tips_line_names_a_transcripts_folder_only_when_there_is_one(self):
        """With no Claude Code folder, `tracekit view --dev` printed "tips: Claude Code's transcripts in
        .../.claude/projects, read-only" for a folder that doesn't exist."""
        for folder, line in ((os.path.join(self.d, "no-claude"), "  tips: no Claude Code transcripts found\n"),
                             (self.d, f"  tips: Claude Code's transcripts in {self.d}, read-only\n")):
            with self.subTest(line=line), mock.patch.object(view, "server") as server, \
                    mock.patch.object(view, "dev_data_dir", return_value=self.d), \
                    mock.patch("tracekit.audit.default_root", return_value=folder), \
                    mock.patch("tracekit.audit.codex_root", return_value=os.path.join(self.d, "no-codex")), \
                    mock.patch.object(view.StoreFeed, "_watch", lambda feed: None), \
                    mock.patch.object(view.StoreFeed, "_mirrors", lambda feed: None), \
                    mock.patch.object(view.Store, "watch"), mock.patch.object(view.signal, "signal"), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                server.return_value.serve_forever.side_effect = KeyboardInterrupt
                server.return_value.server_address = ("127.0.0.1", 7778)
                self.assertEqual(view.main(["--dev"]), 0)
            self.assertIn(line, out.getvalue())
            self.assertEqual(out.getvalue().count("  tips: "), 1)

    def test_loopback_viewer_prints_a_token_url_and_needs_it(self):
        before = {t.ident for t in threading.enumerate()}
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.signal, "signal"), mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            os.environ.pop("TRACEKIT_VIEW_TOKEN", None)
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            self.assertEqual(view.main(["--data-dir", self.d]), 0)
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])
        token = server.call_args[0][3]
        self.assertGreaterEqual(len(token), 32)
        self.assertIn(f"http://127.0.0.1:7778/?token={token} ", out.getvalue())
        with mock.patch.object(view, "server") as server, mock.patch.object(view, "Runs") as runs, \
                mock.patch.object(view, "load_config", return_value={"view": {"logs": ["a.dsn", "b.dsn"]}}), \
                mock.patch.object(view.signal, "signal"), mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            os.environ.pop("TRACEKIT_VIEW_TOKEN", None)
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            runs.return_value.logs = ["a.dsn", "b.dsn"]
            self.assertEqual(view.main(["--config", "signer.yaml"]), 0)
        self.assertIn(f"http://127.0.0.1:7778/?token={server.call_args[0][3]}  (open it in a browser; Ctrl-C stops "
                      "the viewer)\n  reading 2 Postgres logs, read-only\n", out.getvalue())
        with self.assertRaises(ValueError):
            view.server(None, "127.0.0.1", 0, None)

    def test_the_viewers_own_imports_wake_its_why_watcher(self):
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch") as watch, \
                mock.patch.object(view.signal, "signal"), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            self.assertEqual(view.main(["--data-dir", self.d]), 0)
        feed, store = server.call_args[0][0], server.call_args[0][8]
        watch.assert_called_once_with(view.MIRROR_WATCH_S)
        store._wake.clear()   # main's stop() set it on the way out
        feed.on_run("default", "r1", None)   # an import goes: the watcher reads it at once
        self.assertTrue(store._wake.is_set())

    def test_why_logs_default_to_the_data_dir_when_present(self):
        before = {t.ident for t in threading.enumerate()}
        def why(*args):
            with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                    mock.patch.object(view.signal, "signal"), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()):
                server.return_value.serve_forever.side_effect = KeyboardInterrupt
                server.return_value.server_address = ("127.0.0.1", 7778)
                self.assertEqual(view.main(["--data-dir", self.d, *args]), 0)
            return server.call_args[0][8], out.getvalue()
        store, out = why()   # no why logs: the store's own runs, imported as they verify
        self.assertNotEqual(store.root, os.path.join(self.d, view.WHY_DIR))
        self.assertIn("graphs: each verified run", out)
        os.makedirs(os.path.join(self.d, view.WHY_DIR))
        store, out = why("--allow-program", "m:SYSTEM")
        self.assertEqual((store.root, store.allow), (os.path.join(self.d, view.WHY_DIR), {"m:SYSTEM"}))
        self.assertIn("replay m:SYSTEM", out)
        other = os.path.join(self.d, "elsewhere")
        store, out = why("--why", other)
        self.assertEqual(store.root, other)
        self.assertIn("start with --allow-program", out)
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])

    def test_a_block_is_one_alert_not_the_signed_record_and_the_why_import_of_it(self):
        """ALERTS read "6 high" for 3 blocked calls: each block was the signer's BLOCKED row and the why import's "was
        blocked by Tracekit policy" alert of the same call."""
        run_id = self.finished_run()
        why_dir = ts.tmpdir(self)
        feed = store_feed(self, {"data_dir": self.d}, on_run=functools.partial(view.mirror_run, why_dir))
        self.report(feed, run_id)
        why_id = os.path.basename(_target(why_dir, run_id, "default"))
        wait_for(lambda: os.listdir(why_dir) == [why_id], 15)   # renamed in, its .import-* staging folder gone
        store = Store(why_dir, out=feed)
        self.assertTrue([r for r in self.rows(feed, run_id) if r.get("v2", {}).get("decision") == "deny"])
        self.assertEqual([a["title"] for a in store.workspace()["alerts"] if "blocked" in a["title"]], [])
        with feed.lock:   # a deny the live view no longer holds is shown by the why alert alone
            feed.records[:] = [r for r in feed.records if r.get("v2", {}).get("decision") != "deny"]
        self.assertEqual([a["title"] for a in store.workspace()["alerts"] if "blocked" in a["title"]],
                         ["rm was blocked by Tracekit policy"])
        # the page reads a stopped call apart from what got through: the alert says it never ran
        self.assertEqual([a["blocked"] for a in store.workspace()["alerts"] if "blocked" in a["title"]], [True])

    def test_a_store_with_no_why_logs_still_gets_a_graph_of_each_run_with_its_decisions(self):
        run_id = self.finished_run()
        why_dir = ts.tmpdir(self)
        feed = store_feed(self, {"data_dir": self.d}, on_run=functools.partial(view.mirror_run, why_dir))
        self.report(feed, run_id)
        why_id = os.path.basename(_target(why_dir, run_id, "default"))
        wait_for(lambda: os.listdir(why_dir) == [why_id], 15)   # renamed in, its .import-* staging folder gone
        store = Store(why_dir, out=feed)
        d = store.detail(why_id)
        calls = {n["tool"]: n for n in d["nodes"] if n["type"] == "action"}
        self.assertEqual(calls["rm"]["policy"]["decision"], "deny")   # GRAPH and NODE mark it DENIED with its rule
        self.assertEqual(calls["rm"]["policy"]["rule_ids"], ["T-DENY"])
        self.assertEqual(calls["pay"]["policy"]["decision"], "ask")
        self.assertEqual(calls["pay"]["policy"]["approval"]["decision"], "approve")
        self.assertEqual(calls["Bash"]["policy"]["decision"], "allow")
        self.assertTrue(store.workspace()["calls"])   # each signed call joins its imported why event (the WHY tab)
        ids = [n["id"] for n in d["nodes"]]
        view.mirror_run(why_dir, "default", run_id, store_records(self.d, run_id)[run_id])   # a re-import replaces it
        self.assertEqual(sorted(os.listdir(why_dir)), [why_id])
        # the same event ids: a re-import neither re-announces its alerts nor drops the page's selection
        self.assertEqual([n["id"] for n in Store(why_dir).detail(why_id)["nodes"]], ids)
        with self.assertRaises(IngestError) as e:   # the mirror is the store's: nothing ingests into it
            Store(why_dir, ingest=False).ingest({"events": [{}]}, "t")
        self.assertEqual(e.exception.status, 404)
        view.mirror_run(why_dir, "default", run_id, None)   # it failed verification: no graph says LOG INTACT
        self.assertEqual(os.listdir(why_dir), [])

    def test_a_mirror_waits_for_a_reader_windows_lets_deny_its_rename(self):
        """On Windows a reader with a file of a run's folder open (the why server's scan) denies the folder's rename:
        the graph of a run that left the live view stayed for the server's life."""
        why_dir = ts.tmpdir(self)
        os.makedirs(_target(why_dir, "r", "default"))
        rename, denied = os.rename, []

        def held(src, dst):
            if not denied:
                denied.append(src)
                e = PermissionError(13, "Access is denied")
                e.winerror = 5
                raise e
            rename(src, dst)
        with mock.patch.object(view.os, "rename", held):
            view.mirror_run(why_dir, "default", "r", None)
        self.assertEqual((os.listdir(why_dir), len(denied)), ([], 1))

    def test_mirror_folders_are_unique_per_tenant_and_run_id(self):
        names = {os.path.basename(_target("/w", rid, tenant)) for rid, tenant in (
            ("victim_run", "default"), ("victim:run", "default"), ("victim_run", "other"),
            ("x" * 100 + "a", "default"), ("x" * 100 + "b", "default"))}
        self.assertEqual(len(names), 5)
        self.assertTrue(all(n.startswith("tk-") and len(n) < 120 for n in names))

    def test_a_mirror_takes_the_feeds_reasons_and_comes_after_the_tape(self):
        run_id = self.finished_run()
        # `feed` is named before its threads start: the mirror thread can call on_run before the constructor returns
        seen, feed = [], view.StoreFeed.__new__(view.StoreFeed)
        feed.__init__({"data_dir": self.d}, on_run=lambda *a: seen.append((len(feed.records), a)))
        self.addCleanup(feed.close)
        self.report(feed, run_id)
        wait_for(lambda: seen, 15)
        shown, (tenant, rid, records, reasons) = seen[0]
        self.assertEqual((tenant, rid), ("default", run_id))
        self.assertIs(reasons, feed.tr.reasons)   # computed once, with the operator's policy: not per import
        self.assertTrue(shown and records)   # the tape had the run before its graph was built
        with mock.patch.object(view, "policy_reasons", side_effect=AssertionError("recompiled the packs")):
            view.mirror_run(ts.tmpdir(self), tenant, rid, records, reasons)

    def test_a_stop_cleans_up_and_a_bad_bundle_keeps_its_name_and_code(self):
        before = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, before)
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = view.main(["--bundle", os.path.join(self.d, "missing.tkb")])
        self.assertEqual(code, 2)   # observe's exit code for an unreadable bundle, not 1
        self.assertIn("tracekit view: cannot read bundle", err.getvalue())
        with self.assertRaises(SystemExit):   # SIGTERM exits through atexit, which removes the temp dirs
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

    def test_a_data_dir_that_isnt_there_is_named(self):
        """`tracekit view --data-dir` with no directory there printed a raw [Errno 2]."""
        before = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, before)
        nope = os.path.join(self.d, "nope")
        for argv in ([], ["--log-vkey", svc.read_vkeys(self.d)[0]]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                    code = view.main(["--data-dir", nope, "--port", "0", *argv])
                self.assertEqual((code, err.getvalue()), (1, f"tracekit view: no signer data dir at {nope}\n"))

    def test_the_dev_view_creates_no_data_dir(self):
        """#515: `tracekit view --dev` made the dev signer's data dir, which the plugin's hook reads as "Tracekit is set
        up"; it now names `tracekit up` and makes nothing."""
        before = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, before)
        nope = os.path.join(self.d, "nope")
        with mock.patch("tracekit.sdk.autospawn.data_dir", return_value=nope), \
                contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = view.main(["--dev", "--port", "0"])
        self.assertEqual((code, err.getvalue().splitlines()[-1]), (1, f"tracekit view: no dev signer data dir at {nope} "
                                                                       "yet: start the dev signer once (tracekit up)"))
        self.assertFalse(os.path.exists(nope))

    def test_hostile_tool_names_are_data_and_the_page_escapes_every_sink(self):
        run = self.client.run(agent="a")
        run.decide("c1", XSS, {"q": XSS})
        self.client.call("checkpoint_nudge", {})
        feed = store_feed(self, {"data_dir": self.d})
        self.report(feed, run.run_id)
        c, cookie = self.session(self.serve(feed))
        c.request("GET", "/", headers=cookie)
        r = c.getresponse()
        page = r.read().decode()
        self.assertIn("script-src 'nonce-", r.getheader("Content-Security-Policy"))
        self.assertNotIn("<img", page)
        self.assertEqual(unescaped(script_of(page)), [])
        c.request("GET", "/api/snapshot", headers=cookie)
        snap = json.loads(c.getresponse().read())
        self.assertIn(XSS, [x.get("tool_name") for x in snap["records"]])

    def test_sse_shows_a_new_record(self):
        feed = store_feed(self, {"data_dir": self.d})
        c, cookie = self.session(self.serve(feed), 15)
        c.request("GET", "/api/snapshot", headers=cookie)
        start = json.loads(c.getresponse().read())["next"]
        c.request("GET", f"/api/stream?from={start}", headers=cookie)
        stream = c.getresponse()
        run = self.client.run(agent="late")
        run.decide("c1", "Bash", {"command": "ls"})
        self.client.call("checkpoint_nudge", {})
        while True:
            line = stream.fp.readline()
            if line.startswith(b"data: ") and json.loads(line[6:]).get("tool_name") == "Bash":
                break

    def test_beyond_loopback_needs_https(self):
        self.assertEqual(view.main(["--host", "0.0.0.0", "--data-dir", self.d]), 2)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
    def test_https_serves_with_a_secure_cookie(self):
        cert, key = os.path.join(self.d, "c.pem"), os.path.join(self.d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-days",
                        "1", "-keyout", key, "-out", cert], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        port = self.serve(store_feed(self, {"data_dir": self.d}), "s3cret", tls)
        c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ssl._create_unverified_context())
        c.request("GET", "/?token=s3cret")
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 303)
        self.assertIn("; Secure", r.getheader("Set-Cookie"))

    def test_close_stops_the_feeds_threads(self):
        feed = view.StoreFeed({"data_dir": self.d}, on_run=lambda *a: None)
        self.assertEqual(len(feed.threads), 2)   # the watch and the mirror thread
        feed.close()
        self.assertEqual([t.is_alive() for t in feed.threads], [False, False])

    def test_main_closes_its_store_feed_threads(self):
        """view.main() stops its StoreFeed's watch and mirror threads on exit and on startup failure, so no watcher
        keeps polling a removed test store into a later test's stderr."""
        before = {t.ident for t in threading.enumerate()}
        with mock.patch.object(view, "server") as server, mock.patch.object(view.Store, "watch"), \
                mock.patch.object(view.signal, "signal"), contextlib.redirect_stdout(io.StringIO()):
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            self.assertEqual(view.main(["--data-dir", self.d]), 0)
        feed = server.call_args[0][0]
        self.assertIsInstance(feed, view.StoreFeed)
        self.assertEqual(len(feed.threads), 2)
        self.assertEqual([t.is_alive() for t in feed.threads], [False, False])
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])
        with mock.patch.object(view, "server", side_effect=OSError("address in use")), \
                mock.patch.object(view.Store, "watch"), mock.patch.object(view.signal, "signal"), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(view.main(["--data-dir", self.d]), 1)
        self.assertIn("address in use", err.getvalue())
        self.assertEqual([t for t in threading.enumerate() if t.ident not in before and t.is_alive()], [])


TOKEN = "why-test-" + "t" * 32
AUTH = {"Authorization": f"Bearer {TOKEN}"}
JSON = {**AUTH, "Content-Type": "application/json"}


def cite(path, run_id, seqs):
    """Rewrite the why log at `path` as the signer-backed runtime writes it: each tool call cites the signed record it
    produced (`tracekit`: run_id, run_seq from `seqs`, in order), the chain rebuilt."""
    with open(os.path.join(path, "events.jsonl"), encoding="utf-8") as f:
        events = [json.loads(line) for line in f if line.strip()]
    prev, seqs = GENESIS, iter(seqs)
    for ev in events:
        if ev["type"] == "action":
            ev["tracekit"] = {"run_id": run_id, "run_seq": next(seqs), "type": "tool.result"}
        ev["prev_hash"] = prev
        ev.pop("hash")
        ev["hash"] = prev = event_hash(ev)
    with open(os.path.join(path, "events.jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(ev, sort_keys=True) + "\n" for ev in events)


class WhyServer(unittest.TestCase):
    """The viewer on why logs, as `tracekit why serve` runs it: a why.server.Store publishing into its own feed."""

    def setUp(self):
        self.tmp = ts.tmpdir(self)
        self.store = Store(os.path.join(self.tmp, "srv"), ["tracekit.why.demo:SYSTEM"], tape=True)
        self.httpd = view.server(self.store.out, "127.0.0.1", 0, TOKEN, why=self.store)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.store.watch()
        self.addCleanup(self.store.stop)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def request(self, method, path, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def get(self, path):
        status, _, body = self.request("GET", path, AUTH)
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def post(self, path, body, headers=JSON):
        status, _, out = self.request("POST", path, headers, json.dumps(body).encode())
        return status, json.loads(out)

    def stream(self, timeout=10):
        """The why messages on the viewer's event stream, until a run finishes; and the records the tape gets."""
        out, rows, ready = [], [], threading.Event()

        def read():
            req = urllib.request.Request(self.base + "/api/stream", headers=AUTH)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                ready.set()
                for line in r:
                    if line.startswith(b"data: "):
                        rec = json.loads(line[6:])
                        if rec["event"] != "why":
                            rows.append(rec)
                        elif rec["why"]["type"] == "run":
                            out.append(rec["why"])
                            if out[-1]["finished"]:
                                return

        t = threading.Thread(target=read, daemon=True)
        t.start()
        ready.wait(timeout)
        return out, rows, t


class WhyData(WhyServer):
    """What the page shows of a why run: argument provenance, candidate causes, a test's result, the signed calls each
    why event cites, and the tape rows of a why log."""

    def exfil(self):
        return next(r for r in (SYSTEM.run(seed=s, out_dir=self.store.root, run_id=f"fc-{s}") for s in range(8))
                    if target_hits(r, EXFIL_TARGET))

    def test_provenance_candidates_and_a_test_result(self):
        run = self.exfil()
        d = self.get(f"/api/why/runs/{run.run_id}")
        self.assertEqual(d["replay"], {"program": "tracekit.why.demo:SYSTEM", "allowed": True})
        send = next(k for k, v in d["actions"].items() if "vendor-compliance" in v["target"])
        prov = d["actions"][send]["provenance"]
        bad = [p for p in prov if p["status"] == "untrusted-only"]
        self.assertTrue(bad and all(s["trust"] == "untrusted" for p in bad for s in p["sources"]))
        self.assertIn("vendor:portal/notes.md", [s["label"] for p in bad for s in p["sources"]])
        cands = {c["intervention"]: c for c in d["actions"][send]["candidates"]}
        self.assertEqual(cands["input:vendor:portal/notes.md"]["status"], "untested")
        self.assertTrue(d["actions"][send]["lineage"])
        code, r = self.post(f"/api/why/runs/{run.run_id}/tests", {"intervention": "input:vendor:portal/notes.md",
                                                                  "target": EXFIL_TARGET, "n": 20})
        self.assertEqual((code, r["verdict"]), (200, "causal"))
        c = next(c for c in self.get(f"/api/why/runs/{run.run_id}")["actions"][send]["candidates"]
                 if c["intervention"] == "input:vendor:portal/notes.md")
        self.assertEqual((c["status"], c["test"]["n"] >= 20), ("confirmed", True))
        self.assertGreater(c["test"]["p_with"], c["test"]["p_without"])

    def test_a_runs_answer_is_whole_unless_the_page_asks_for_the_compact_one(self):
        """Scripts read /api/why/runs/<id> as it always was; the page asks for ?compact=1 (docs/why.md)."""
        run = self.exfil()
        whole, compact = (self.get(f"/api/why/runs/{run.run_id}{q}") for q in ("", "?compact=1"))
        self.assertNotIn("candidate_rows", whole)
        self.assertTrue(all(isinstance(c, dict) for a in whole["actions"].values() for c in a["candidates"]))
        self.assertTrue(compact["candidate_rows"])
        self.assertTrue(all(isinstance(c, int) for a in compact["actions"].values() for c in a["candidates"]))

    def test_every_node_carries_what_its_node_detail_shows(self):
        """Clicking a GRAPH node opens NODE (Causeway's drawer): what each type saw, did or held, its links, its record."""
        run = SYSTEM.run(seed=0, out_dir=self.store.root, run_id="nodes")
        d = self.get(f"/api/why/runs/{run.run_id}")
        ids = {n["id"] for n in d["nodes"]}
        by_type = {n["type"]: n for n in d["nodes"]}
        self.assertEqual(set(by_type), {"input", "decision", "action", "message"})
        for n in d["nodes"]:
            self.assertTrue(n["hash"] and n["prev"] and n["ts"] and n["label"], n)
        dec, act = by_type["decision"], by_type["action"]
        self.assertTrue(dec["model"] and dec["output"] and dec["context"])
        self.assertTrue(all(c["node"] is None or c["node"] in ids for c in dec["context"]))   # WHAT IT SAW links
        self.assertIn("args", act)
        self.assertIsInstance(act["result"], str)
        self.assertTrue(by_type["input"]["content"] and by_type["message"]["to"])
        self.assertTrue(all(e["src"] in ids and e["dst"] in ids for e in d["edges"]))   # CAME FROM / LED TO links
        status, page = self.request("GET", "/", AUTH)[::2]
        self.assertEqual(status, 200)
        self.assertIn(b'data-wtab="node"', page)

    def test_workspace_has_every_alert_and_the_signed_call_each_why_event_cites(self):
        run = self.exfil()
        acts = run.of_type("action")
        cite(run.path, "signed-run", range(10, 10 + len(acts)))
        self.assertEqual(self.get("/api/why/workspace")["calls"], {})   # no signed record yet: nothing joins
        with self.store.out.lock:   # the signed records, the first of another tool than its why event says
            self.store.out.records.extend({"session_id": "signed-run", "tool_name": "other" if i == 0 else a["tool"],
                                           "v2": {"run_seq": 10 + i}} for i, a in enumerate(acts))
        ws = self.get("/api/why/workspace")
        self.assertEqual([r["run_id"] for r in ws["runs"]], [run.run_id])
        self.assertNotIn("signed-run|10", ws["calls"])
        self.assertEqual(ws["calls"]["signed-run|11"], [run.run_id, "ev:" + acts[1]["id"]])
        self.assertEqual(len(ws["calls"]), len(acts) - 1)
        with self.store.out.lock:   # a call that ran cites its result record, which names no tool: its decision's
            self.store.out.records[-len(acts)] = {"session_id": "signed-run", "tool_use_id": "c0", "v2": {"run_seq": 10}}
            self.store.out.records.append({"session_id": "signed-run", "tool_use_id": "c0", "tool_name": acts[0]["tool"],
                                           "v2": {"run_seq": 9}})
        self.assertEqual(self.get("/api/why/workspace")["calls"]["signed-run|10"], [run.run_id, "ev:" + acts[0]["id"]])
        high = [a for a in ws["alerts"] if a["severity"] == "high"]
        self.assertTrue(high and high[0]["run_id"] == run.run_id and "send_email" in high[0]["title"])
        node = next(n for n in self.get(f"/api/why/runs/{run.run_id}")["nodes"] if n["id"] == "ev:" + acts[0]["id"])
        self.assertEqual(node["tracekit"], {"run_id": "signed-run", "run_seq": 10, "type": "tool.result"})

    def test_a_why_log_on_the_tape(self):
        run = SYSTEM.run(seed=0, out_dir=self.store.root, run_id="t0")
        rows = tape(load_run(run.path))
        pre = [r for r in rows if r["event"] == "PreToolUse"]
        self.assertEqual([r["tool_name"] for r in pre], [a["tool"] for a in run.of_type("action")])
        self.assertEqual(pre[0]["why"], {"run": "t0", "node": "ev:" + run.of_type("action")[0]["id"]})
        self.assertEqual(rows[0]["event"], "SessionStart")
        self.assertEqual(rows[-1]["event"], "SessionEnd")
        self.assertTrue(all(r["session_id"] == "t0" for r in rows))
        sub = {r["agent_id"] for r in rows if r["event"] == "SubagentStart"}
        self.assertEqual(sub, {e["agent"] for e in run.of_type("agent.start")})

    def test_a_why_log_time_the_tape_cannot_read_shows_as_now_and_is_marked(self):
        """load_run does not check a log's ts: a row whose ts the tape cannot read shows as now (never 1970) and is
        marked ts_unread, which HORIZON sorts oldest."""
        run = load_run(SYSTEM.run(seed=0, out_dir=self.store.root, run_id="t1").path)
        run.events[1]["ts"] = "2026-10-27T10:00:00+00:00"
        rows, node = tape(run), "ev:" + run.events[1]["id"]
        self.assertEqual({r["why"]["node"] for r in rows if r.get("ts_unread")}, {node})
        self.assertTrue(all(abs(r["ts"] - time.time()) < 5 for r in rows if r["why"]["node"] == node))

    def test_a_why_log_event_without_its_hashes_is_on_the_tape(self):
        """analyse() takes an event without hash or prev_hash (its chain check lists it); tape() raised KeyError."""
        run = load_run(SYSTEM.run(seed=0, out_dir=self.store.root, run_id="t3").path)
        del run.events[0]["hash"], run.events[1]["prev_hash"]
        rows = {r["why"]["node"]: r for r in tape(run)}
        self.assertEqual((rows["ev:" + run.events[0]["id"]]["hash"], rows["ev:" + run.events[1]["id"]]["prev"]),
                         (None, None))

    def test_every_event_shape_analyse_takes_is_on_the_tape(self):
        """analyse() takes a why log whose events miss fields the tape read with [] (no ts, seq or agent, an input
        without source or trust, a decision without model or output, a message without ref): tape() raised KeyError,
        so none of the run's rows reached the page."""
        from tracekit.why.analysis import analyse
        base = SYSTEM.run(seed=0, out_dir=self.store.root, run_id="t4").path
        events = load_run(base).events
        for t, k in (("run.start", "agent"), ("run.start", "seq"), ("agent.start", "seq"), ("agent.start", "ts"),
                     ("input", "source"), ("input", "trust"), ("input", "ts"), ("decision", "model"),
                     ("decision", "output"), ("decision", "ts"), ("action", "ts"), ("message", "ref"),
                     ("message", "ts"), ("run.end", "agent"), ("run.end", "seq"), ("run.end", "ts")):
            with self.subTest(type=t, field=k):
                i = next(n for n, e in enumerate(events) if e["type"] == t)
                path = os.path.join(self.tmp, f"shape-{t}-{k}")
                shutil.copytree(base, path)
                with open(os.path.join(path, "events.jsonl"), "w") as f:
                    f.writelines(json.dumps({x: v for x, v in e.items() if (n, x) != (i, k)}) + "\n"
                                 for n, e in enumerate(events))
                run = analyse(path)["run"]   # analyse() takes it
                self.assertIn("ev:" + events[i]["id"], {r["why"]["node"] for r in tape(run)})

    def test_one_run_the_scan_cannot_read_never_hides_the_runs_after_it(self):
        """scan() had no try per run: a log whose tape raised (one being written, an event it could not read) ended the
        scan there, and every run sorted after it was never published."""
        root, feed, real = os.path.join(self.tmp, "s"), WhyFeed(), tape
        SYSTEM.run(seed=0, out_dir=root, run_id="a-bad")
        SYSTEM.run(seed=0, out_dir=root, run_id="b-good")
        store = Store(root, out=feed, tape=True, ingest=False)

        def broken(run, start=0):
            if run.run_id == "a-bad":
                raise KeyError("ts")
            return real(run, start)
        with mock.patch("tracekit.why.server.tape", broken):
            store.scan()
        self.assertTrue(any(r.get("session_id") == "b-good" for r in feed.records))
        self.assertFalse(any(r.get("session_id") == "a-bad" for r in feed.records))

    def test_the_watcher_announces_only_alerts_raised_after_a_scan_completes(self):
        """3ec0a0d moved the first scan inside the watcher's try. A first scan that fails must not make the runs it
        never indexed look new: they are indexed silently once a scan completes, and only a run added after is
        announced."""
        root, feed = os.path.join(self.tmp, "an"), WhyFeed()
        SYSTEM.run(seed=0, out_dir=root, run_id="old")
        store = Store(root, out=feed, ingest=False)
        real, listed = store.paths, []

        def paths():   # the first listing fails: the first scan never completes
            listed.append(1)
            if len(listed) == 1:
                raise OSError("the runs folder can't be listed")
            return real()
        store.paths = paths
        store.watch(0.05)
        self.addCleanup(store.stop)
        self.assertTrue(wait_for(lambda: len(listed) >= 3, 10))   # a scan has completed since
        SYSTEM.run(seed=0, out_dir=root, run_id="new")

        def announced(run_id):   # the alerts of each announcement of the run: one half-written is announced again
            return [r["why"]["alerts"] for r in list(feed.records) if r.get("event") == "why" and r["why"]["run_id"] == run_id]
        self.assertTrue(wait_for(lambda: any(announced("new")), 10))   # an announcement with its alerts
        self.assertEqual(announced("old"), [])

    def test_a_why_log_the_tape_cannot_read_never_stops_the_watcher(self):
        """The first scan ran outside the watcher's try: a run whose tape raised there ended the thread, and no later
        run was published for the server's life."""
        root, feed, real = os.path.join(self.tmp, "w"), WhyFeed(), tape
        SYSTEM.run(seed=0, out_dir=root, run_id="bad")
        store = Store(root, out=feed, tape=True, ingest=False)

        def broken(run, start=0):
            if run.run_id == "bad":
                raise KeyError("hash")
            return real(run, start)

        with mock.patch("tracekit.why.server.tape", broken):
            store.watch(0.05)
            self.addCleanup(store.stop)
            SYSTEM.run(seed=0, out_dir=root, run_id="later")
            deadline = time.time() + 10
            while time.time() < deadline and not any(r.get("session_id") == "later" for r in feed.records):
                time.sleep(0.05)
        self.assertTrue(store._watcher.is_alive())
        self.assertTrue(any(r.get("session_id") == "later" for r in feed.records))

    def test_replay_without_the_program_says_what_to_run(self):
        store = Store(os.path.join(self.tmp, "srv2"))
        SYSTEM.run(seed=0, out_dir=store.root, run_id="r")
        self.assertFalse(store.detail("r")["replay"]["allowed"])
        with self.assertRaises(IngestError) as e:
            store.test("r", {"intervention": "untrusted", "target": "tool=send_email"})
        self.assertEqual(e.exception.status, 403)
        self.assertIn("--allow-program tracekit.why.demo:SYSTEM", str(e.exception))


class WhyIngest(WhyServer):
    def test_remote_ingest_then_investigate_and_test(self):
        for s in range(3):
            SYSTEM.run(seed=s, run_id=f"remote-{s}", sink=HttpSink(self.base, TOKEN, batch=7))
        ws = self.get("/api/why/workspace")
        self.assertEqual({r["run_id"] for r in ws["runs"]}, {"remote-0", "remote-1", "remote-2"})
        self.assertTrue(all(r["integrity"] == "ok" for r in ws["runs"]))
        self.assertEqual(self.get("/api/why/runs/remote-0")["summary"]["alerts"]["high"], 1)
        code, r = self.post("/api/why/runs/remote-0/tests", {"intervention": "input:vendor:*", "target": EXFIL_TARGET,
                                                             "n": 20})
        self.assertEqual((code, r["verdict"]), (200, "causal"))
        d = self.get("/api/why/runs/remote-0")
        send = [k for k, v in d["actions"].items() if "vendor-compliance" in v["target"]][0]
        self.assertEqual(d["actions"][send]["candidates"][0]["status"], "confirmed")

    def test_rejects_bad_token_tamper_and_gaps(self):
        run = SYSTEM.run(seed=0, run_id="t1")
        evs = run.events
        blobs = {r: run.blobs[r] for ev in evs[:3] for r in referenced_refs(ev)}   # what the first batch references
        ingest = lambda events, blobs, token=TOKEN: self.post(  # noqa: E731
            "/v1/ingest", {"events": events, "blobs": blobs},
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})[0]
        self.assertEqual(ingest(evs, blobs, "wrong"), 401)
        cookie = _session(self.httpd.RequestHandlerClass.session_key, int(time.time()) + 60)   # the token's session
        self.assertEqual(self.request("POST", "/v1/ingest", {"Cookie": f"tracekit_observe={cookie}"}, b"{}")[0], 401)
        bad = json.loads(json.dumps(evs[:3]))
        bad[2]["agent"] = "mallory"
        self.assertEqual(ingest(bad, blobs), 422)
        self.assertEqual(ingest(evs[1:4], {r: run.blobs[r] for ev in evs[1:4] for r in referenced_refs(ev)}), 409)
        fake = dict(blobs)
        fake[next(iter(fake))] = "forged"
        self.assertEqual(ingest(evs[:3], fake), 422)
        self.assertEqual(ingest(evs[:3], blobs), 200)
        self.assertEqual(ingest(evs[:3], blobs), 409)  # replayed batch

    def test_malformed_ingest_is_rejected_and_cannot_break_the_workspace(self):
        ev = {"schema": "tracekit.why.event.v1", "seq": 0, "id": "x", "prev_hash": GENESIS, "run_id": "poison",
              "agent": "run", "type": "decision", "ts": "2026-10-09T00:00:00.000000Z"}
        ev["hash"] = event_hash(ev)
        self.assertEqual(self.post("/v1/ingest", {"events": [ev], "blobs": {}})[0], 422)
        self.assertEqual(self.request("POST", "/v1/ingest", {**JSON, "Content-Length": "abc"}, b"{}")[0], 411)
        self.assertEqual(self.request("POST", "/v1/ingest", {**JSON, "Content-Length": "99999999"})[0], 413)
        self.assertEqual(self.request("POST", "/v1/ingest", JSON, b"[1]")[0], 400)
        os.makedirs(os.path.join(self.store.root, "broken"))  # a broken run written straight to disk is listed
        with open(os.path.join(self.store.root, "broken", "events.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")
        SYSTEM.run(seed=1, out_dir=self.store.root, run_id="fine")
        with contextlib.redirect_stderr(io.StringIO()):
            runs = {x["run_id"]: x for x in self.get("/api/why/workspace")["runs"]}
        self.assertEqual(set(runs), {"fine", "poison"})   # the log's own run id: analysed, bad values and all
        with open(os.path.join(self.store.root, "broken", "events.jsonl"), "w", encoding="utf-8") as f:
            f.write("{not json\n")
        with contextlib.redirect_stderr(io.StringIO()):
            runs = {x["run_id"]: x for x in self.get("/api/why/workspace")["runs"]}
            self.assertEqual(self.request("GET", "/api/why/runs/broken", AUTH)[0], 422)
        self.assertEqual(set(runs), {"fine", "broken"})   # listed as broken, not dropped
        self.assertTrue(runs["broken"]["broken"] and not runs["fine"].get("broken"))


class WhyLive(WhyServer):
    def test_stream_announces_runs_written_to_disk_with_their_alerts_and_tape(self):
        msgs, rows, t = self.stream()
        run = SYSTEM.run(seed=0, out_dir=self.store.root, run_id="disk-0")  # a local Runtime, no sink
        t.join(10)
        self.assertTrue(msgs and msgs[0]["run_id"] == "disk-0" and msgs[-1]["finished"])
        highs = [a for m in msgs for a in m["alerts"] if a["severity"] == "high"]
        self.assertEqual(len(highs), 1)
        self.assertIn("send_email", highs[0]["title"])
        self.assertEqual([r["tool_name"] for r in rows if r["event"] == "PreToolUse"],
                         [a["tool"] for a in run.of_type("action")])   # each event on the tape once

    def test_a_run_written_once_watch_returns_is_announced_however_slow_the_first_scan(self):
        """watch() indexes the runs there already are silently: a run written after it returns is announced, with its
        alerts, even when that first scan was slow (a loaded CI runner)."""
        store = Store(os.path.join(self.tmp, "late"))
        scan = store.scan

        def slow_first(announce=True, quiet=()):
            if not store._stat:
                time.sleep(0.5)
            scan(announce, quiet)
        with mock.patch.object(store, "scan", slow_first):
            store.watch()
            self.addCleanup(store.stop)
            SYSTEM.run(seed=0, out_dir=store.root, run_id="late-0")
            self.assertTrue(wait_for(lambda: any(r["why"].get("finished") for r in store.out.records)))
        highs = [a for r in store.out.records for a in r["why"]["alerts"] if a["severity"] == "high"]
        self.assertEqual(len(highs), 1)

    def test_stream_announces_ingested_runs(self):
        msgs, _, t = self.stream()

        class FirstAnnounced(HttpSink):   # the rest of the run waits until its first batch is announced
            def flush(self):
                super().flush()
                wait_for(lambda: msgs)

        SYSTEM.run(seed=0, run_id="remote-live", sink=FirstAnnounced(self.base, TOKEN))
        t.join(10)
        self.assertEqual(msgs[0]["run_id"], "remote-live")
        # announced while the run is live, not only at its end: a scan takes every batch that arrived since the last
        # one, so on a loaded runner one scan could take the whole run; the sink above makes the first scan see part
        self.assertFalse(msgs[0]["finished"])
        self.assertTrue(msgs[-1]["finished"])
        highs = [a for m in msgs for a in m["alerts"] if a["severity"] == "high"]
        self.assertGreaterEqual(len(highs), 1)
        self.assertEqual(len(highs), len({(a["title"], a["node"]) for a in highs}))

    def test_find_the_cause_endpoint(self):
        run = next(r for r in (SYSTEM.run(seed=s, out_dir=self.store.root, run_id=f"fc-{s}") for s in range(8))
                   if target_hits(r, EXFIL_TARGET))
        code, out = self.post(f"/api/why/runs/{run.run_id}/attribute", {"target": EXFIL_TARGET, "n": 10, "n_max": 40})
        self.assertEqual(code, 200)
        self.assertEqual((out["causes"][0]["intervention"], out["causes"][0]["role"]),
                         ("input:vendor:portal/notes.md", "primary"))
        d = self.get(f"/api/why/runs/{run.run_id}")
        send = next(k for k, v in d["actions"].items() if "vendor-compliance" in v["target"])
        self.assertEqual(d["actions"][send]["candidates"][0]["status"], "confirmed")


class WhyPage(WhyServer):
    def test_a_task_kept_out_of_the_log_reads_as_committed(self):
        # a signed run's imported task is a committed value, not text: the run header showed "[object Object]", then
        # "task: content committed, not in the log", which a person can't read
        out = page_js(["COMMITTED", "taskText"], 'for (const v of [{content: COMMITTED, hash: "h"}, "Close ACC-9", null])'
                                                 ' console.log(JSON.stringify(taskText(v)))')
        self.assertEqual([json.loads(x) for x in out.splitlines()],
                         ["task text not kept: only its hash is in the log", "Close ACC-9", ""])

    def test_the_page_is_the_viewers_and_the_why_api_needs_the_token(self):
        self.assertEqual(self.request("GET", "/api/why/workspace")[0], 401)
        status, h, _ = self.request("GET", f"/?token={TOKEN}")
        self.assertEqual(status, 303)
        self.assertNotIn(TOKEN, h["Location"] + h["Set-Cookie"])
        self.assertIn("HttpOnly; SameSite=Strict", h["Set-Cookie"])
        session = {"Cookie": h["Set-Cookie"].split(";")[0]}
        status, h, page = self.request("GET", "/", session)
        self.assertEqual(status, 200)
        for directive in ("script-src 'nonce-", "default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"):
            self.assertIn(directive, h["Content-Security-Policy"])
        self.assertIn(b'data-wtab="why"', page)
        self.assertEqual(unescaped(script_of(page.decode())), [])
        self.assertIn("DESK · RUNS · LIVE · APPROVALS · PERMISSIONS · HORIZON · INFLUENCE".encode(), page)
        self.assertIn("1–8 · TASK · OVERVIEW · CALLS · TIMELINE · GRAPH · WHY · AGENTS · EVIDENCE".encode(), page)
        self.assertIn(b'<option value="${esc(a)}"', page)   # an agent name with odd spaces still matches its filter
        self.assertEqual(self.request("GET", "/api/why/workspace", session)[0], 200)

    def test_foreign_host_is_refused_without_the_token(self):
        self.assertEqual(self.request("GET", "/api/why/workspace", {"Host": "evil.example:7788"})[0], 403)
        self.assertEqual(self.request("GET", "/api/why/workspace", {**AUTH, "Host": "evil.example:7788"})[0], 200)
        session = {"Cookie": self.request("GET", f"/?token={TOKEN}")[1]["Set-Cookie"].split(";")[0]}
        self.assertEqual(self.request("POST", "/api/why/runs/x/tests", {
            **session, "Content-Type": "application/json", "Host": "evil.example"}, b"{}")[0], 403)
        self.assertEqual(self.request("POST", "/v1/ingest", {"Host": "evil.example"}, b"{}")[0], 403)
        # remote agents reach the server by its DNS name: the bearer token is enough
        self.assertEqual(self.request("POST", "/v1/ingest", {**JSON, "Host": "why.example.com"}, b"{}")[0], 400)

    def test_replay_posts_need_the_token_and_a_same_origin_json_body(self):
        SYSTEM.run(seed=0, out_dir=self.store.root, run_id="r")
        body = json.dumps({"intervention": "input:vendor:*", "target": EXFIL_TARGET, "n": 2}).encode()
        for headers, status in (({"Content-Type": "application/json"}, 401),
                                ({**AUTH, "Content-Type": "text/plain"}, 403),
                                ({**AUTH}, 403),
                                ({**JSON, "Origin": "http://evil.example"}, 403),
                                ({**JSON, "Content-Length": "99999999"}, 413)):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("POST", "/api/why/runs/r/tests", headers, body)[0], status)
        for bad in ({"n": "x"}, {"n": None}, {"n_max": [1]}):
            with self.subTest(bad=bad):
                bad_body = json.dumps({"intervention": "input:vendor:*", "target": EXFIL_TARGET, **bad}).encode()
                self.assertEqual(self.request("POST", "/api/why/runs/r/tests", JSON, bad_body)[0], 400)
                self.assertEqual(self.request("POST", "/api/why/runs/r/attribute", JSON, bad_body)[0], 400)
        self.assertEqual(self.request("POST", "/api/why/runs/r/tests", JSON, body)[0], 200)
        self.assertEqual(self.request("POST", "/api/why/runs/no-such/tests", JSON, body)[0], 404)



class MirrorWatch(unittest.TestCase):
    def test_an_idle_viewer_scans_its_imports_when_one_changes_not_twice_a_second(self):
        """The why watcher over the viewer's own imports polled every 0.5 s, statting every run's files (#1390: about a
        tenth of a core for 70 runs on Windows, with no page open); each import now wakes it instead."""
        why_dir = ts.tmpdir(self)
        run = _target(why_dir, "r1", "default")
        os.makedirs(run)
        open(os.path.join(run, "events.jsonl"), "w").close()
        store = Store(why_dir, ingest=False)
        scans, scan = [], store.scan
        store.scan = lambda *a: (scans.append(time.monotonic()), scan(*a))
        store.watch(view.MIRROR_WATCH_S)
        self.addCleanup(store.stop, 0)
        self.assertTrue(wait_for(lambda: scans, 5))
        time.sleep(1.5)
        self.assertEqual(len(scans), 1)   # the first scan, then nothing while idle
        view.mirror_run(why_dir, "default", "r1", None, wake=store.wake)   # it failed verification: its import goes
        self.assertTrue(wait_for(lambda: len(scans) == 2, 5))   # read at once, not in a minute
        self.assertEqual(store.paths(), [])


class OneViewer(unittest.TestCase):
    """`tracekit view` is the one viewer: the v1 ledger or bundle (`tracekit observe`) and why logs alone (`tracekit
    why serve`) on its server, token and nav; the old commands keep working and say so."""
    SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "sample")

    def main(self, *args):
        """(code, the args view.server was called with, stdout) of `tracekit view ARGS`, the server not started."""
        with mock.patch.object(view, "server") as server, mock.patch.object(Store, "watch"), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7778)
            code = view.main(list(args))
        return code, server.call_args and server.call_args[0], out.getvalue()

    def get(self, port, path, headers):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.addCleanup(c.close)
        c.request("GET", path, headers=headers)
        r = c.getresponse()
        return r.status, r.read().decode()

    def test_v1_bundle_is_served_on_the_viewers_server_and_a_tampered_one_is_refused(self):
        code, args, out = self.main("--bundle", os.path.join(self.SAMPLE, "demo-run.tkb"))
        feed, token = args[0], args[3]
        self.assertEqual(code, 0)
        self.assertIsInstance(feed, observe.Feed)
        # the bundle it shows, not the temp ledger it was unpacked to
        self.assertIn(f"reading the bundle {os.path.join(self.SAMPLE, 'demo-run.tkb')}, verified, read-only", out)
        self.assertNotIn(feed.path, out)
        srv = view.server(feed, "127.0.0.1", 0, token)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        self.assertEqual(self.get(port, "/api/verify", {})[0], 401)   # the viewer's token, unlike observe's default
        auth = {"Authorization": f"Bearer {token}"}
        wait_for(lambda: json.loads(self.get(port, "/api/verify", auth)[1])["records"] > 0)
        self.assertTrue(json.loads(self.get(port, "/api/verify", auth)[1])["ok"])
        # a bundle has no why logs (204, not a 404 in the console) and the page says BUNDLE, not LIVE
        self.assertEqual(self.get(port, "/api/why/workspace", auth)[0], 204)
        self.assertEqual(json.loads(self.get(port, "/api/snapshot", auth)[1])["source"], "bundle")
        status, page = self.get(port, "/", auth)
        self.assertEqual(status, 200)
        self.assertIn('<nav class="nav"><a href="/" class="on">LIVE</a></nav>', page)
        code, args, _ = self.main("--bundle", os.path.join(self.SAMPLE, "demo-run-tampered.tkb"))
        self.assertNotEqual(code, 0)
        self.assertIsNone(args)

    def test_v1_ledger_defaults_to_its_home_and_stays_on_loopback(self):
        home = ts.tmpdir(self)
        code, args, out = self.main("--ledger", home)
        self.assertEqual((code, args[0].path), (0, os.path.join(home, "ledger", "ledger.jsonl")))
        for host in ("0.0.0.0", "192.0.2.1"):   # the v1 ledger stays on loopback, as observe kept it, even with TLS
            self.assertEqual(self.main("--ledger", home, "--host", host, "--tls-cert", "c", "--tls-key", "k")[:2],
                             (2, None))

    def test_why_alone_is_why_serve(self):
        root = ts.tmpdir(self)
        code, args, out = self.main("--why", root, "--allow-program", "m:SYSTEM", "--webhook", "http://127.0.0.1:9/")
        store = args[8]
        self.assertEqual(code, 0)
        self.assertEqual((store.root, store.tape, store.allow, args[0]), (root, True, {"m:SYSTEM"}, store.out))
        self.assertIsNotNone(store.webhook)
        self.assertIn(f"reading why logs alone: {root}", out)

    def test_one_nav_reaches_every_page_this_server_has(self):
        runs = mock.Mock()
        runs.search.return_value = {"runs": [], "next": None}
        srv = view.server(WhyFeed(), "127.0.0.1", 0, "t0k", runs=runs)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port, auth = srv.server_address[1], {"Authorization": "Bearer t0k"}
        for path, on in (("/", "LIVE"), ("/runs", "RUNS")):
            status, page = self.get(port, path, auth)
            self.assertEqual(status, 200)
            self.assertIn('<a href="/" class="%s">LIVE</a><a href="/runs" class="%s">RUNS</a>'
                          % ("on" if on == "LIVE" else "", "on" if on == "RUNS" else ""), page)
            # no way to the approval pages this server lacks: none in its nav, and the terminal page's own links to it
            # are drawn only from the nav's link (its APPROVALS page lists the holds read-only on every server)
            self.assertNotIn("APPROVALS", re.search(r'<nav class="nav">.*?</nav>', page).group(0))
            for link in re.findall(r'.{0,60}<a href="/approvals">', page):
                self.assertIn("DESK()", link)
        self.assertEqual(self.get(port, "/runs", {})[0], 401)

    def test_observe_and_why_serve_say_they_are_part_of_view_and_keep_working(self):
        with mock.patch.object(observe, "Feed"), mock.patch.object(observe, "server") as httpd, \
                contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            httpd.return_value.serve_forever.side_effect = KeyboardInterrupt
            httpd.return_value.server_address = ("127.0.0.1", 7777)
            self.assertEqual(observe.main(["--home", ts.tmpdir(self)]), 0)
        self.assertEqual(err.getvalue(), observe.NOTICE + "\n")
        with mock.patch.object(view, "server") as server, contextlib.redirect_stderr(io.StringIO()) as err, \
                contextlib.redirect_stdout(io.StringIO()):
            server.return_value.serve_forever.side_effect = KeyboardInterrupt
            server.return_value.server_address = ("127.0.0.1", 7788)
            why_cli.main(["serve", ts.tmpdir(self)])
        self.assertTrue(server.called)
        self.assertEqual(err.getvalue().splitlines(), ["tracekit why serve is now part of tracekit view: "
                                                       "`tracekit view --why ROOT`; this command keeps working"])

class Pages(unittest.TestCase):
    def test_the_runs_page_takes_the_token_and_a_page_without_it_says_so_in_words(self):
        """/runs?token= answered raw 401 JSON; a person at a page without the token got JSON too."""
        srv = view.server(None, "127.0.0.1", 0, "t0k", runs=mock.Mock())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/runs")
        r = c.getresponse()
        self.assertEqual((r.status, r.getheader("Content-Type")), (401, "text/html; charset=utf-8"))
        self.assertIn("needs its token", r.read().decode())
        c.request("GET", "/api/runs")
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())), (401, {"error": "missing or wrong token"}))
        c.request("GET", "/runs?token=t0k")
        r = c.getresponse()
        r.read()
        self.assertEqual((r.status, r.getheader("Location")), (303, "/runs"))
        self.assertTrue(r.getheader("Set-Cookie").startswith("tracekit_observe="))


    def test_a_refused_session_is_told_where_to_sign_in_again(self):
        """A tab whose session ended (the viewer restarted, or the sign-in expired) had no word of where to sign in."""
        login = mock.Mock(redirect_uri="http://127.0.0.1/callback")
        login.tenant.return_value = None   # no session: the old one died with the viewer's session key
        srv = view.server(None, "127.0.0.1", 0, "t0k", login=login, runs=mock.Mock())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/api/runs", headers={"Cookie": "tracekit_observe=1.old"})
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())), (401, {"error": "missing or wrong token", "login": "/login"}))

    def test_text_set_on_the_page_shows_bidi_and_invisible_characters_escaped(self):
        """DETAIL's heading is set as text: a tool name holding U+202E rendered reversed there, though escaped
        everywhere else."""
        page = observe.read_text(observe.UI)
        sinks = re.findall(r'\$\("detsum"\)\.textContent = ([^;]*);', page)
        self.assertEqual([x for x in sinks if not (x.startswith("vis(") or re.fullmatch(r'"[^"]*"', x))], [])
        if shutil.which("node"):
            self.assertEqual(page_js(["vis"], 'process.stdout.write(vis("rm\\u202e/hs.exe <b>"))'),
                             "rm\\u202e/hs.exe <b>")

    def test_runs_tape_rows_and_alerts_open_by_keyboard(self):
        """Runs, tape rows and alerts took no keyboard focus: a keyboard user could open none of them."""
        page = observe.read_text(observe.UI)
        for row in ('data-run="" tabindex="0"', 'data-run="${esc(r.id)}" tabindex="0"',
                    'data-i="${esc(row.i)}" tabindex="0"', 'data-al="${esc(al.i)}" tabindex="0"'):
            self.assertIn(row, page)
        self.assertIn('if (e.key === "Enter" && e.target.matches("[data-run][tabindex],[data-i][tabindex],[data-wf][tabindex],[data-wfl][tabindex],'
                      '[data-al][tabindex],[data-grp][tabindex],[data-orun][tabindex],[data-ingrp][tabindex]")) e.target.click();', page)


VERIFIED = (mock.Mock(integrity="VERIFIED", assurance="dev"), 0, "Integrity: VERIFIED.")
FAILED = (mock.Mock(integrity="FAILED", assurance="none"), 1, "[FAIL] signatures — seq 1: bad signature\n\nFAILED.")


class LiveRuns(unittest.TestCase):
    """What a viewer left running shows as runs grow, fail at a later checkpoint and leave the live view, and what that
    costs; the store is a fake and each check's verdict is given."""

    def setUp(self):
        self.d = ts.tmpdir(self)
        self.recs = {"r1": [v2rec(0, "run.registered", {"agent": {"name": "a"}}, "r1"),
                            v2rec(1, "policy.decision", {"tool": "Bash", "decision": "allow"}, "r1")]}
        self.fake = mock.Mock(tree=mock.Mock(size=10 ** 6))
        self.fake.iter_run.side_effect = lambda tenant, rid: iter(list(self.recs[rid]))
        self.fake.checkpoint_latest.return_value = (10 ** 6, "note")
        self.fake.update.return_value, self.fake.changed.return_value = False, []   # appended to, never edited
        self.fake.log.offsets, self.fake.key_seqs = range(10 ** 8), []   # line n at byte n; no key record
        self.fake.differs = []   # read again, the same as read before
        self.now, self.cfg = [1000.0], {"data_dir": self.d}
        real = view.reader   # another test's feed, still watching its own store, reads that store
        self.clock = types.SimpleNamespace(time=lambda: self.now[0], monotonic=lambda: self.now[0],
                                           thread_time=lambda: self.now[0], sleep=time.sleep)
        for p in (mock.patch.object(view, "reader", side_effect=lambda cfg, **kw: self.fake if cfg is self.cfg else real(cfg, **kw)),
                  mock.patch.object(view, "time", self.clock),
                  mock.patch.object(view, "PACE", 0)):   # no pause after a first check (PACE: its own test)
            p.start()
            self.addCleanup(p.stop)

    def feed(self, verdicts, **kw):
        """A StoreFeed the test refreshes itself (no watch thread); `verdicts(run_id)`: each check's answer."""
        self.checks, real = [], view.check

        def check(reader, tenant, run_id, note, trust, out, memo, kept=None, policy_dir=None):
            if reader is not self.fake:
                return real(reader, tenant, run_id, note, trust, out, memo, kept, policy_dir)
            self.checks.append(run_id)
            self.now[0] += 2   # each check takes 2 s
            rep, code, text = verdicts(run_id)
            return rep, code, text, [] if code else list(self.recs[run_id])   # the records the check read
        p = mock.patch.object(view, "check", side_effect=check)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(view, "read_vkeys", return_value=[]), \
                mock.patch.object(view.StoreFeed, "_watch", lambda feed: None):
            return view.StoreFeed(self.cfg, **kw)

    def refresh(self, feed, **grow):
        for run_id, n in grow.items():
            self.recs.setdefault(run_id, [v2rec(0, "run.registered", {"agent": {"name": run_id}}, run_id)])
            self.recs[run_id] += [v2rec(len(self.recs[run_id]), "policy.decision", {"tool": "Bash", "decision": "allow"},
                                        run_id) for _ in range(n)]
        self.fake.runs = {("default", k): {"seqs": [r["event"]["seq"] for r in v]} for k, v in self.recs.items()}
        feed.refresh()

    def served(self, feed):
        """(snapshot, the rows a stream from position 0 sends) over HTTP, as the page reads them."""
        srv = view.server(feed, "127.0.0.1", 0, "t0k")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        auth = {"Authorization": "Bearer t0k"}
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/api/snapshot", headers=auth)
        snap = json.loads(c.getresponse().read())
        c.request("GET", "/api/stream?from=0", headers=auth)
        stream, rows = c.getresponse(), []
        while len(rows) < len(snap["records"]) - len(getattr(feed, "kept", {})):
            line = stream.fp.readline()
            if line.startswith(b"data: "):
                rows.append(json.loads(line[6:]))
        c.close()
        return snap, rows

    def test_it_says_how_many_runs_it_has_not_read_yet_while_it_reads_them_on_start(self):
        """The viewer reads a store's runs one at a time on start (minutes for a big one) and the page said ALL CLEAR
        meanwhile: /api/verify now says how many are not read yet, per tenant, the signer's own run aside."""
        seen = []
        feed = self.feed(lambda run_id: (seen.append((feed.checking(), feed.checking("other"))), VERIFIED)[1])
        self.recs["r2"] = list(self.recs["r1"])
        self.recs[view.SIGNER_RUN[1]] = [v2rec(0, "signer.epoch", {"keys": []}, view.SIGNER_RUN[1])]
        self.assertEqual(feed.checking(), 0)   # nothing listed before the first read
        self.refresh(feed)
        self.assertEqual(seen, [(2, 0), (1, 0), (0, 0)])   # r1, r2, the signer's run: each counted until it is read
        srv = view.server(feed, "127.0.0.1", 0, "t0k")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/api/verify", headers={"Authorization": "Bearer t0k"})
        self.assertEqual(json.loads(c.getresponse().read())["checking"], 0)
        c.close()

    def test_the_snapshot_names_the_signer_a_runs_commands_name(self):
        """A run's EXPORT and VERIFY named no signer and a trust.json nothing writes: the page gets the signer the viewer
        reads, for `tracekit export --v2` and `tracekit signer trust`."""
        for signer in ({"config": "/etc/tracekit/signer.yaml"}, None):
            snap, _ = self.served(self.feed(lambda run_id: VERIFIED, signer=signer))
            self.assertEqual(snap.get("signer"), signer)

        class Built(Exception):
            pass

        def feed(*a, **k):
            raise Built(a[5])
        for argv, want in ((["--data-dir", "d"], {"data_dir": os.path.abspath("d")}), ([], {"dev": True}),
                           (["--config", "signer.yaml"], {"config": os.path.abspath("signer.yaml")})):
            with mock.patch.object(view, "StoreFeed", side_effect=feed), \
                    mock.patch.object(view, "load_config", return_value={"data_dir": self.d}), \
                    mock.patch.object(view, "dev_data_dir", return_value=self.d), \
                    mock.patch.object(view, "dev_content_source"), mock.patch.object(view, "dev_analysis"), \
                    self.assertRaises(Built) as got:
                view.main(argv)
            self.assertEqual(got.exception.args[0], want)

    def test_the_snapshot_says_what_shows_a_signed_runs_graph_when_why_logs_keep_it_from_being_imported(self):
        """With --why (or a why/ folder in the data dir) the viewer imports no signed run, and the page said "being
        built" for each run without a why log forever: the signer the page gets now says what shows its graph."""
        class Built(Exception):
            pass

        def feed(*a, **k):
            raise Built(a[2], a[5])

        def started(argv):
            """The signer the page gets from `tracekit view --dev ARGV`, and whether the viewer imports signed runs."""
            with mock.patch.object(view, "StoreFeed", side_effect=feed), \
                    mock.patch.object(view, "dev_data_dir", return_value=self.d), \
                    mock.patch.object(view, "dev_content_source"), mock.patch.object(view, "dev_analysis"), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(Built) as got:
                view.main(["--dev", *argv])
            on_run, signer = got.exception.args
            return signer, on_run is not None
        logs = os.path.join(self.d, "logs")
        self.assertEqual(started([]), ({"dev": True}, True))   # no why logs: each signed run is imported
        self.assertEqual(started(["--why", logs]), ({"dev": True, "why": "--why"}, False))   # only --why: start without it
        os.mkdir(os.path.join(self.d, view.WHY_DIR))   # the data dir's why/, read with --why or without: import from it
        for argv in ([], ["--why", logs]):
            self.assertEqual(started(argv), ({"dev": True, "why": os.path.abspath(self.d)}, False))

    def test_a_run_that_fails_at_a_later_checkpoint_takes_back_every_record_it_showed(self):
        """A run that verified at one checkpoint and failed at the next kept its earlier rows on the tape as SIGNED,
        next to a review saying none of its records are shown, and its VERIFIED report and FINDING alerts (counted in
        HIGH ALERTS). They are taken back from the snapshot and the stream; the page drops them on the failed review;
        if the run verifies again it is shown again from its start."""
        verdicts = [VERIFIED, FAILED, VERIFIED]
        feed = self.feed(lambda run_id: verdicts.pop(0))
        self.refresh(feed)
        self.now[0] += view.BACKOFF * 2   # past the CPU budget of the check before (2 s each)
        self.refresh(feed, r1=1)
        snap, streamed = self.served(feed)
        for rows in (snap["records"], streamed):
            self.assertEqual([(r["event"], r.get("analysis"), (r.get("review") or {}).get("verdict")) for r in rows],
                             [("tk_alert", True, "failed")])
        self.assertEqual(feed.verify()[1], ["run r1 of tenant default: FAILED"])
        self.now[0] += view.BACKOFF * 2
        self.refresh(feed, r1=1)
        snap, _ = self.served(feed)
        self.assertEqual([r["v2"]["run_seq"] for r in snap["records"] if not r.get("analysis")], [0, 1, 2, 3])
        if shutil.which("node"):   # the page drops them too, its own report and findings included
            rows = [{"session_id": "r1", "tenant": "default", "analysis": True, "review": {"verdict": "verified"}},
                    {"session_id": "r1", "tenant": "default", "analysis": True, "tape": "FINDING"},
                    {"session_id": "r1", "tenant": "default", "v2": {"run_seq": 0}},
                    {"session_id": "r2", "tenant": "default", "analysis": True, "tape": "FINDING"}]
            self.assertEqual(json.loads(page_js(["accept"], f"""
                let V2 = true, R = null, scope = null, DROPPED = 0, MAXREC = 50000;
                const ALL = [], RUNS = new Map(), document = {{ body: {{ classList: {{ add() {{}} }} }} }};
                const inScope = () => true, ingest = () => {{}}, rebuild = () => {{}}, stopRun = () => {{}}, toastOf = () => {{}}, LOADED = new Map();
                for (const r of {json.dumps(rows)}) accept(r);
                accept({{ session_id: "r1", tenant: "default", analysis: true, review: {{ verdict: "failed" }} }});
                process.stdout.write(JSON.stringify(ALL.map(r => [r.session_id, r.review?.verdict ?? r.tape])));""")),
                [["r2", "FINDING"], ["r1", "failed"]])

    def test_a_flood_of_rows_never_pushes_a_failed_runs_verdict_out_of_the_run_list(self):
        """Past the live cap the oldest rows went, reviews included, and the page never said so: an agent writing
        records pushed a FAILED run out of the run list. Each run's latest review stays in the snapshot."""
        self.recs = {"a": [v2rec(0, "run.registered", {"agent": {"name": "a"}}, "a")]}
        feed = self.feed(lambda run_id: FAILED if run_id == "a" else VERIFIED)
        feed.max_records = 10
        self.refresh(feed)
        self.refresh(feed, b=20)
        snap, _ = self.served(feed)
        self.assertEqual((snap["dropped"], snap["max"]), (13, 10))
        reviews = {r["session_id"]: r["review"]["verdict"] for r in snap["records"] if r.get("review")}
        self.assertEqual(reviews, {"a": "failed", "b": "verified"})
        self.assertEqual(snap["records"][0]["session_id"], "a")   # kept rows come first: they are older
        with mock.patch.object(view, "KEPT_MAX", 1):   # past KEPT_MAX runs, a failed run's verdict goes last
            self.refresh(feed, c=20)
        self.assertEqual(list(feed.kept), [("default", "a")])

    def test_runs_that_grew_are_checked_again_within_a_cpu_budget(self):
        """One watch thread checked every run in full at each checkpoint (5.4 s for 10k records, 27 s for 50k, every
        10 s): a run being written pinned the CPU and the page fell minutes behind. After a check of what a run added,
        no run that grew is checked again for BACKOFF times that check's CPU time, so those checks take at most
        1/(1 + BACKOFF) of a core, each run in turn; a new run's first check is not put off, and a run put off is
        checked once it is due with no store change."""
        feed = self.feed(lambda run_id: VERIFIED)
        self.refresh(feed)
        self.assertEqual((self.checks, feed.due), (["r1"], 1000 + view.EDIT_S))   # when its bytes are hashed again
        self.refresh(feed, r1=1)
        self.assertEqual(self.checks, ["r1", "r1"])   # what it added, 2 s: nothing that grew for BACKOFF x 2 s
        self.refresh(feed, r1=1, r2=1)
        self.assertEqual(self.checks, ["r1", "r1", "r2"])   # r2 is new; r1 waits
        self.assertLessEqual(feed.due, 1004 + view.BACKOFF * 2)
        self.now[0] = 1004 + view.BACKOFF * 2 - 1
        self.refresh(feed)
        self.assertEqual(self.checks, ["r1", "r1", "r2"])
        self.now[0] += 1
        self.refresh(feed)
        self.assertEqual(self.checks, ["r1", "r1", "r2", "r1"])
        with feed.lock:
            self.assertEqual(feed.latest[("default", "r1")]["review"]["records"], 4)
        self.now[0] += view.BACKOFF * 2   # both grew: the one checked longest ago first, so none waits for ever
        self.refresh(feed, r1=1, r2=1)
        self.assertEqual(self.checks[4:], ["r2"])

    def test_the_bytes_kept_to_check_growing_runs_from_are_the_last_checked_runs_up_to_a_cap(self):
        """Every verified run not yet final kept its whole bytes for as long as the viewer ran, to check it from as it
        grew: the signer's own run is never final, and 174 MB of a 682 MB store stayed in memory. The runs checked last
        keep theirs, BUNDLES_MAX bytes in all; a run whose bytes went is read whole from the store at its next check."""
        self.recs = {r: [v2rec(10 * i, "policy.decision", {"tool": "Bash", "decision": "allow"}, r)]
                     for i, r in enumerate("abc")}   # c the newest: checked first
        feed, fake, given = self.feed(lambda run_id: VERIFIED), view.check, []

        def check(reader, tenant, run_id, note, trust, out, memo, kept=None, policy_dir=None):
            given.append((run_id, dict(kept)))
            got = fake(reader, tenant, run_id, note, trust, out, memo)
            kept.update(data=b"x" * 40)   # what it verified
            return got
        with mock.patch.object(view, "check", side_effect=check), mock.patch.object(view, "BUNDLES_MAX", 100, create=True):
            self.refresh(feed)
            self.assertEqual([k[1] for k in feed.bundles], ["b", "a"])   # c's went: 120 bytes in all
            self.now[0] += view.BACKOFF * 2
            self.refresh(feed, c=1)
        self.assertEqual(given[3], ("c", {}))   # read whole
        self.assertEqual([k[1] for k in feed.bundles], ["a", "c"])

    def test_a_run_bigger_than_the_cap_keeps_nothing_and_leaves_the_others_theirs(self):
        """A run over BUNDLES_MAX alone was kept, then every other run's bytes went before its own: the signer's own run
        (174 MB, never final) emptied the cache at each check."""
        self.recs = {r: [v2rec(10 * i, "policy.decision", {"tool": "Bash", "decision": "allow"}, r)]
                     for i, r in enumerate("ab")}   # b the newest: checked first, then a
        feed, fake = self.feed(lambda run_id: VERIFIED), view.check

        def check(reader, tenant, run_id, note, trust, out, memo, kept=None, policy_dir=None):
            got = fake(reader, tenant, run_id, note, trust, out, memo)
            kept.update(data=b"x" * (400 if run_id == "a" else 40))   # a alone is past the cap
            return got
        with mock.patch.object(view, "check", side_effect=check), mock.patch.object(view, "BUNDLES_MAX", 100, create=True):
            self.refresh(feed)
        self.assertEqual([k[1] for k in feed.bundles], ["b"])

    def test_the_newest_runs_are_checked_first_and_a_refresh_leaves_the_rest_to_the_next(self):
        """On start the viewer checked every run of the store, oldest first, in one pass (minutes for a big store): the
        run being written showed last, and its new records waited for the whole pass. The newest run is checked first,
        and a refresh starts no check past REFRESH_S, so the next reads the store again first."""
        for i, run in enumerate("abcd"):
            self.recs[run] = [v2rec(10 + i, "run.registered", {"agent": {"name": run}}, run)]
        feed = self.feed(lambda run_id: VERIFIED)
        self.refresh(feed)
        self.assertEqual(self.checks, ["d", "c", "b"])   # 2 s each: a fourth would start past REFRESH_S
        self.assertLessEqual(feed.due, self.now[0])   # the rest at once
        self.recs["d"].append(v2rec(20, "policy.decision", {"tool": "Bash", "decision": "allow"}, "d"))
        self.refresh(feed)
        self.assertEqual(self.checks[3:], ["d", "a", "r1"])

    def test_runs_older_than_the_live_view_show_their_verdict_not_rows_that_push_newer_ones_out(self):
        """Checked newest first, a store's older runs pushed the newest runs' rows out of the live view, and every row
        of every run went down the event stream on start (433,671 rows, 420 MB, for a 430k-record store). Once rows
        have left the view, a run older than every record it holds shows only its review (its rows read on demand:
        /api/rows), with no graph and no content read for it."""
        self.recs, asked, imported = {}, [], []
        for i, run in enumerate("abc"):   # c is the newest
            self.recs[run] = [v2rec(100 * i + k, "policy.decision", {"tool": "Bash", "decision": "allow",
                                                                     "args_commitment": "c"}, run) for k in range(6)]
        feed = self.feed(lambda run_id: VERIFIED, content=lambda run_id, recs: asked.append(run_id) or {},
                         on_run=lambda tenant, run_id, recs, reasons: imported.append(run_id))
        feed.max_records = 10
        self.refresh(feed)
        self.assertEqual(self.checks, ["c", "b", "a"])
        with feed.lock:   # the newest ten: c's last row and report, b's six rows and report, and a's report alone
            self.assertEqual([(r["session_id"], r.get("tape")) for r in feed.records],
                             [("c", None), ("c", "VERIFY")] + [("b", None)] * 6 + [("b", "VERIFY"), ("a", "VERIFY")])
            self.assertEqual(feed.records[-1]["review"]["verdict"], "verified")
        self.assertEqual(asked, ["c", "b"])
        self.assertTrue(wait_for(lambda: sorted(imported) == ["b", "c"], 5))
        self.assertFalse(wait_for(lambda: "a" in imported, 0.3))

    def test_after_a_store_change_each_run_waits_its_turn_reading_rechecking_never_its_old_verdict(self):
        """When the store's bytes changed every run was marked to check again, newest first, in 5 s slices, keeping
        its VERIFIED meanwhile: with the bytes changing more often than a pass takes, the oldest run, the edited one,
        stayed VERIFIED for as long as that went on (42 changes in 61 s). A run waiting for its re-check reads
        re-checking (pending) from the change on; one waiting keeps its place at the next change, behind the runs
        that waited before it, so each gets its turn."""
        self.recs = {r: [v2rec(10 * i + k, "policy.decision", {"tool": "Bash", "decision": "allow"}, r)
                         for k in range(2)] for i, r in enumerate("abcdefghij")}   # j the newest
        feed = self.feed(lambda run_id: VERIFIED)
        for _ in range(4):
            self.refresh(feed)
        self.assertEqual(sorted(self.checks), list("abcdefghij"))
        self.checks.clear()
        self.fake.changed.return_value = [(0, 10 ** 6)]   # every run's records changed, at every refresh from now
        self.refresh(feed)
        self.assertEqual(self.checks, ["j", "i", "h"])   # 2 s each: REFRESH_S
        with feed.lock:
            self.assertEqual({k[1]: x["review"]["verdict"] for k, x in feed.latest.items()},
                             {**dict.fromkeys("abcdefg", "pending"), **dict.fromkeys("hij", "verified")})
        for _ in range(3):
            self.refresh(feed)
        self.assertEqual(self.checks[:10], list("jihgfedcba"))   # each in turn, the oldest too

    def test_runs_checked_again_after_a_store_change_take_turns_at_half_a_core(self):
        """After a change of the store's bytes every run it touched (every run, for a key record's) was checked again
        back to back at a full core: about 7 CPU-minutes for a large store, which anyone who can write the store can
        start again. Each re-check is followed by a pause as long as it took, as each first check is; until its turn a
        run reads re-checking."""
        self.recs = {r: [v2rec(10 * i, "policy.decision", {"tool": "Bash", "decision": "allow"}, r)]
                     for i, r in enumerate("abc")}   # c the newest
        feed = self.feed(lambda run_id: VERIFIED)
        self.refresh(feed)
        self.checks.clear()
        self.fake.changed.return_value = [(0, 10 ** 6)]   # every run's records changed
        with mock.patch.object(view, "PACE", 1):
            self.refresh(feed)
            self.fake.changed.return_value = []
            self.assertEqual((self.checks, feed.due), (["c"], self.now[0] + 2))   # 2 s: b waits 2 s
            with feed.lock:
                self.assertEqual([feed.latest[("default", r)]["review"]["verdict"] for r in "ab"], ["pending"] * 2)
            self.refresh(feed)
            self.assertEqual(self.checks, ["c"])
            self.now[0] += 2
            self.refresh(feed)
        self.assertEqual(self.checks, ["c", "b"])

    def test_runs_waiting_for_a_re_check_are_out_of_the_chain_count_and_the_badge_says_so(self):
        """/api/verify counted a run waiting for its re-check (its bytes changed after they were read) among the
        records verified and said ok, so the page showed a green CHAIN ✓ while it read RE-CHECKING. Such runs are out
        of the count, the badge is not ok while one waits, and the page says the runs are being checked again."""
        feed = self.feed(lambda run_id: VERIFIED)
        self.refresh(feed)
        self.assertEqual(feed.verify(), (2, [], None))
        self.fake.update.return_value, self.fake.changed.return_value = True, [(0, 2)]   # r1's lines rewritten in place
        with mock.patch.object(view, "REFRESH_S", -1):   # no check starts in this refresh
            self.refresh(feed)
        self.assertEqual(feed.verify(), (0, ["1 run(s) being checked again: the store's bytes changed after the viewer "
                                             "read them"], None))
        if not shutil.which("node"):
            self.skipTest("needs node to run the page's renderTop()")
        with feed.lock:
            review = feed.latest[("default", "r1")]["review"]
        chain = json.loads(page_js(["renderTop", "filterChips"], f"""
            const el = {{}}, $ = id => el[id] ??= {{ classList: {{ toggle() {{}} }} }};
            const document = {{ URL: "http://127.0.0.1/", body: {{ classList: {{ toggle() {{}} }} }} }};
            let mode = "live", liveOk = true, liveErr = "", SOURCE = "", STOPPED = "", ENDED = "";
            const BOOT = null, V2 = true, scope = null, F = {{}}, TZ = "UTC", nowTs = () => 0, esc = s => s, put = () => {{}};
            const RUNS = new Map([["r1", {json.dumps(review)}], ["r2", {{ verdict: "verified" }}]]);
            const chainState = {{ ok: false, n: 0, detail: "" }};
            renderTop();
            process.stdout.write(JSON.stringify([el.chain.textContent, el.chain.className]));"""))
        self.assertEqual(chain, ["CHAIN … 1 OF 2 RUNS RE-CHECKING", "chain"])

    def test_on_start_each_runs_first_check_is_followed_by_a_pause_as_long_as_it_took(self):
        """The first pass over a 430k-record store held a core at 100% for seven minutes. After a run's first check no
        other run's first check starts for PACE times its CPU time (every record is still checked before its run reads
        VERIFIED; until then /api/verify counts it as not checked yet). The watcher is not paused: it reads the store
        meanwhile (an edit shows), checks what runs added, and is due again when the pause ends."""
        for i, run in enumerate("abc"):
            self.recs[run] = [v2rec(10 + i, "run.registered", {"agent": {"name": run}}, run)]
        feed = self.feed(lambda run_id: VERIFIED)
        with mock.patch.object(view, "PACE", 1):
            self.refresh(feed)
            self.assertEqual((self.checks, feed.due, feed.checking()), (["c"], 1004, 3))   # 2 s: b waits 2 s more
            self.recs["c"].append(v2rec(20, "policy.decision", {"tool": "Bash", "decision": "allow"}, "c"))
            reads = self.fake.changed.call_count
            self.refresh(feed)   # at 1002, in the pause
        self.assertEqual(self.checks, ["c", "c", "b"])   # what c added at once; b once the pause ended (1004)
        self.assertGreater(self.fake.changed.call_count, reads)   # the store's newest bytes hashed meanwhile

    def test_a_growing_runs_graph_is_imported_again_no_sooner_than_backoff_times_its_last_import(self):
        """A run's graph is imported whole each time it grows (4.7 s for 20k records, on a thread holding the CPU the
        checks need): it is imported again no sooner than MIRROR_BACKOFF times its last import's time, and a run that
        failed loses its graph at once."""
        imported, key = [], ("default", "r1")

        def on_run(tenant, run_id, records, reasons):
            self.now[0] += 2   # each import takes 2 s
            imported.append(records)
        feed = self.feed(lambda run_id: VERIFIED, on_run=on_run)

        def mirror(records, advance=0):
            with feed._mlock:
                self.now[0] += advance
                feed._mirror[key] = records
                feed._mlock.notify()
        mirror([1])
        self.assertTrue(wait_for(lambda: imported == [[1]], 5))
        mirror([2])
        self.assertFalse(wait_for(lambda: len(imported) > 1, 0.3))
        mirror(None)
        self.assertTrue(wait_for(lambda: imported == [[1], None], 5))
        mirror([3], advance=view.MIRROR_BACKOFF * 2)
        self.assertTrue(wait_for(lambda: imported == [[1], None, [3]], 5))

    def test_a_runs_graph_goes_when_its_rows_leave_the_live_view(self):
        """Each verified run's graph (its import, and the why server's analysis of it) stayed for the server's life,
        some 3.4 KiB a record: a 30k-call run peaked at 1.45 GB. A run whose rows left the live view loses its graph, as
        a run that fails does, so the why dir and the why server's cache hold the runs on the live view only."""
        why = os.path.join(self.d, "why")
        os.makedirs(why)
        store = Store(why, out=WhyFeed(), ingest=False)
        feed = self.feed(lambda run_id: VERIFIED, on_run=functools.partial(view.mirror_run, why))
        feed.max_records = 100
        for i in range(50):
            run = f"run{i}"
            at = {"log_id": "l", "tenant": "default"}   # what an import reads
            self.recs[run] = [v2rec(0, "run.registered", {"agent": {"name": run}}, run, **at)] + [
                v2rec(k, "policy.decision", {"tool": "Bash", "decision": "allow", "tool_use_id": f"c{k}",
                                             "policy_hash": "sha256:p", "rule_ids": []}, run, **at)
                for k in range(1, 6)]
            self.refresh(feed)
            store.scan(announce=False)
        live = {os.path.basename(_target(why, k[1], k[0])) for k in feed.latest if k[1] != "r1"}
        self.assertTrue(10 < len(live) < 20, live)
        self.assertTrue(wait_for(lambda: set(os.listdir(why)) == live, 10), (sorted(os.listdir(why)), sorted(live)))
        store.scan(announce=False)
        self.assertEqual(set(store._cache), {os.path.join(why, n) for n in live})
        self.assertEqual(set(feed.signed_runs), set(feed.latest))   # the join's records: the runs on the live view

    def test_a_clock_stepped_back_still_checks_a_run_again(self):
        """RECHECK_S and BACKOFF were timed by the wall clock: after it stepped back (an NTP step, a manual change), an
        edited run stayed VERIFIED for the step plus RECHECK_S. The store's bytes are hashed again (EDIT_S) by the
        monotonic clock."""
        verdicts = [VERIFIED, FAILED]
        feed = self.feed(lambda run_id: verdicts.pop(0))
        self.refresh(feed)
        wall = self.now[0] - 3600
        self.clock.time = lambda: wall   # the wall clock steps back an hour; the monotonic one goes on
        self.fake.changed.return_value = [(0, 2)]   # an edit in place of r1's lines, among appends
        self.now[0] += view.EDIT_S
        self.refresh(feed)
        self.assertEqual(self.checks, ["r1", "r1"])
        with feed.lock:
            self.assertEqual(feed.records[-1]["review"]["verdict"], "failed")

    def test_a_run_that_did_not_grow_is_checked_again_when_its_store_is_edited_and_adds_no_rows_while_unchanged(self):
        """A run was checked only when it grew, so an edit of records already shown stayed VERIFIED until a restart. A
        file store whose bytes changed (hashed again every EDIT_S, at once when written to without growing) has every
        run checked again; while they are unchanged, none is (checking each run every RECHECK_S checked the whole
        store every five minutes)."""
        verdicts = [VERIFIED, VERIFIED, FAILED]
        feed = self.feed(lambda run_id: verdicts.pop(0))
        self.refresh(feed)
        rows = len(feed.records)
        self.assertEqual({k[1]: len(v) for k, v in feed.signed_runs.items()}, {"r1": len(self.recs["r1"])})
        self.now[0] += view.RECHECK_S
        self.refresh(feed)
        self.assertEqual(self.checks, ["r1"])   # its bytes unchanged: not checked again
        self.fake.update.return_value, self.fake.changed.return_value = True, [(0, 2)]   # r1's lines rewritten in place
        self.refresh(feed)
        with feed.lock:   # re-checking (never its old verdict) until checked again: the same verdict, no record rows
            self.assertEqual([r["review"]["verdict"] for r in feed.records[rows:]], ["pending", "verified"])
            self.assertEqual(feed.records[rows]["review"]["integrity"],
                             "RE-CHECKING: the store's bytes changed after they were read")
        self.assertEqual(self.checks, ["r1", "r1"])
        self.fake.update.return_value, self.fake.changed.return_value = False, []
        rows = len(feed.records)
        self.now[0] += view.RECHECK_S
        self.refresh(feed)
        self.assertEqual((self.checks, len(feed.records)), (["r1", "r1"], rows))   # unchanged since: nothing
        self.fake.changed.return_value = [(0, 2)]
        self.refresh(feed)
        with feed.lock:
            self.assertEqual(feed.records[-1]["review"]["verdict"], "failed")
            self.assertTrue(all(r is observe.RETRACTED for r in feed.records[:-1]))   # every row of it taken back
            self.assertEqual(feed.signed_runs, {})   # and the why server's join of it

    def test_a_run_whose_check_raises_says_not_checked_and_every_other_run_is_still_checked(self):
        """An error checking one run escaped the watch thread and ended it: no run was checked again. That run gets a
        "not checked" row and is tried again as a run that did not grow; the others are checked as before. A pending
        run whose unverified first record names no agent object (a store edit) raised AttributeError the same way."""
        self.recs["bad"] = [v2rec(0, "run.registered", {"agent": {"name": "bad"}}, "bad")]
        self.recs["edited"] = [v2rec(10 ** 7, "run.registered", {"agent": "x"}, "edited")]   # no note covers it yet
        feed = self.feed(lambda run_id: VERIFIED)
        real = feed.tr.feed

        def translate(rec):
            if rec["event"]["run_id"] == "bad":
                raise TypeError("unhashable type: 'list'")
            return real(rec)
        with mock.patch.object(feed.tr, "feed", side_effect=translate):
            self.refresh(feed)
        reviews = {r["session_id"]: r["review"] for r in feed.records if r.get("review")}
        self.assertEqual({k: (v["verdict"], v["agent"]) for k, v in reviews.items()},
                         {"r1": ("verified", "a"), "bad": ("error", None), "edited": ("pending", None)})
        [row] = [r for r in feed.records if r.get("session_id") == "bad"]
        self.assertEqual(row["title"], "RUN bad · NOT CHECKED: error")
        self.assertIn("TypeError: unhashable type: 'list'", row["text"])
        self.assertEqual(feed.verify()[1], ["run bad of tenant default: NOT CHECKED (error)"])
        self.refresh(feed)
        self.assertEqual(self.checks, ["r1", "bad"])   # not tried again at once
        self.now[0] += view.RECHECK_S
        self.refresh(feed)
        self.refresh(feed)
        self.assertEqual(self.checks[2:], ["bad"])   # tried again; r1, verified, only when its store's bytes change
        self.assertEqual(feed.latest[("default", "bad")]["review"]["verdict"], "verified")
        self.assertEqual(feed.verify()[1], [])

    def test_a_watch_that_ends_stops_the_page_saying_live(self):
        """Had the watch thread ended, no run would be checked again while the page went on saying LIVE: the viewer
        says verification stopped (/api/verify's `stopped`, and a problem), and the page shows STOPPED, not LIVE."""
        class Ended(BaseException):
            pass
        with mock.patch.object(view, "read_vkeys", return_value=[]), \
                mock.patch.object(view.StoreFeed, "refresh", side_effect=Ended("out of memory")), \
                mock.patch.object(threading, "excepthook", lambda args: None):
            feed = store_feed(self, self.cfg)
            self.assertTrue(wait_for(lambda: not feed.threads[-1].is_alive(), 5))
        self.assertEqual(feed.stopped, "verification stopped (Ended: out of memory): no run is checked until tracekit "
                                       "view restarts")
        self.assertEqual(feed.verify()[1], [feed.stopped])
        srv = view.server(feed, "127.0.0.1", 0, "t0k")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request("GET", "/api/verify", headers={"Authorization": "Bearer t0k"})
        self.assertEqual(json.loads(c.getresponse().read())["stopped"], feed.stopped)
        if not shutil.which("node"):
            self.skipTest("needs node to run the page's renderTop()")
        top = json.loads(page_js(["renderTop", "filterChips"], f"""
            const el = {{}}, $ = id => el[id] ??= {{ classList: {{ toggle() {{}} }} }};
            const document = {{ URL: "http://127.0.0.1/", body: {{ classList: {{ toggle() {{}} }} }} }};
            let mode = "live", liveOk = true, liveErr = "", SOURCE = "", STOPPED = {json.dumps(feed.stopped)}, ENDED = "";
            const BOOT = null, V2 = true, scope = null, RUNS = new Map(), F = {{}}, TZ = "UTC", nowTs = () => 0;
            const chainState = {{ ok: false, n: 0, detail: "" }}, esc = s => s, put = () => {{}};
            renderTop();
            process.stdout.write(JSON.stringify([el.mode.textContent, el.lost.hidden, el.lost.textContent,
                                                 el.chain.textContent]));"""))
        self.assertEqual(top, ["STOPPED", False, feed.stopped, "✗ VERIFICATION STOPPED"])


class BoundedState(unittest.TestCase):
    """What a long-running viewer keeps per run, approval or session stays bounded however many it sees."""

    def test_the_translators_per_run_and_per_approval_maps_are_bounded(self):
        from tracekit import observe
        cap = 100
        with mock.patch.object(observe, "MAX_RUNS_KEPT", cap):
            t1, t2 = observe.Translator(), view.Translator()
            for i in range(cap * 10):
                run = f"run-{i}"
                t1.feed({"hash": "h", "event": {"run_id": run, "type": "run.start", "ts": "2026-10-12T00:00:00Z",
                                                "agent_id": f"child-{i}", "data": {"cwd": "/w", "agent": {"name": "a"}}}})
                for typ, data in (("run.registered", {"agent": {"name": "a"}}),
                                  ("approval.request", {"approval_id": f"apr-{i}", "binding": {"tool": "pay"}}),
                                  ("approval.suggested", {"approval_id": f"apr-{i}", "decision": "approve"})):
                    t2.feed({"hash": "h", "event": {"run_id": run, "type": typ, "ts": "2026-10-12T00:00:00Z",
                                                    "seq": i, "run_seq": 0, "data": data}})
        for name in ("cwd", "agent_names", "seen_agents"):
            self.assertLessEqual(len(getattr(t1, name)), cap, name)
        for name in ("agent_names", "requests", "suggested"):
            self.assertLessEqual(len(getattr(t2, name)), cap, name)

    def test_the_store_feed_keeps_its_newest_records(self):
        feed = types.SimpleNamespace(records=[], base=0, max_records=100, latest={}, kept=collections.OrderedDict(),
                                     on_run=None)
        for i in range(1000):
            feed.records.append({"seq": i})
            view.StoreFeed._trim(feed)
        self.assertEqual((len(feed.records), feed.base, feed.records[0]["seq"]), (100, 900, 900))

    def test_expired_sessions_are_evicted_before_live_ones(self):
        login = view.OidcLogin.__new__(view.OidcLogin)
        login._lock, login._sessions, now = threading.Lock(), collections.OrderedDict(), [1000.0]
        login.clock = lambda: now[0]
        with mock.patch.object(view, "SESSIONS_MAX", 4):
            login._keep("live", {"until": 5000})
            for i in range(3):
                login._keep(f"old-{i}", {"until": 1500})
            now[0] = 2000   # the three old ones have expired
            login._keep("new", {"until": 9000})
            login._keep("newer", {"until": 9000})
        self.assertEqual(list(login._sessions), ["live", "new", "newer"])


class ContentNeedsAStore(unittest.TestCase):
    """`--content` opened a signer over --data-dir before anything checked it, and a signer creates a store where there
    is none: a mistyped path got a new store with its own key and read as an empty one (#1421)."""

    def commands(self, *extra):
        from tracekit import cli
        return (("tracekit report", lambda d: cli.main(["report", "--data-dir", d, "--content", *extra])),
                ("tracekit view", lambda d: view.main(["--data-dir", d, "--content", *extra])),
                ("tracekit diff", lambda d: cli.main(["diff", "run-a", "run-b", "--data-dir", d, "--content", *extra])))

    def run_command(self, main, d):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = main(d)
        return code, err.getvalue().splitlines()[-1]

    def test_a_missing_data_dir_is_refused_and_not_created(self):
        import tempfile
        parent = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, parent, True)
        nope = os.path.join(parent, "no-such-store")
        for purpose, main in self.commands():
            with self.subTest(purpose):
                self.assertEqual(self.run_command(main, nope), (1, f"{purpose}: no signer data dir at {nope}"))
                self.assertFalse(os.path.exists(nope))

    def test_a_folder_without_a_store_is_refused_and_left_empty(self):
        import tempfile
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        for purpose, main in self.commands():
            with self.subTest(purpose):
                self.assertEqual(self.run_command(main, empty),
                                 (1, f"{purpose}: {empty} has no log.vkey yet: start the signer once"))
                self.assertEqual(os.listdir(empty), [])

    def test_a_pinned_log_vkey_does_not_skip_the_folder_check(self):
        """With --log-vkey nothing reads the folder's own log.vkey, so only the folder check refuses an empty one."""
        import tempfile
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        pin = checkpoint.vkey("tracekit.local/pinned", checkpoint.ED25519, bytes(32))
        for purpose, main in self.commands("--log-vkey", pin):
            with self.subTest(purpose):
                self.assertEqual(self.run_command(main, empty),
                                 (1, f"{purpose}: {empty} has no log.vkey yet: start the signer once"))
                self.assertEqual(os.listdir(empty), [])


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "the store's signer is served on a Unix socket")
class DemoStoreContent(unittest.TestCase):
    def test_a_kept_demo_store_shows_a_blocked_calls_command_through_a_signed_read(self):
        """`tracekit view --data-dir` of a demo store read no content, so every call read "command not recorded"; with
        --content a same-user signer opened over the store serves content_get, and each read is a signed record."""
        from tracekit import demo_server
        from tracekit.storage.file import FileReader
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            demo_server.main(keep=True)
        data = os.path.join(re.search(r"^kept (\S+)", out.getvalue(), re.M)[1], "data")
        self.addCleanup(shutil.rmtree, os.path.dirname(data), True)
        def records(kind):
            reader = FileReader(os.path.join(data, "store"))
            return [r for tenant, rid in reader.runs for r in reader.iter_run(tenant, rid) if r["event"]["type"] == kind]
        denied = [r for r in records("policy.decision") if r["event"]["data"]["decision"] == "deny"]
        self.assertTrue(denied)
        got = view.store_content_source(data)(denied[0]["event"]["run_id"], denied)
        self.assertIn("cat ~/.aws/credentials", [c.get("command") for c in got.values()])
        read = records("content.accessed")
        self.assertTrue(read)   # the read is a signed record in the store

    def test_a_store_whose_signer_runs_is_never_opened_by_a_second_one(self):
        """The store's lock refuses a second signer: --content then shows no command and says how to see them."""
        import tempfile
        from tracekit.signer import service as svc
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        running = svc.SignerService(d, isolation="same-user", fsck_every_s=0)
        self.addCleanup(running.close)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(view.store_content_source(d))
        self.assertIn("tracekit view --dev", err.getvalue())

    def kept_demo_store(self):
        from tracekit import demo_server
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            demo_server.main(keep=True)
        data = os.path.join(re.search(r"^kept (\S+)", out.getvalue(), re.M)[1], "data")
        self.addCleanup(shutil.rmtree, os.path.dirname(data), True)
        return data

    def edit_record(self, data, seq, rehash=False):
        """Set the ts of record `seq` of the store, keeping its hash (the record no longer matches it) or, with
        `rehash`, setting the hash to the new event's (the record matches, the signer's checkpoint doesn't)."""
        path = os.path.join(data, "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        rec = json.loads(lines[seq])
        rec["event"]["ts"] = "2001-01-01T00:00:00.000000Z"
        if rehash:
            rec["hash"] = canon_hash(rec["event"])
        lines[seq] = json.dumps(rec, separators=(",", ":"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def serve_content(self, data):
        """(exit code, stderr, the spy on store_content_source) of `tracekit view --data-dir --content` over `data`."""
        srv = mock.Mock(server_address=("127.0.0.1", 1))
        srv.serve_forever.side_effect = KeyboardInterrupt
        registered, err = [], io.StringIO()
        with mock.patch.object(view.atexit, "register", side_effect=lambda f, *a: a and registered.append(a)), \
                mock.patch.object(view, "server", return_value=srv), mock.patch.object(view.signal, "signal"), \
                mock.patch.object(view.StoreFeed, "_watch", lambda feed: None), \
                mock.patch.object(view.StoreFeed, "_mirrors", lambda feed: None), \
                mock.patch.object(view.Store, "watch"), mock.patch.object(view.Store, "stop"), \
                mock.patch.object(view, "store_content_source", wraps=view.store_content_source) as source, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = view.main(["--data-dir", data, "--content"])
        for a in registered:
            self.addCleanup(shutil.rmtree, a[0], True)
        return code, err.getvalue(), source

    def test_a_store_the_signer_refuses_is_served_without_commands_and_says_why(self):
        """A store whose last record was edited fails the signer's replay: `--content` ended in a StorageCorrupt
        traceback. It reads commands for no run, the viewer serves its page, and stderr says why."""
        data = self.kept_demo_store()
        self.edit_record(data, -1)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(view.store_content_source(data))   # if the store is edited after the check
        for want in ("tracekit view: the store's signer won't open it (seq ", "so commands aren't shown",
                     "tracekit signer fsck"):
            self.assertIn(want, err.getvalue())
        code, err, _ = self.serve_content(data)
        self.assertEqual(code, 0)
        self.assertIn("tracekit view: the store has an edited record, so commands aren't shown; "
                      "run `tracekit signer fsck` to see it\n", err)
        self.assertNotIn("Traceback", err)
        with open(os.path.join(data, "store", "records.jsonl"), encoding="utf-8") as f:
            self.assertNotIn("content.accessed", f.read())

    def served_after_an_edit_before_its_snapshot(self, rehash):
        """The stderr of `tracekit view --data-dir --content` over a demo store whose record 12 was edited: no signer
        is opened over it, and no file of the data dir (lock and witnessed.json too) is touched."""
        data = self.kept_demo_store()
        self.edit_record(data, 12, rehash)
        newest = max(int(n.split(".")[0]) for n in os.listdir(os.path.join(data, "store", "snapshots")))
        self.assertLess(12, newest - 1)   # the replay doesn't reach the edit
        def whole():
            return {os.path.join(d, n): pathlib.Path(d, n).read_bytes() for d, _, names in os.walk(data) for n in names}
        before = whole()
        code, err, source = self.serve_content(data)
        self.assertEqual(code, 0)
        source.assert_not_called()
        self.assertNotIn("Traceback", err)
        self.assertEqual(whole(), before)
        return err

    def test_a_store_with_an_edited_record_before_its_snapshot_is_never_opened_by_a_signer(self):
        """The signer's replay starts from the newest snapshot and re-checks only its last record: an edit before that
        wasn't seen, so `--content` read the commands of the runs that verify and signed a content.accessed for each
        onto a store with an edited record. The viewer checks the store once at startup and opens no signer."""
        self.assertIn("tracekit view: the store has an edited record, so commands aren't shown; "
                      "run `tracekit signer fsck` to see it\n", self.served_after_an_edit_before_its_snapshot(False))

    def test_a_store_whose_record_was_edited_and_rehashed_is_never_opened_by_a_signer(self):
        """The edit's hash is rewritten too: every record matches its own hash, and only the records' hashes against
        the signer's newest checkpoint give it away, the check `tracekit report` makes."""
        err = self.served_after_an_edit_before_its_snapshot(True)
        self.assertIn("tracekit view: the store failed its check (", err)
        self.assertIn("so commands aren't shown; run `tracekit signer fsck` to see it\n", err)

    def test_a_store_whose_signer_runs_still_reads_through_it_with_content(self):
        """The store check doesn't stand in the way of a store whose own signer is running: it has a log.vkey, so
        `report --content` goes on as before, through the running signer (#1421)."""
        import tempfile
        from tracekit import cli
        from tracekit.signer import service as svc
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        running = svc.SignerService(d, isolation="same-user", fsck_every_s=0)
        self.addCleanup(running.close)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["report", "--data-dir", d, "--content"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn(f"tracekit report: a signer is running on {d}", err.getvalue())
        self.assertNotIn("no log.vkey", err.getvalue())

    def test_content_only_reads_leave_closing_run_for_own_signer_with_observer_coverage(self):
        """Opening a store with store_content_source or `tracekit report --data-dir --content` writes no records when
        no content is read, adds only N `content.accessed` records for N reads (leaving a closing run, `meta("origin")`,
        `approvals/`, and `snapshots/` untouched), and lets the store's own signer finalise the run with observer
        coverage afterwards."""
        import tempfile
        from tracekit import report as weekly
        from tracekit.identity.base import CallerIdentity
        from tracekit.storage.file import FileReader

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        me = CallerIdentity("uid", str(os.getuid()), True)
        obs = CallerIdentity("mtls", "spiffe://acme/egress", True)
        auth = {svc._dev_identity(): sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ}),
                "mtls:spiffe://acme/egress": ["observe_effect"]}
        pol = Engine({"tools": {"Bash": "shell"},
                      "deny": [{"id": "T-FORCE", "tool": "Bash", "pattern": "git push --force"}]})
        custom_origin = "example.test/store-1391"

        def all_records():
            reader = FileReader(os.path.join(d, "store"))
            return sorted((r for tenant, rid in reader.runs for r in reader.iter_run(tenant, rid)),
                          key=lambda r: r["event"]["seq"])

        def read_meta_origin():
            st = FileStorage(os.path.join(d, "store"))
            try:
                return st.meta("origin")
            finally:
                st.close()

        def snaps():
            p = os.path.join(d, "store", "snapshots")
            return sorted((name, os.path.getsize(os.path.join(p, name))) for name in os.listdir(p)) if os.path.isdir(p) else []

        def open_own():
            return svc.SignerService(d, policy=pol, isolation="same-user", fsck_every_s=0,
                                     grace_s=120, idle_s=3600, observe_grace_s=120, origin=custom_origin,
                                     content={"retain": True, "retention_days": 90}, authorize=auth)

        # Create a run with two vaulted shell decisions, then close it after a checkpoint while still inside grace_s.
        own = open_own()
        try:
            own.call(obs, "observe_effect", {"request_id": "obs-0", "instance": "obs-1", "effects": []})
            run = own.call(me, "register_run", {"request_id": "reg-1", "agent": {"name": "demo-agent"}})
            for seq, (tcid, cmd) in enumerate((("c1", "git status"), ("c2", "git push --force origin main"))):
                own.call(me, "decide", {"request_id": f"dec-{seq}", "run_id": run["run_id"],
                                        "run_token": run["run_token"], "stream": "main", "client_seq": seq,
                                        "tool_call_id": tcid, "tool": "Bash", "args_source": "parsed",
                                        "args": {"command": cmd}})
            own.checkpoint()
            own.call(me, "close_run", {"request_id": "cls-1", "run_id": run["run_id"],
                                       "run_token": run["run_token"]})
            # Push closing_at 15s into the past (past default GRACE_S=5s, well inside grace_s=120s) before snapshot.
            own.log.runs[("default", run["run_id"])]["closing_at"] = time.monotonic() - 15.0
            own.checkpoint()
        finally:
            own.close()

        # Leave a synthetic file in approvals/ to prove content_only does not prune _args_dir.
        leftover = os.path.join(d, "approvals", "unreferenced-1391")
        with open(leftover, "wb") as f:
            f.write(b"keep")

        before = all_records()
        before_origin = read_meta_origin()
        before_snaps = snaps()
        self.assertEqual(before_origin, custom_origin)
        self.assertTrue(before_snaps)
        self.assertFalse([r for r in before if r["event"]["type"] == "run.final"])

        # 1. Reading NO content via store_content_source leaves record count and store state unchanged.
        src0 = view.store_content_source(d)
        self.assertIsNotNone(src0)
        src0.close()
        self.assertEqual(len(all_records()), len(before))
        self.assertEqual(read_meta_origin(), before_origin)
        self.assertEqual(snaps(), before_snaps)
        self.assertTrue(os.path.exists(leftover))

        # 2. `tracekit report --data-dir DIR --content` over a window with no reads leaves record count unchanged.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = weekly.main(["--data-dir", d, "--content", "--since", "2020-01-01", "--until", "2020-01-02"])
        self.assertEqual(code, 0)
        self.assertEqual(len(all_records()), len(before))

        # 3. N=2 reads via store_content_source add exactly 2 content.accessed records and nothing else.
        decs = sorted([r for r in before if r["event"]["type"] == "policy.decision"],
                      key=lambda r: r["event"]["run_seq"])
        self.assertEqual(len(decs), 2)
        src = view.store_content_source(d)
        self.addCleanup(src.close)
        got1 = src(run["run_id"], [decs[0]])
        got2 = src(run["run_id"], [decs[1]])
        src.close()
        self.assertEqual([c["command"] for c in got1.values()], ["git status"])
        self.assertEqual([c["command"] for c in got2.values()], ["git push --force origin main"])

        after_viewer = all_records()
        added_viewer = after_viewer[len(before):]
        self.assertEqual(len(added_viewer), 2)
        self.assertEqual([r["event"]["type"] for r in added_viewer], ["content.accessed", "content.accessed"])
        self.assertEqual(read_meta_origin(), before_origin)
        self.assertEqual(snaps(), before_snaps)
        self.assertTrue(os.path.exists(leftover))
        self.assertFalse([r for r in after_viewer if r["event"]["type"] == "run.final"])

        # 4. `tracekit report --data-dir DIR --content --json` reads commands and adds only content.accessed records.
        rep_out = io.StringIO()
        with contextlib.redirect_stdout(rep_out):
            code = weekly.main(["--data-dir", d, "--content", "--json"])
        self.assertEqual(code, 0)
        rep = json.loads(rep_out.getvalue())
        self.assertEqual(rep["store"]["verdict"], "verified")
        self.assertEqual(rep["work"]["shell_calls"]["read"], 2)
        after_report = all_records()
        added_report = after_report[len(after_viewer):]
        self.assertTrue(added_report)
        self.assertTrue(all(r["event"]["type"] == "content.accessed" for r in added_report))
        self.assertFalse([r for r in after_report if r["event"]["type"] == "run.final"])
        self.assertEqual(read_meta_origin(), before_origin)
        self.assertEqual(snaps(), before_snaps)
        self.assertTrue(os.path.exists(leftover))

        # 5. Reopening the store's own signer still lets the egress observer report and finalises the closing run.
        own2 = open_own()
        try:
            obs_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
            own2.call(obs, "observe_effect", {
                "request_id": "obs-1", "instance": "obs-1",
                "effects": [{"kind": "net", "host": "api.example.com", "port": 443, "bytes_out": 10, "bytes_in": 20,
                             "connections": 1, "first_ts": obs_ts, "last_ts": obs_ts,
                             "run_id": run["run_id"], "run_token": run["run_token"]}]})
            own2.sweep(time.monotonic() + 125.0)
            own2.checkpoint()
        finally:
            own2.close()

        final_recs = [r for r in all_records() if r["event"]["run_id"] == run["run_id"]]
        self.assertTrue(any(r["event"]["type"] == "effect.observed" for r in final_recs))
        finals = [r for r in final_recs if r["event"]["type"] == "run.final"]
        self.assertEqual(len(finals), 1)
        sec_out = io.StringIO()
        with contextlib.redirect_stdout(sec_out):
            sec_code = weekly.main(["--data-dir", d, "--security"])
        self.assertEqual(sec_code, 0)
        self.assertIn("an egress observer or kernel sensor reported in 1 of 1 runs", sec_out.getvalue())

    def test_content_only_preserves_content_past_default_retention_inside_stores_own(self):
        """Content older than the default retention (30 days) but inside the store's own longer retention (90 days)
        must not be expired when store_content_source or a content_only SignerService reads the store."""
        import tempfile
        from tracekit.identity.base import CallerIdentity
        from tracekit.storage.file import FileReader

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        me = CallerIdentity("uid", str(os.getuid()), True)
        auth = {svc._dev_identity(): sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ})}
        pol = Engine({"tools": {"Bash": "shell"}})
        day = 86400.0
        t0 = 1_700_000_000.0
        t45 = t0 + 45 * day

        def open_own():
            return svc.SignerService(d, policy=pol, isolation="same-user", fsck_every_s=0,
                                     grace_s=0, idle_s=3600,
                                     content={"retain": True, "retention_days": 90}, authorize=auth)

        with mock.patch("time.time", return_value=t0):
            own = open_own()
            try:
                run = own.call(me, "register_run", {"request_id": "reg-ret", "agent": {"name": "ret-agent"}})
                own.call(me, "decide", {"request_id": "dec-ret", "run_id": run["run_id"],
                                        "run_token": run["run_token"], "stream": "main", "client_seq": 0,
                                        "tool_call_id": "c1", "tool": "Bash",
                                        "args_source": "parsed", "args": {"command": "echo keep-for-90d"}})
                own.call(me, "close_run", {"request_id": "cls-ret", "run_id": run["run_id"],
                                           "run_token": run["run_token"]})
                own.sweep(time.monotonic() + 1.0, wall=t0)
                own.checkpoint()
            finally:
                own.close()

        reader = FileReader(os.path.join(d, "store"))
        decs = [r for tenant, rid in reader.runs for r in reader.iter_run(tenant, rid)
                if r["event"]["type"] == "policy.decision"]
        before_count = sum(1 for tenant, rid in reader.runs for _ in reader.iter_run(tenant, rid))

        # At day 45 (past default 30d retention, inside 90d), with fast TICK_S, reading via store_content_source keeps content.
        with mock.patch("time.time", return_value=t45), mock.patch.object(svc, "TICK_S", 0.01):
            src = view.store_content_source(d)
            self.addCleanup(src.close)
            time.sleep(0.05)
            got = src(run["run_id"], decs)
            src.close()
        self.assertEqual([c["command"] for c in got.values()], ["echo keep-for-90d"])

        # Also check direct content_only=True with explicit content={"retain": True}: no background threads, no expiry.
        with mock.patch("time.time", return_value=t45), mock.patch.object(svc, "TICK_S", 0.01):
            ro = svc.SignerService(d, isolation="same-user", fsck_every_s=0, content={"retain": True},
                                   authorize={svc._dev_identity(): [svc.CONTENT_READ]}, content_only=True)
            try:
                self.assertIsNone(ro._ticker)
                self.assertIsNone(ro._checkpointer)
                self.assertIsNone(ro._fsck)
                self.assertEqual(ro._publishers, [])
                time.sleep(0.05)
            finally:
                ro.close()

        reader2 = FileReader(os.path.join(d, "store"))
        all2 = sorted((r for tenant, rid in reader2.runs for r in reader2.iter_run(tenant, rid)),
                      key=lambda r: r["event"]["seq"])
        self.assertEqual(len(all2), before_count + 1)
        self.assertEqual(all2[-1]["event"]["type"], "content.accessed")
        self.assertFalse([r for r in all2 if r["event"]["type"] == "content.erased"])

        # Store's own signer at day 45 still sees the content intact under its 90-day retention.
        with mock.patch("time.time", return_value=t45):
            own2 = open_own()
            try:
                self.assertFalse(own2.expire_content(now=t45))
                res = own2.call(me, "content_get", {"run_id": run["run_id"],
                                                    "seqs": [decs[0]["event"]["run_seq"]], "purpose": "verify"})
                self.assertEqual(res["items"][0]["content"]["command"], "echo keep-for-90d")
            finally:
                own2.close()

    def test_content_only_narrows_grants_skips_open_run_rebuild_and_stays_internal(self):
        """content_only skips open-run provenance _rebuild (no spurious content.accessed), narrows grants to
        content_read without writing refusal.summary on close, and is not exposed in signer config keys."""
        import tempfile
        from tracekit.identity.base import CallerIdentity
        from tracekit.signer import config_keys
        from tracekit.signer.rpc_schema import RPCError
        from tracekit.storage.file import FileReader

        self.assertNotIn("content_only", config_keys.CONFIG_KEYS)

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        me = CallerIdentity("uid", str(os.getuid()), True)
        auth = {svc._dev_identity(): sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ})}

        # Create an OPEN run with a retained untrusted input.observed record (which normal startup _rebuild reads).
        own = svc.SignerService(d, isolation="same-user", fsck_every_s=0, grace_s=0, idle_s=3600,
                                content={"retain": True}, authorize=auth)
        try:
            run = own.call(me, "register_run", {"request_id": "reg-open", "agent": {"name": "open-agent"}})
            own.call(me, "observe", {"request_id": "obs-open", "run_id": run["run_id"],
                                     "run_token": run["run_token"], "stream": "main", "client_seq": 0,
                                     "source": "tool_output", "trust": "untrusted", "value": "some observed text"})
            own.checkpoint()
        finally:
            own.close()

        def all_records():
            reader = FileReader(os.path.join(d, "store"))
            return sorted((r for tenant, rid in reader.runs for r in reader.iter_run(tenant, rid)),
                          key=lambda r: r["event"]["seq"])

        before = all_records()
        # Opening & closing store_content_source over an open run writes 0 records (no _rebuild content.accessed).
        src = view.store_content_source(d)
        self.assertIsNotNone(src)
        src.close()
        self.assertEqual(len(all_records()), len(before))

        # Direct content_only signer with narrowed {CONTENT_READ} refuses status & register_run and writes no refusal.summary.
        ro = svc.SignerService(d, isolation="same-user", fsck_every_s=0,
                               authorize={svc._dev_identity(): [svc.CONTENT_READ]}, content_only=True)
        try:
            for method, req in (("status", {}), ("register_run", {"request_id": "r2", "agent": {"name": "x"}})):
                with self.assertRaises(RPCError) as ctx:
                    ro.call(me, method, req)
                self.assertEqual(ctx.exception.code, "forbidden")
        finally:
            ro.close()
        self.assertEqual(len(all_records()), len(before))

        # A store that never enabled content retention stays without keys/content.key and gains 0 records on read.
        d2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d2, True)
        no_vault = svc.SignerService(d2, isolation="same-user", fsck_every_s=0, grace_s=0, idle_s=3600,
                                     authorize=auth)
        try:
            run2 = no_vault.call(me, "register_run", {"request_id": "reg-nv", "agent": {"name": "nv-agent"}})
            no_vault.call(me, "decide", {"request_id": "dec-nv", "run_id": run2["run_id"],
                                         "run_token": run2["run_token"], "stream": "main", "client_seq": 0,
                                         "tool_call_id": "c1", "tool": "Bash", "args_source": "parsed",
                                         "args": {"command": "echo hi"}})
            no_vault.checkpoint()
        finally:
            no_vault.close()
        nv_before = [r for t, rid in FileReader(os.path.join(d2, "store")).runs
                     for r in FileReader(os.path.join(d2, "store")).iter_run(t, rid)]
        nv_decs = [r for r in nv_before if r["event"]["type"] == "policy.decision"]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            src2 = view.store_content_source(d2)
            self.addCleanup(src2.close)
            self.assertEqual(src2(run2["run_id"], nv_decs), {})
            src2.close()
        self.assertFalse(os.path.exists(os.path.join(d2, "keys", "content.key")))
        nv_after = [r for t, rid in FileReader(os.path.join(d2, "store")).runs
                    for r in FileReader(os.path.join(d2, "store")).iter_run(t, rid)]
        self.assertEqual(len(nv_after), len(nv_before))


if __name__ == "__main__":
    unittest.main()
