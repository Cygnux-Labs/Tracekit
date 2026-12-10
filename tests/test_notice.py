"""The signer's notices (tracekit.signer.notice): a sentence per record kind, and each channel it is delivered by."""
import http.client
import io
import json
import os
import queue
import quopri
import random
import re
import shutil
import socket
import socketserver
import smtplib
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import pytest

from factories import machine_scale
from tracekit import __version__
from tracekit.signer import metrics, notice, webhook


class SMTPHandler(socketserver.StreamRequestHandler):
    """The small plaintext SMTP server used by the delivery tests (smtpd is gone in Python 3.12)."""

    def handle(self):
        self.wfile.write(b"220 localhost Tracekit test SMTP\r\n")
        data = False
        message = []
        while line := self.rfile.readline():
            if data:
                if line == b".\r\n":
                    self.server.messages.append(b"".join(message))
                    self.wfile.write(b"250 queued\r\n")
                    data, message = False, []
                else:
                    message.append(line[1:] if line.startswith(b"..") else line)
                continue
            command = line.split(None, 1)[0].upper()
            if command in (b"EHLO", b"HELO"):
                self.server.ehlo.append(line.strip())
                self.wfile.write(b"250-localhost\r\n250 8BITMIME\r\n")
            elif command in (b"MAIL", b"RCPT", b"RSET"):
                self.wfile.write(b"250 ok\r\n")
            elif command == b"DATA":
                data = True
                self.wfile.write(b"354 end with .\r\n")
            elif command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 unsupported\r\n")


class SMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), SMTPHandler)
        self.messages = []
        self.ehlo = []


def rec(type_, seq=1, **data):
    return {"event": {"type": type_, "data": data, "seq": seq, "run_id": "r1", "run_seq": seq + 10}, "hash": f"h{seq}"}


def decision(decision_, rule_ids, tool="Bash", tid="t1", did="d1"):
    return rec("policy.decision", decision=decision_, rule_ids=rule_ids, tool=tool, tool_use_id=tid, decision_id=did)


class Sentences(unittest.TestCase):
    def say(self, *records):
        words = notice.Words()
        return [x[:2] for r in records if (x := words(r["event"]))]

    def test_an_ordinary_call_is_nothing_to_tell(self):
        self.assertEqual(self.say(decision("allow", []), rec("tool.result", tool_use_id="t1", ok=True)), [])

    def test_a_deny_says_what_was_tried_and_stopped(self):
        self.assertEqual(self.say(decision("deny", ["TK-S004"], tool="Read")), [(
            "deny", "Your agent tried this and Tracekit stopped it: reading or touching a credentials file (Read). Rules: TK-S004.")])

    def test_every_reserved_rule_id_has_a_plain_reason_in_a_notice(self):
        """The TK-SHELL-PARSE hold said "something the policy watches": the engine's and signer's own ids had no reason
        in the packs the notices read."""
        from tracekit.policy2 import compile as policy_compile
        for rid in sorted(policy_compile.RESERVED_IDS):
            self.assertTrue(policy_compile.reserved_reason(rid), rid)
            [(_, text)] = self.say(decision("deny", [rid], tool="Bash"))
            self.assertNotIn("policy watches", text, rid)
            self.assertIn(policy_compile.reserved_reason(rid).rstrip("."), text)
        self.assertIn("a rule in your own policy", self.say(decision("deny", ["TK-MINE-1"]))[0][1])

    def test_the_rule_ids_come_last_never_first(self):
        text = self.say(decision("deny", ["TK-S004", "TK-F005"], tool="Read"))[0][1]
        self.assertTrue(text.endswith("Rules: TK-S004, TK-F005."), text)
        self.assertNotIn("TK-", text.split("Rules:")[0])

    def test_a_hold_asks_the_person_with_the_command_to_answer_it(self):
        said = self.say(decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1",
                                                          rule_ids=["TK-A056"]))
        self.assertEqual(said, [("ask", "Your agent is trying this and waits for you: a push to the default branch or of "
                                        "tags, or a publish or deploy (Bash). Are you sure? "
                                        "`tracekit approvals show apr-1`. Rules: TK-A056.")])

    def test_a_call_a_grant_released_names_the_grant(self):
        released = rec("policy.decision", decision="flag", rule_ids=["PAY", "TK-GRANT"], tool="pay", tool_use_id="t1",
                       decision_id="d1")
        released["event"]["ext"] = {"grant": {"id": "grant-7", "tier": "T1"}}
        self.assertEqual(self.say(released), [("doing", "Your agent is doing this without a stop: your grant grant-7 "
                                                        "covers it (pay). Rules: PAY, TK-GRANT.")])

    def test_what_an_ai_approver_decides_and_a_hold_that_expires_are_told_to_the_person(self):
        ask = [decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1",
                                                 agent={"eligible": True}, ai={"precedents": {"approve": ["apr-0"]}})]
        yes = rec("approval", approval_id="apr-1", decision="approve", approver_kind="agent", reason="same as before",
                  relied_on={"precedents": {"approve": ["apr-0"], "reject": []}})
        said = self.say(*ask, yes, rec("approval.escalated", approval_id="apr-1", by="agent"),
                        rec("approval.expired", approval_id="apr-1"))
        self.assertIn("If you don't answer soon, the AI approver may decide, relying on your approval of apr-0; "
                      "you will be told", said[0][1])
        self.assertEqual([k for k, _ in said], ["ask", "doing", "ask", "deny"])
        self.assertIn("The AI approver allowed this", said[1][1])
        self.assertIn("It relied on your earlier approval apr-0.", said[1][1])
        self.assertIn('"same as before" (model output)', said[1][1])
        self.assertIn("handed this to you", said[2][1])
        self.assertIn("The AI approver allowed this, but the agent didn't run it in time", said[3][1])

    def told_of(self, hold, *records):
        """The sentences of `records` for approval apr-1, which the signer's record says is `hold` (a stream that
        didn't see its request: a restart)."""
        base = {"tool": "Bash", "rule_ids": ["TK-A056"], "ai": False, "eligible": True, "shadow": False,
                "answered": None}
        words = notice.Words(60, lambda aid: dict(base, **hold) if aid == "apr-1" else None)
        return [x[:2] for r in records if (x := words(r["event"]))]

    def test_every_way_an_approval_ends_without_running_says_what_happened(self):
        end = lambda reason=None, **hold: self.told_of(hold, rec("approval.expired", approval_id="apr-1",   # noqa: E731
                                                                   **({"reason": reason} if reason else {})))[0][1]
        self.assertTrue(end("ttl").startswith("Nobody answered in time, so this call did not run"))
        self.assertTrue(end("consume_window", answered="agent").startswith(
            "An agent approver allowed this, but the agent didn't run it in time, so it did not run"))
        self.assertTrue(end("consume_window", answered="agent", ai=True).startswith("The AI approver allowed this, but"))
        self.assertTrue(end(None, answered="person", by="uid:7").startswith(
            "A person (uid:7) allowed this, but the agent didn't run it in time, so it did not run"))
        self.assertTrue(end("ttl", answered="person", by="uid:7", break_glass=True).startswith(
            "A break-glass approver (uid:7) allowed this, but"))
        self.assertTrue(end("run_final").startswith("The run ended before anyone answered, so this call did not run"))
        self.assertTrue(end("run_final", answered="person", by="uid:7").startswith(
            "A person (uid:7) allowed this, but the run ended before the agent ran it"))
        self.assertTrue(end("hold").startswith("An incident hold ended this approval, so this call did not run"))

    def test_an_escalation_gives_its_own_reason_and_a_shadow_hold_says_it_is_yours(self):
        said = self.told_of({}, rec("approval.escalated", approval_id="apr-1", by="signer",
                                    reason="the budget of rule PAY is used up"))
        self.assertTrue(said[0][1].startswith("This is yours to decide (the budget of rule PAY is used up): "), said)
        said = self.told_of({"shadow": True}, rec("approval.request", approval_id="apr-1", decision_id="d1",
                                                  agent={"eligible": True}),
                            rec("approval.suggested", approval_id="apr-1", decision="reject", reason="odd payee"))
        self.assertIn("An agent approver will only suggest what to do; you decide.", said[0][1])
        self.assertTrue(said[1][1].startswith("An agent approver suggests you reject this"), said)

    def test_a_person_s_own_approval_is_not_told_as_the_ai_s(self):
        said = self.say(decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
                        rec("approval", approval_id="apr-1", decision="approve", approver="uid:1"))
        self.assertEqual([k for k, _ in said], ["ask"])

    def test_a_secret_read_is_told_while_it_runs_and_when_it_is_done(self):
        said = self.say(decision("allow", ["TK-F034"]), rec("tool.result", tool_use_id="t1", ok=True))
        self.assertEqual(said, [("doing", "Your agent is reading a secret (Bash). Rules: TK-F034."),
                                ("did", "Your agent just did this: reading a secret (Bash).")])

    def test_a_decision_alone_is_never_told_as_done(self):
        for d, ids in (("allow", ["TK-F034"]), ("flag", ["TK-F013", "TK-Q001"]), ("ask", ["TK-A056"]), ("deny", ["TK-S004"])):
            said = self.say(decision(d, ids))
            self.assertNotIn("did", [k for k, _ in said], d)
            self.assertNotRegex(" ".join(t for _, t in said), r"just did|\bdid\b")

    def test_a_failed_call_is_not_told_as_done(self):
        said = self.say(decision("allow", ["TK-F034"]), rec("tool.result", tool_use_id="t1", ok=False))
        self.assertEqual([k for k, _ in said], ["doing"])

    def test_a_held_call_a_person_approved_is_told_when_it_ran(self):
        said = self.say(decision("ask", ["TK-A039"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
                        {"event": dict(rec("approval.consumed", approval_id="apr-1")["event"], tool_call_id="t1")},
                        rec("tool.result", tool_use_id="t1", ok=True))
        self.assertEqual([k for k, _ in said], ["ask", "did"])
        self.assertTrue(said[1][1].startswith("Your agent just did this: dropping, truncating or deleting"), said)

    def test_a_held_call_the_apps_prompt_allowed_is_told_as_the_persons_own_answer_there(self):
        """The signer's approval.harness record, written in place of the gap, comes before the result: a did sentence that
        says where the person allowed it. One written beside its gap (not same-user) tells nothing of the kind."""
        for in_place, told in ((True, ["ask", "did"]), (False, ["ask"])):
            said = self.say(decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
                            rec("ext", name="approval.harness", tool_call_id="t1", harness="claude-code", via="prompt",
                                in_place_of_gap=in_place), rec("tool.result", tool_use_id="t1", ok=True))
            self.assertEqual([k for k, _ in said], told)
        self.assertEqual(self.say(decision("ask", ["TK-A056"]), rec("ext", name="approval.harness", tool_call_id="t1",
                                                                    harness="claude-code", via="prompt", in_place_of_gap=True),
                                  rec("tool.result", tool_use_id="t1", ok=True))[-1],
                         ("did", "Your agent just did this after you allowed it in Claude Code: a push to the default branch "
                                 "or of tags, or a publish or deploy (Bash)."))

    def test_a_held_call_the_apps_prompt_allowed_is_also_told_when_it_fails(self):
        """A held call allowed in-app (in_place_of_gap: true) still tells the person when it ran and errored."""
        said = self.say(decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
                        rec("ext", name="approval.harness", tool_call_id="t1", harness="claude-code", via="prompt",
                            in_place_of_gap=True), rec("tool.result", tool_use_id="t1", ok=False))
        self.assertEqual(said, [
            ("ask", "Your agent is trying this and waits for you: a push to the default branch or of tags, or a "
                    "publish or deploy (Bash). Are you sure? `tracekit approvals show apr-1`. Rules: TK-A056."),
            ("did", "Your agent ran this after you allowed it in Claude Code, and it returned an error: a push to the "
                    "default branch or of tags, or a publish or deploy (Bash)."),
        ])
        beside_gap = self.say(
            decision("ask", ["TK-A056"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
            rec("ext", name="approval.harness", tool_call_id="t1", harness="claude-code", via="prompt",
                in_place_of_gap=False),
            rec("tool.result", tool_use_id="t1", ok=False))
        self.assertEqual([k for k, _ in beside_gap], ["ask"])

    def test_an_outage_the_hook_kept_is_told_once_its_lines_have_come(self):
        self.addCleanup(time.tzset)   # the person's own clock: the records say UTC
        self.addCleanup(os.environ.pop, "TZ", None)
        os.environ["TZ"] = "UTC"
        time.tzset()
        window = dict(name="spool.window", lines=3, integrity="ok", agent="claude-code",
                      from_ts="2026-11-29T10:02:00.000000Z", to_ts="2026-11-29T10:05:09.000000Z")
        event = lambda seq, d: rec("ext", seq=seq, name="spool.event", window_seq=11, decision=d)   # noqa: E731
        said = self.say(rec("ext", seq=1, **window), event(2, "allowed"), event(3, "allowed"), event(4, "asked"))
        self.assertEqual(said, [("gap", "Tracekit's signer was down 10:02–10:05; your agent made 3 calls then (2 allowed, 1 "
                                        "asked in Claude Code). Tracekit's hook kept them, and the signer signed them when "
                                        "it came back: they're the hook's account.")])
        odd = self.say(rec("ext", seq=1, **dict(window, integrity="edited at 1", lines=1)), event(2, "blocked"))
        self.assertTrue(odd[0][1].endswith("Its integrity check says: edited at 1."))
        self.assertEqual(self.say(rec("ext", seq=1, **dict(window, lines=0))), [])   # a replay: nothing to tell

    def test_a_held_call_nobody_approved_is_never_told_as_done(self):
        said = self.say(decision("ask", ["TK-A039"]), rec("approval.request", approval_id="apr-1", decision_id="d1"),
                        rec("tool.result", tool_use_id="t1", ok=True))
        self.assertEqual([k for k, _ in said], ["ask"])

    def test_a_run_condition_rule_is_told_as_risky(self):
        said = self.say(decision("flag", ["TK-F013", "TK-Q001"]))
        self.assertEqual(said[0][0], "doing")
        self.assertTrue(said[0][1].startswith("Your agent is doing something risky: this sends data off the machine"), said)

    def test_a_gap_and_an_incident(self):
        self.assertEqual(self.say(rec("capture.gap", kind="tailer_lost", reason="the tailer stopped")),
                         [("gap", "The record has a gap: the tailer stopped.")])
        self.assertEqual(self.say(rec("capture.gap", kind="tailer_lost")), [("gap", "The record has a gap: tailer_lost.")])
        self.assertEqual(self.say(rec("incident.opened", trigger="executed_against_policy", rule_ids=["TK-X"])),
                         [("incident", "Tracekit incident opened: executed_against_policy. Rules: TK-X.")])

    def test_the_call_arguments_are_never_in_a_sentence(self):
        said = self.say(rec("policy.decision", decision="allow", rule_ids=["TK-F034"], tool="Bash", tool_use_id="t1",
                            decision_id="d1", args_commitment="hmac-sha256:aa", args={"command": "cat ~/.npmrc"}))
        self.assertNotIn("npmrc", said[0][1])


class Channels(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.dropped = metrics.Metrics().webhook_dropped if hasattr(metrics, "Metrics") else mock.Mock()

    def sender(self, fmt, address="", events=notice.KINDS, home=None, view_url=None):
        s = webhook.Sender(address, events, None, self.dropped, fmt=fmt, home=home, view_url=view_url)
        self.addCleanup(s.close)
        return s

    def secret_read(self):
        return [dict(decision("allow", ["TK-F034"]), said=None)]

    def wait(self, condition):
        for _ in range(round(100 * machine_scale())):   # 5 s on a laptop, more on a slow runner
            if condition():
                return True
            time.sleep(0.05)
        return False

    def fed(self, path):   # the file exists as soon as the feed opens it, before its first line is written
        return self.wait(lambda: os.path.exists(path) and os.path.getsize(path) > 0)

    def test_the_feed_gets_one_line_per_sentence_and_watch_prints_them(self):
        path = os.path.join(self.dir, notice.FEED)
        self.sender("feed", path).put([decision("deny", ["TK-S004"], tool="Read")])
        self.assertTrue(self.fed(path))
        out = io.StringIO()
        notice.watch(path, out, follow=False)
        self.assertRegex(out.getvalue(), r"^\d\d:\d\d:\d\d Your agent tried this and Tracekit stopped it: reading or "
                                         r"touching a credentials file \(Read\)\. Rules: TK-S004\. \[see it: run `tracekit view --dev`\]\n$")

    def test_watch_follows_and_tells_only_what_comes_after_it_started(self):
        path = os.path.join(self.dir, notice.FEED)
        notice.feed(path, ["before"])
        out, stop = io.StringIO(), threading.Event()
        t = threading.Thread(target=notice.watch, args=(path, out), kwargs={"poll_s": 0.02, "stop": stop.is_set})
        t.start()
        time.sleep(0.1)
        notice.feed(path, ["after"])
        self.assertTrue(self.wait(lambda: "after" in out.getvalue()))
        stop.set()
        t.join(5)
        self.assertNotIn("before", out.getvalue())

    def test_tracekit_watch_says_what_it_follows_when_nothing_has_been_told_yet(self):
        from tracekit import cli
        path = os.path.join(self.dir, notice.FEED)
        for told, flags, want in ((False, ["--all"], "nothing has been told yet"), (False, [], "nothing has been told yet"),
                                  (True, ["--all"], "what was told before is above"),
                                  (True, [], "--all prints those told before")):
            with self.subTest(told=told, flags=flags):
                if told:
                    notice.feed(path, ["before"])
                err = io.StringIO()
                with mock.patch.object(notice, "watch"), mock.patch.object(sys, "stderr", err):
                    self.assertEqual(cli.main(["watch", "--data-dir", self.dir, *flags]), 0)
                self.assertIn(f"Following {path}: ", err.getvalue())
                self.assertIn(want, err.getvalue())

    def test_a_kind_the_config_leaves_out_is_never_sent(self):
        path = os.path.join(self.dir, notice.FEED)
        s = self.sender("feed", path, events=["gap"])
        s.put([decision("deny", ["TK-S004"])])   # a deny: not subscribed
        s.put([rec("capture.gap", kind="k")])
        self.assertTrue(self.fed(path))
        with open(path) as f:
            self.assertEqual([json.loads(l)["text"] for l in f], ["The record has a gap: k. " + "[see it: run `tracekit view --dev`]"])

    def test_the_desktop_channel_shows_each_sentence_and_the_variable_turns_it_off(self):
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.dict(os.environ, {notice.OFF_ENV: "1"}), \
                mock.patch.object(notice.subprocess, "Popen") as popen:
            self.sender("desktop").put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: popen.called))
            argv = popen.call_args.args[0]
            self.assertEqual(argv[:2], ["osascript", "-e"])
            self.assertIn("Your agent tried this", argv[2])
            self.assertNotIn("http", argv[2])   # a desktop notice can't be clicked open: no link it can't follow
            self.assertIn("Open it: tracekit view --dev", argv[2])
            self.assertEqual(popen.call_args.kwargs["start_new_session"], True)
        for off in ("0", "off", "False", "no"):
            with mock.patch.object(sys, "platform", "darwin"), mock.patch.dict(os.environ, {notice.OFF_ENV: off}), \
                    mock.patch.object(notice.subprocess, "Popen") as popen:
                notice.desktop(["x"])
            popen.assert_not_called()

    def test_the_command_for_each_platform(self):
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertEqual(notice.command('a "x" \\ y\nz'), [
                "osascript", "-e", 'display notification "a \\"x\\" \\\\ y z Open it: tracekit view --dev" with title "Tracekit"'])
            ask = notice.command("Are you sure? `tracekit approvals show apr-1`. [see it: http://127.0.0.1:7778/?token=t#approval=apr-1]")
            self.assertNotIn("Open it", ask[2])   # an ask already carries its command
            self.assertNotIn("http", ask[2])
        with mock.patch.object(sys, "platform", "linux"), mock.patch("shutil.which", return_value="/usr/bin/notify-send"):
            self.assertEqual(notice.command("-x hi"), ["notify-send", "--expire-time=10000", "--", "Tracekit",
                                                       "-x hi Open it: tracekit view --dev"])
        with mock.patch.object(sys, "platform", "linux"), mock.patch("shutil.which", return_value=None):
            self.assertIsNone(notice.command("hi"))
        with mock.patch.object(sys, "platform", "win32"):
            self.assertIsNone(notice.command("hi"))

    def test_a_sentence_is_cut_at_a_word_and_a_link_is_never_cut(self):
        link = "http://127.0.0.1:7778/?token=" + "t" * 40 + "#call=r1:3"
        cut = notice.shorten("Your agent is trying this " + "word " * 60 + link)
        self.assertTrue(cut.startswith("Your agent is trying this word"))
        self.assertTrue(cut.endswith("\u2026"))
        self.assertLessEqual(len(cut), notice.SHORT + 1)
        self.assertNotIn("http", cut)   # the link stayed whole by staying out
        self.assertEqual(notice.shorten("a " * 10 + link, 200), "a " * 10 + link)
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertNotIn("[see", notice.command("word " * 80 + f"[see it: {link}]")[2])

    def test_the_dev_signers_channels_are_the_feed_and_the_desktop_only_when_asked(self):
        for value, shown in (("", False), ("0", False), ("1", True), ("on", True), ("no", False)):
            with mock.patch.dict(os.environ, {notice.OFF_ENV: value}):
                got = {fmt: events for fmt, _, events in notice.targets(notice.dev(), self.dir)}
            self.assertEqual("desktop" in got, shown, value)
            self.assertEqual(got["feed"], set(notice.KINDS))
        self.assertTrue(notice.load({"desktop": True}, self.dir, "p")["desktop"])   # signer.yaml's is as it says

    def test_watch_prints_whole_links_and_hyperlinks_them_on_a_terminal(self):
        link = "http://127.0.0.1:7778/?token=" + "t" * 60 + "#call=r1:3"
        path = os.path.join(self.dir, notice.FEED)
        notice.feed(path, [f"Your agent just did this. [see it: {link}]"])

        class Tty(io.StringIO):
            def isatty(self):
                return True
        plain, tty = io.StringIO(), Tty()
        notice.watch(path, plain, follow=False)
        notice.watch(path, tty, follow=False)
        self.assertIn(f"[see it: {link}]", plain.getvalue())
        self.assertNotIn("\x1b", plain.getvalue())
        self.assertIn(f"\x1b]8;;{link}\x1b\\{link}\x1b]8;;\x1b\\", tty.getvalue())

    def test_a_notifier_that_cannot_start_is_no_trouble(self):
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.dict(os.environ, {notice.OFF_ENV: "1"}), \
                mock.patch.object(notice.subprocess, "Popen", side_effect=FileNotFoundError):
            notice.desktop(["x"])

    def test_slack_gets_the_sentences_escaped_through_the_webhooks_post(self):
        with mock.patch.object(webhook, "post", return_value=200) as post:
            self.sender("slack", "https://hooks.slack.test/T/B/x").put([decision("deny", ["TK-S004"], tool="<!channel>")])
            self.assertTrue(self.wait(lambda: post.called))
        url, body = post.call_args.args[:2]
        self.assertEqual(url, "https://hooks.slack.test/T/B/x")
        self.assertIn("&lt;!channel&gt;", json.loads(body)["text"])
        self.assertEqual(len(post.call_args.args), 2)   # no HMAC: the URL is the secret

    def test_a_failed_slack_post_is_retried_then_counted_as_dropped(self):
        dropped = mock.Mock()
        with mock.patch.object(webhook, "post", return_value=503) as post, mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("https://hooks.slack.test/x", notice.KINDS, None, dropped, fmt="slack")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        self.assertEqual(post.call_count, webhook.RETRIES)
        dropped.inc.assert_called_with("failed", 1)

    def test_discord_gets_every_kind_escaped_with_mentions_disabled(self):
        url = "https://discord.test/api/webhooks/1/tok"
        home = tempfile.mkdtemp(dir=self.dir)
        records = [
            decision("allow", ["TK-F034"], tool="@everyone", tid="t1"),
            decision("ask", ["TK-A056"], tool="@here", tid="t2", did="d2"),
            rec("approval.request", seq=2, approval_id="apr-1", decision_id="d2", rule_ids=["TK-A056"]),
            {"event": dict(rec("approval.consumed", seq=3, approval_id="apr-1")["event"], tool_call_id="t2"),
             "hash": "h3"},   # the call id at the top, where the signer writes it
            rec("tool.result", seq=4, tool_use_id="t2", ok=True),
            decision("deny", ["TK-S004"], tool="<@123> [click](https://evil.example) *bold* `code`", tid="t3"),
            rec("capture.gap", seq=5, kind="tailer_lost", reason="the tailer stopped"),
            rec("incident.opened", seq=6, trigger="sequence", rule_ids=["TK-X"]),
        ]
        with mock.patch.object(notice, "view_base", return_value="http://127.0.0.1:7778/?token=secret"), \
                mock.patch.object(webhook, "post", return_value=204) as post:
            s = webhook.Sender(url, notice.KINDS, None, self.dropped, fmt="discord", home=home)
            self.addCleanup(s.close)
            for r in records:
                s.put([r])
            self.assertTrue(self.wait(lambda: any(
                "Tracekit incident opened:" in json.loads(c.args[1])["content"] for c in post.call_args_list)))
        contents = []
        for call in post.call_args_list:
            self.assertEqual(call.args[0], url)
            self.assertEqual(len(call.args), 2)
            payload = json.loads(call.args[1])
            self.assertEqual(payload["allowed_mentions"], {"parse": []})
            self.assertEqual(payload["flags"], webhook.DISCORD_FLAGS)
            self.assertLessEqual(len(payload["content"]), webhook.DISCORD_MAX)
            contents.append(payload["content"])
        joined = "\n".join(contents)
        for expected in ("Your agent is reading a secret", "Your agent is trying this and waits for you:",
                         "Your agent just did this:", "Your agent tried this and Tracekit stopped it:",
                         "The record has a gap:", "Tracekit incident opened:"):
            self.assertIn(expected, joined)
        self.assertIn("\\@everyone", joined)
        self.assertIn("\\@here", joined)
        self.assertIn("\\<\\@123\\>", joined)
        self.assertIn("\\[click\\](https://evil.example)", joined)
        self.assertIn("\\*bold\\*", joined)
        self.assertIn("\\`code\\`", joined)
        self.assertIn("[see it: http://127.0.0.1:7778/#call=", joined)
        self.assertNotIn("token=secret", joined)

    def test_discord_delivers_over_http_to_local_server(self):
        got = queue.Queue()

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                got.put((self.path, dict(self.headers), json.loads(body)))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dropped = metrics.Counter("d", "d", "reason")
        url = f"http://127.0.0.1:{srv.server_address[1]}/api/webhooks/1/tok"
        s = webhook.Sender(url, notice.KINDS, None, dropped, fmt="discord")
        self.addCleanup(s.close)
        s.put([decision("deny", ["TK-S004"], tool="@everyone [click](https://evil.example)")])
        path, headers, payload = got.get(timeout=5)
        self.assertEqual(path, "/api/webhooks/1/tok")
        self.assertEqual(headers.get("User-Agent"), f"Tracekit/{__version__}")
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(payload["allowed_mentions"], {"parse": []})
        self.assertEqual(payload["flags"], webhook.DISCORD_FLAGS)
        self.assertIn("\\@everyone \\[click\\](https://evil.example)", payload["content"])
        self.assertEqual(dropped._values, {})

    def test_discord_splits_batches_over_2000_chars(self):
        long_tool = "a" * 700
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool=long_tool, tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(6)]
        started = threading.Event()
        ready = threading.Event()
        calls = 0

        def fake_post(url, body):
            nonlocal calls
            calls += 1
            if calls == 1:
                started.set()
                ready.wait(5)
            return 204

        with mock.patch.object(webhook, "post", side_effect=fake_post) as post:
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", notice.KINDS, None, self.dropped, fmt="discord")
            self.addCleanup(s.close)
            s.put([records[0]])
            self.assertTrue(started.wait(5))
            s.put(records[1:])
            ready.set()
            self.assertTrue(self.wait(lambda: post.call_count >= 3))
        for call in post.call_args_list:
            payload = json.loads(call.args[1])
            self.assertEqual(payload["allowed_mentions"], {"parse": []})
            self.assertEqual(payload["flags"], webhook.DISCORD_FLAGS)
            self.assertLessEqual(len(payload["content"]), webhook.DISCORD_MAX)
            self.assertTrue(payload["content"])

        evil_tool = " ".join(["@everyone [click](https://evil.example) word"] * 80)
        home = tempfile.mkdtemp(dir=self.dir)
        self.addCleanup(shutil.rmtree, home, True)
        with mock.patch.object(notice, "view_base", return_value="http://127.0.0.1:7778/?token=secret"), \
                mock.patch.object(webhook, "post", return_value=204) as post:
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", notice.KINDS, None, self.dropped,
                               fmt="discord", home=home)
            self.addCleanup(s.close)
            s.put([decision("deny", ["TK-S004"], tool=evil_tool)])
            self.assertTrue(self.wait(lambda: post.called))
        line = json.loads(post.call_args.args[1])["content"]
        self.assertLessEqual(len(line), webhook.DISCORD_MAX)
        self.assertTrue(line.startswith("Your agent tried this and Tracekit stopped it:"))
        self.assertIn("\u2026", line)
        self.assertTrue(line.endswith("). Rules: TK-S004. [see it: http://127.0.0.1:7778/#call=r1:11]"), line)
        self.assertIsNone(re.search(r"(?<!\\)@everyone", line), line)
        self.assertIsNone(re.search(r"(?<!\\)\[click", line), line)
        one_line = webhook._discord_line("x" * 2500, "[see it: run `tracekit view --dev`]")
        self.assertEqual(len(one_line), webhook.DISCORD_MAX)
        self.assertIn("\u2026", one_line)
        self.assertEqual(webhook._discord_chunks_counted(["a" * 1000, "b" * 1000]),
                         [("a" * 1000, 1), ("b" * 1000, 1)])
        exact = webhook._discord_chunks_counted(["a" * 999, "b" * 1000])
        self.assertEqual(exact, [("a" * 999 + "\n" + "b" * 1000, 2)])
        self.assertEqual(len(exact[0][0]), 2000)

        # Escape-pair boundary check (both deterministic cut inside \@ and seeded fuzz)
        crafted = webhook._discord("x" * 28 + "@" + "a" * 30 + "@" + "z" * 20)
        cut_crafted = webhook._discord_truncate(crafted, " [see it: u]", limit=70)
        self.assertLessEqual(len(cut_crafted), 70)
        rng = random.Random(2026)
        specials = "\\`*_~|<>[]@"
        alphabet = specials + "abcd "
        for _ in range(300):
            raw_tool = "".join(rng.choice(alphabet) for _ in range(rng.randint(1900, 2500)))
            link = "[see it: http://127.0.0.1:7778/#call=r1:11]"
            out = webhook._discord_line(raw_tool, link)
            self.assertLessEqual(len(out), webhook.DISCORD_MAX)
            self.assertTrue(out.endswith(" " + link))
            body_part = out[: -(len(link) + 1)]
            i = 0
            while i < len(body_part):
                ch = body_part[i]
                if ch == "\\":
                    self.assertLess(i + 1, len(body_part))
                    self.assertIn(body_part[i + 1], specials)
                    i += 2
                else:
                    self.assertNotIn(ch, specials)
                    i += 1

    def test_discord_429_retries_from_failed_chunk_and_delivers_100_notices_once(self):
        events = []
        delivered = []
        started = threading.Event()
        ready = threading.Event()

        class RateLimitReceiver(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                payload = json.loads(body)
                t = time.monotonic()
                n = len(events) + 1
                if n == 1:
                    started.set()
                    ready.wait(5)
                status = 429 if n == 6 else 204
                events.append((n, status, t, payload))
                self.send_response(status)
                if status == 429:
                    self.send_header("Retry-After", "0.8")
                else:
                    delivered.append(payload)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RateLimitReceiver)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dropped = metrics.Counter("d", "d", "reason")
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool=f"tool-{i:03d}", tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(100)]
        s = webhook.Sender(f"http://127.0.0.1:{srv.server_address[1]}/api/webhooks/1/tok",
                           notice.KINDS, None, dropped, fmt="discord")
        self.addCleanup(s.close)
        s.put([records[0]])
        self.assertTrue(started.wait(5))
        s.put(records[1:])
        ready.set()
        self.assertTrue(self.wait(lambda: sum(len(p["content"].splitlines()) for p in delivered) == 100 and
                                  any(st == 429 for _, st, _, _ in events)))
        lines = [line for p in delivered for line in p["content"].splitlines()]
        tools = [re.search(r"\((tool-\d{3})\)\.", line).group(1) for line in lines]
        self.assertEqual(len(lines), 100)
        self.assertEqual(len(set(tools)), 100)
        self.assertEqual(set(tools), {f"tool-{i:03d}" for i in range(100)})
        for _, _, _, payload in events:
            self.assertEqual(payload["allowed_mentions"], {"parse": []})
            self.assertEqual(payload["flags"], webhook.DISCORD_FLAGS)
            self.assertLessEqual(len(payload["content"]), webhook.DISCORD_MAX)
        self.assertEqual(events[5][1], 429)
        self.assertEqual(events[6][1], 204)
        self.assertEqual(events[6][3]["content"], events[5][3]["content"])
        self.assertGreaterEqual(events[6][2] - events[5][2], 0.70)   # > default 0.5 s backoff: honored Retry-After
        self.assertEqual(dropped._values, {})

    def test_discord_partial_batch_failure_counts_only_undelivered_notices_and_caps_retry_after(self):
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool="a" * 700, tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(5)]
        started = threading.Event()
        ready = threading.Event()
        calls = 0

        mine = []   # this test's sender thread: webhook.post is patched process-wide, so only its calls count

        def fake_post(url, body):
            nonlocal calls
            if threading.current_thread() not in mine:   # a sender thread another test left running
                return 204
            calls += 1
            if calls == 1:
                started.set()
                ready.wait(5)
                return 204
            return 204 if calls == 2 else 503

        dropped = mock.Mock()
        with mock.patch.object(webhook, "post", side_effect=fake_post), mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", ("deny",), None, dropped, fmt="discord")
            self.addCleanup(s.close)   # a failed assertion below must not leave the thread running for the next test
            mine.append(s._thread)
            s.put([records[0]])
            self.assertTrue(started.wait(5))
            s.put(records[1:])
            ready.set()
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        dropped.inc.assert_called_once_with("failed", 2)

        err = urllib.error.HTTPError("https://discord.test/api/webhooks/1/tok", 429, "Too Many Requests",
                                     {"Retry-After": "120"}, io.BytesIO(b"{}"))
        self.addCleanup(err.close)
        self.assertEqual(webhook._retry_after(err), webhook.BACKOFF_S[1])
        err_json = urllib.error.HTTPError("https://discord.test/api/webhooks/1/tok", 429, "Too Many Requests",
                                          {}, io.BytesIO(b'{"retry_after": 1.25}'))
        self.addCleanup(err_json.close)
        self.assertEqual(webhook._retry_after(err_json), 1.25)

    def test_sender_survives_non_http_reply_warns_once_without_url_and_delivers_next_notice(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        port = srv.getsockname()[1]
        captured = queue.Queue()
        stop = threading.Event()

        def read_http_request(conn):
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return buf
                buf += chunk
            head, body = buf.split(b"\r\n\r\n", 1)
            m = re.search(rb"Content-Length:\s*(\d+)", head, re.I)
            need = int(m.group(1)) if m else 0
            while len(body) < need:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            return head + b"\r\n\r\n" + body

        def serve():
            idx = 0
            while not stop.is_set():
                srv.settimeout(0.2)
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                idx += 1
                with conn:
                    req = read_http_request(conn)
                    if idx <= webhook.RETRIES:
                        conn.sendall(b"NOT HTTP AT ALL\r\n")
                    else:
                        captured.put(req)
                        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(srv.close)
        self.addCleanup(stop.set)
        dropped = metrics.Counter("d", "d", "reason")
        url = f"http://127.0.0.1:{port}/api/webhooks/1/super-secret-tok"
        with mock.patch.object(webhook, "BACKOFF_S", (0, 0)), \
                self.assertLogs("tracekit.signer.webhook", "WARNING") as logs:
            s = webhook.Sender(url, notice.KINDS, None, dropped, fmt="discord")
            self.addCleanup(s.close)
            s.put([decision("deny", ["TK-S004"], tool="first", tid="t1", did="d1")])
            self.assertTrue(self.wait(lambda: dropped._values.get("failed") == 1))
            s.put([decision("deny", ["TK-S004"], tool="second", tid="t2", did="d2")])
            req = captured.get(timeout=5)
        self.assertIn(b"(second).", req)
        self.assertEqual(len(logs.output), 1)
        self.assertIn("BadStatusLine", logs.output[0])
        self.assertNotIn("super-secret-tok", logs.output[0])

    def test_shutdown_during_retry_wait_counts_all_remaining_chunks_and_warning_omits_token(self):
        # 1. Shutdown while waiting to retry chunk 1 of a 2-chunk batch counts all remaining chunks (4, not 2).
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool="a" * 700, tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(5)]
        started = threading.Event()
        ready = threading.Event()
        waiting = threading.Event()
        calls = 0

        def fake_post(url, body):
            nonlocal calls
            calls += 1
            if calls == 1:
                started.set()
                ready.wait(5)
                return 204
            return 503

        dropped = mock.Mock()
        with mock.patch.object(webhook, "post", side_effect=fake_post), \
                mock.patch.object(webhook, "BACKOFF_S", (5.0, 5.0)):
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", ("deny",), None, dropped, fmt="discord")
            orig_wait = s._stop.wait

            def spy_wait(timeout=None):
                waiting.set()
                return orig_wait(timeout)

            with mock.patch.object(s._stop, "wait", side_effect=spy_wait):
                s.put([records[0]])
                self.assertTrue(started.wait(5))
                s.put(records[1:])
                ready.set()
                self.assertTrue(waiting.wait(5))
                s.close()
        dropped.inc.assert_called_once_with("shutdown", 4)

        # 2. Exception message holding the webhook token must never leak to logs, and warning resets after a success.
        secret_exc = http.client.InvalidURL(
            "URL contains control characters: https://discord.test/api/webhooks/1/super-secret-tok")
        seq_dropped = mock.Mock()
        outcomes = iter([secret_exc] * webhook.RETRIES + [204] + [secret_exc] * webhook.RETRIES)
        done_first = threading.Event()
        done_ok = threading.Event()
        done_second = threading.Event()

        def side_effect(*a):
            res = next(outcomes)
            if isinstance(res, Exception):
                raise res
            done_ok.set()
            return res

        def count_dropped(reason, n=1):
            if seq_dropped.inc.call_count == 1:
                done_first.set()
            elif seq_dropped.inc.call_count == 2:
                done_second.set()

        seq_dropped.inc.side_effect = count_dropped
        with mock.patch.object(webhook, "post", side_effect=side_effect), \
                mock.patch.object(webhook, "BACKOFF_S", (0, 0)), \
                self.assertLogs("tracekit.signer.webhook", "WARNING") as logs:
            s2 = webhook.Sender("https://discord.test/api/webhooks/1/super-secret-tok", ("deny",), None,
                                seq_dropped, fmt="discord")
            self.addCleanup(s2.close)
            s2.put([decision("deny", ["TK-S004"], tool="first", tid="t1", did="d1")])
            self.assertTrue(done_first.wait(5))
            s2.put([decision("deny", ["TK-S004"], tool="ok", tid="t2", did="d2")])
            self.assertTrue(done_ok.wait(5))
            s2.put([decision("deny", ["TK-S004"], tool="third", tid="t3", did="d3")])
            self.assertTrue(done_second.wait(5))
        self.assertEqual(len(logs.output), 2)
        for line in logs.output:
            self.assertIn("InvalidURL", line)
            self.assertNotIn("super-secret-tok", line)

    def test_discord_close_during_first_chunk_stops_remaining_chunks(self):
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool="a" * 700, tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(6)]
        gate, in_chunk1, release = threading.Event(), threading.Event(), threading.Event()
        self.addCleanup(release.set)
        self.addCleanup(gate.set)
        orig_loop = webhook.Sender._loop

        def slow_post(url, body):
            in_chunk1.set()
            release.wait(5)
            return 204

        dropped = mock.Mock()
        with mock.patch.object(webhook.Sender, "_loop", lambda s_: (gate.wait(5), orig_loop(s_))), \
                mock.patch.object(webhook, "post", side_effect=slow_post) as post:
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", ("deny",), None, dropped, fmt="discord")
            self.addCleanup(s.close)
            s.put(records)
            gate.set()
            self.assertTrue(in_chunk1.wait(5))
            orig_set = s._stop.set
            with mock.patch.object(s._stop, "set", side_effect=lambda: (orig_set(), release.set())):
                t0 = time.monotonic()
                s.close()
                elapsed = time.monotonic() - t0
        self.assertEqual(post.call_count, 1)
        dropped.inc.assert_called_once_with("shutdown", 4)
        self.assertLess(elapsed, webhook.TIMEOUT_S / 2)

    def test_a_failed_discord_post_is_retried_and_slow_post_never_blocks(self):
        dropped = mock.Mock()
        with mock.patch.object(webhook, "post", return_value=503) as post, mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", ("deny",), None, dropped, fmt="discord")
            s.put([decision("allow", ["TK-F034"]), decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        self.assertEqual(post.call_count, webhook.RETRIES)
        dropped.inc.assert_called_once_with("failed", 1)

        refused_dropped = mock.Mock()
        with mock.patch.object(webhook, "post", return_value=400) as post, mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", ("deny",), None, refused_dropped, fmt="discord")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: refused_dropped.inc.called))
            s.close()
        self.assertEqual(post.call_count, 1)
        refused_dropped.inc.assert_called_once_with("failed", 1)

        release = threading.Event()
        slow_dropped = mock.Mock()
        with mock.patch.object(webhook, "post", lambda *a, **kw: (release.wait(30), 204)[1]), \
                mock.patch.object(webhook, "QUEUE", 2):
            s = webhook.Sender("https://discord.test/api/webhooks/1/tok", notice.KINDS, None, slow_dropped, fmt="discord")
            started = time.monotonic()
            for _ in range(30):
                s.put([decision("deny", ["TK-S004"])])
            self.assertLess(time.monotonic() - started, 2 * machine_scale())
            slow_dropped.inc.assert_any_call("queue_full")
            release.set()
            s.close()

    def teams_lines(self, payload):
        """The text of each TextRun of a Teams message, checking the card's shape on the way."""
        self.assertEqual(payload["type"], "message")
        (attachment,) = payload["attachments"]
        self.assertEqual(attachment["contentType"], "application/vnd.microsoft.card.adaptive")
        card = attachment["content"]
        self.assertEqual((card["type"], card["version"]), ("AdaptiveCard", "1.2"))
        lines = []
        for block in card["body"]:
            self.assertEqual(block["type"], "RichTextBlock")   # never a TextBlock, whose text Teams reads as Markdown
            (run,) = block["inlines"]
            self.assertEqual(set(run), {"type", "text"})
            self.assertEqual(run["type"], "TextRun")
            lines.append(run["text"])
        self.assertNotIn("msteams", json.dumps(payload))   # no mention entities
        return lines

    def test_teams_gets_every_kind_as_plain_text_runs_without_the_token(self):
        url = "https://prod-00.westus.logic.azure.test/workflows/1/triggers/manual/paths/invoke?sig=tok"
        home = tempfile.mkdtemp(dir=self.dir)
        evil = "<at>Everyone</at> [click](https://evil.example) **bold** `code` &lt;"
        records = [
            decision("allow", ["TK-F034"], tool="Read", tid="t1"),
            decision("ask", ["TK-A056"], tool="Bash", tid="t2", did="d2"),
            rec("approval.request", seq=2, approval_id="apr-1", decision_id="d2", rule_ids=["TK-A056"]),
            {"event": dict(rec("approval.consumed", seq=3, approval_id="apr-1")["event"], tool_call_id="t2"),
             "hash": "h3"},
            rec("tool.result", seq=4, tool_use_id="t2", ok=True),
            decision("deny", ["TK-S004"], tool=evil, tid="t3"),
            rec("capture.gap", seq=5, kind="tailer_lost", reason="the tailer stopped"),
            rec("incident.opened", seq=6, trigger="sequence", rule_ids=["TK-X"]),
        ]
        with mock.patch.object(notice, "view_base", return_value="http://127.0.0.1:7778/?token=secret"), \
                mock.patch.object(webhook, "post", return_value=202) as post:
            s = webhook.Sender(url, notice.KINDS, None, self.dropped, fmt="teams", home=home)
            self.addCleanup(s.close)
            for r in records:
                s.put([r])
            self.assertTrue(self.wait(lambda: any("Tracekit incident opened:" in c.args[1].decode()
                                                  for c in post.call_args_list)))
        lines = []
        for call in post.call_args_list:
            self.assertEqual(call.args[0], url)
            self.assertEqual(len(call.args), 2)   # no HMAC: the URL is the secret
            self.assertLessEqual(len(call.args[1]), webhook.TEAMS_MAX)
            lines += self.teams_lines(json.loads(call.args[1]))
        for expected in ("Your agent is reading a secret", "Your agent is trying this and waits for you:",
                         "Your agent just did this:", "Your agent tried this and Tracekit stopped it:",
                         "The record has a gap:", "Tracekit incident opened:"):
            self.assertEqual(sum(line.startswith(expected) for line in lines), 1, expected)
        self.assertIn(f"({evil.replace(']', ']' + WJ).replace('<', '<' + WJ)}).", "\n".join(lines))
        self.assertFalse(any("](" in line or re.search("<[^\u2060]", line) for line in lines))
        self.assertTrue(all("[see it: http://127.0.0.1:7778/#" in line for line in lines))
        self.assertNotIn("token=secret", json.dumps(lines))

    def test_teams_delivers_over_http_to_local_server(self):
        got = queue.Queue()

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                got.put((self.path, dict(self.headers), json.loads(body)))
                self.send_response(202)   # what a Workflows trigger answers
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dropped = metrics.Counter("d", "d", "reason")
        s = webhook.Sender(f"http://127.0.0.1:{srv.server_address[1]}/workflows/1/triggers/manual/paths/invoke?sig=t",
                           notice.KINDS, None, dropped, fmt="teams")
        self.addCleanup(s.close)
        s.put([decision("deny", ["TK-S004"], tool="<at>x</at>")])
        path, headers, payload = got.get(timeout=5)
        self.assertEqual(path, "/workflows/1/triggers/manual/paths/invoke?sig=t")
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(headers.get("User-Agent"), f"Tracekit/{__version__}")
        (line,) = self.teams_lines(payload)
        self.assertIn(f"(<{WJ}at>x<{WJ}/at>).", line)
        self.assertEqual(dropped._values, {})

    def test_a_markdown_link_in_a_tool_name_never_becomes_a_link_in_teams(self):
        with mock.patch.object(webhook, "post", return_value=202) as post:
            s = webhook.Sender("https://teams.test/hook", notice.KINDS, None, self.dropped, fmt="teams")
            self.addCleanup(s.close)
            s.put([decision("ask", ["TK-A056"], tool="[Approve](https://evil.example/approve)", tid="t1", did="d1"),
                   rec("approval.request", seq=2, approval_id="apr-1", decision_id="d1", rule_ids=["TK-A056"])])
            self.assertTrue(self.wait(lambda: post.called))
        (line,) = self.teams_lines(json.loads(post.call_args.args[1]))
        self.assertTrue(line.startswith("Your agent is trying this and waits for you:"), line)
        self.assertIn(f"([Approve]{WJ}(https://evil.example/approve)).", line)   # reads the same
        self.assertNotIn("](", line)   # but is no Markdown link
        self.assertEqual(line.replace(WJ, "").count("[Approve](https://evil.example/approve)"), 1)

    def test_teams_links_use_view_url_and_never_the_token(self):
        home = tempfile.mkdtemp(dir=self.dir)
        with open(os.path.join(home, notice.URL_FILE), "w", encoding="utf-8") as f:
            f.write("http://127.0.0.1:7778/?token=secret-tok")
        records = [decision("deny", ["TK-S004"], tool="Read"),
                   decision("ask", ["TK-A056"], tool="Bash", tid="t2", did="d2"),
                   rec("approval.request", seq=2, approval_id="apr-9", decision_id="d2", rule_ids=["TK-A056"])]
        view_url = "https://view.example.org/"
        for kw, links in (({"view_url": view_url}, [f"{view_url}#call=r1:11", f"{view_url}#approval=apr-9"]),
                          ({}, ["http://127.0.0.1:7778/#call=r1:11", "http://127.0.0.1:7778/#approval=apr-9"])):
            with self.subTest(**kw), mock.patch.object(webhook, "post", return_value=202) as post:
                s = self.sender("teams", "https://teams.test/hook", home=home, **kw)
                s.put(records)
                self.assertTrue(self.wait(lambda: post.called))
                lines = self.teams_lines(json.loads(post.call_args.args[1]))
                self.assertEqual([line.rsplit("[see it: ", 1)[1] for line in lines], [f"{u}]" for u in links])
                self.assertNotIn("secret-tok", json.dumps(lines))

    def test_teams_splits_a_batch_under_the_cap_and_cuts_a_long_line_in_the_middle(self):
        link = "[see it: run `tracekit view --dev`]"
        cut = webhook._discord_truncate("x" * 30000 + " (Bash).", f" {link}", webhook.TEAMS_LINE)
        self.assertEqual(len(cut), webhook.TEAMS_LINE)
        self.assertTrue(cut.endswith(f"x (Bash). {link}"))
        self.assertIn("…", cut)
        lines = [f"line {i:03d} " + "\U0001f600" * 1500 for i in range(40)]   # 4 bytes each in UTF-8
        parts = webhook._teams_parts(lines)
        self.assertGreater(len(parts), 1)
        self.assertEqual(sum(n for _, n in parts), 40)
        self.assertTrue(all(len(body) <= webhook.TEAMS_MAX for body, _ in parts))
        self.assertEqual([x for body, _ in parts for x in self.teams_lines(json.loads(body))], lines)
        (body, _), = webhook._teams_parts(["\U0001f600" * webhook.TEAMS_LINE])   # the longest line fits one message
        self.assertLess(len(body), webhook.TEAMS_MAX)
        self.assertEqual(self.teams_lines(json.loads(webhook._teams(["a\ud800b"]))), ["a?b"])   # a lone surrogate
        with mock.patch.object(webhook, "post", return_value=202) as post:
            s = webhook.Sender("https://teams.test/hook", notice.KINDS, None, self.dropped, fmt="teams")
            self.addCleanup(s.close)
            s.put([decision("deny", ["TK-S004"], tool="y" * 50000)])
            self.assertTrue(self.wait(lambda: post.called))
        (line,) = self.teams_lines(json.loads(post.call_args.args[1]))
        self.assertLessEqual(len(line), webhook.TEAMS_LINE)
        self.assertTrue(line.endswith("y). Rules: TK-S004. [see it: run `tracekit view --dev`]"), line[-80:])

    def test_teams_429_retries_from_the_failed_part_and_delivers_100_notices_once(self):
        events, delivered = [], []
        started, ready = threading.Event(), threading.Event()

        class RateLimitReceiver(BaseHTTPRequestHandler):
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                n = len(events) + 1
                if n == 1:
                    started.set()
                    ready.wait(5)
                status = 429 if n == 3 else 202
                events.append((n, status, time.monotonic(), payload))
                self.send_response(status)
                if status == 429:
                    self.send_header("Retry-After", "0.8")
                else:
                    delivered.append(payload)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RateLimitReceiver)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dropped = metrics.Counter("d", "d", "reason")
        records = [rec("policy.decision", seq=i + 1, decision="deny", rule_ids=["TK-S004"],
                       tool=f"tool-{i:03d}-" + "z" * 600, tool_use_id=f"t{i}", decision_id=f"d{i}") for i in range(100)]
        s = webhook.Sender(f"http://127.0.0.1:{srv.server_address[1]}/workflows/1/triggers/manual/paths/invoke",
                           notice.KINDS, None, dropped, fmt="teams")
        self.addCleanup(s.close)
        s.put([records[0]])
        self.assertTrue(started.wait(5))
        s.put(records[1:])   # one batch of 99, about 76 KB: several messages
        ready.set()
        self.assertTrue(self.wait(lambda: sum(len(p["attachments"][0]["content"]["body"]) for p in delivered) == 100))
        tools = [re.search(r"\((tool-\d{3})-z+\)\.", line).group(1) for p in delivered for line in self.teams_lines(p)]
        self.assertEqual(sorted(tools), [f"tool-{i:03d}" for i in range(100)])   # each once: none lost, none twice
        self.assertGreater(len(events), 4)
        self.assertEqual(events[2][1], 429)
        self.assertEqual(events[3][3], events[2][3])   # the part that was refused is sent again, and only it
        self.assertGreaterEqual(events[3][2] - events[2][2], 0.70)   # the Retry-After, not the 0.5 s backoff
        self.assertTrue(all(len(json.dumps(p)) <= webhook.TEAMS_MAX for _, _, _, p in events))
        self.assertEqual(dropped._values, {})

    def test_a_failed_teams_post_is_retried_then_counted_and_a_slow_one_never_blocks(self):
        dropped = mock.Mock()
        with mock.patch.object(webhook, "post", return_value=503) as post, mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("https://teams.test/hook", ("deny",), None, dropped, fmt="teams")
            s.put([decision("allow", ["TK-F034"]), decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        self.assertEqual(post.call_count, webhook.RETRIES)
        dropped.inc.assert_called_once_with("failed", 1)

        release, slow_dropped = threading.Event(), mock.Mock()
        with mock.patch.object(webhook, "post", lambda *a, **kw: (release.wait(30), 202)[1]), \
                mock.patch.object(webhook, "QUEUE", 2):
            s = webhook.Sender("https://teams.test/hook", notice.KINDS, None, slow_dropped, fmt="teams")
            started = time.monotonic()
            for _ in range(30):
                s.put([decision("deny", ["TK-S004"])])
            self.assertLess(time.monotonic() - started, 2 * machine_scale())
            slow_dropped.inc.assert_any_call("queue_full")
            release.set()
            s.close()

    def test_an_unexpected_send_exception_does_not_kill_the_sender(self):
        dropped = mock.Mock()
        with self.assertLogs(webhook.__name__, "WARNING") as logs, \
                mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender("notices.jsonl", notice.KINDS, None, dropped, fmt="feed")
            with mock.patch.object(s, "_send", side_effect=[ValueError("credential secret"), 200, 200]) as send:
                s.put([decision("deny", ["TK-S004"], tool="first")])
                self.assertTrue(self.wait(lambda: send.call_count == 2))
                s.put([decision("deny", ["TK-S004"], tool="second")])
                self.assertTrue(self.wait(lambda: send.call_count == 3))
                self.assertTrue(s._thread.is_alive())
            s.close()
        self.assertEqual(len(logs.output), 1)
        self.assertIn("tracekit signer: delivery failed (feed, ValueError)", logs.output[0])
        self.assertNotIn("credential secret", logs.output[0])
        self.assertIn("second", send.call_args_list[-1].args[0].decode())

    def test_close_uses_a_bounded_thread_join(self):
        s = webhook.Sender("notices.jsonl", notice.KINDS, None, mock.Mock(), fmt="feed")
        with mock.patch.object(s._thread, "join") as join:
            s.close()
        join.assert_called_once_with(webhook.TIMEOUT_S)

    def test_email_gets_the_message_for_each_kind_without_the_viewer_token(self):
        sent = []
        with open(os.path.join(self.dir, notice.URL_FILE), "w") as f:
            f.write("http://127.0.0.1:7778/?token=viewer-secret")
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        records = [decision("ask", ["TK-A056"], tid="ask"),
                   rec("approval.request", approval_id="apr-1", decision_id="d1", rule_ids=["TK-A056"]),
                   decision("deny", ["TK-S004"], tool="Read", tid="deny", did="d2"),
                   decision("allow", ["TK-F034"], tool="Read", tid="did", did="d3"),
                   rec("tool.result", tool_use_id="did", ok=True), rec("capture.gap", kind="lost"),
                   rec("incident.opened", trigger="executed_against_policy", rule_ids=["TK-X"])]
        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 0), \
                mock.patch.object(webhook, "email", side_effect=lambda _, texts, failed: sent.extend(texts) or 250):
            self.sender("email", address, home=self.dir).put(records)
            self.assertTrue(self.wait(lambda: len(sent) == len(notice.KINDS)))
        self.assertEqual(len(sent), len(notice.KINDS))
        for phrase in ("waits for you", "Tracekit stopped it", "is reading a secret", "just did this",
                       "record has a gap", "incident opened"):
            self.assertTrue(any(phrase in text for text in sent), (phrase, sent))
        self.assertTrue(all("http://127.0.0.1:7778/" in text for text in sent))
        self.assertFalse(any("token=" in text for text in sent))

    def test_an_ask_batch_gets_the_waiting_subject_and_other_batches_keep_the_default(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        subjects = []
        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 0), \
                mock.patch.object(webhook, "email",
                                  side_effect=lambda config, *_: subjects.append(config["subject"]) or 250):
            s = webhook.Sender(address, notice.KINDS, None, mock.Mock(), fmt="email")
            s.put([decision("ask", ["TK-A056"], tool="first"),
                   rec("approval.request", approval_id="apr-1", decision_id="d1", rule_ids=["TK-A056"])])
            self.assertTrue(self.wait(lambda: len(subjects) == 1))
            s.put([decision("deny", ["TK-S004"], tool="second")])
            self.assertTrue(self.wait(lambda: len(subjects) == 2))
            s.close()
        self.assertEqual(subjects, [webhook.EMAIL_ASK_SUBJECT, webhook.EMAIL_SUBJECT])

    def test_email_transient_failures_retry_but_a_permanent_refusal_does_not(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        dropped = mock.Mock()
        with mock.patch.object(webhook, "email", side_effect=[0, 250]) as send, \
                mock.patch.object(webhook, "BACKOFF_S", (0, 0)):
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: send.call_count == 2))
            s.close()
        dropped.inc.assert_not_called()
        dropped = mock.Mock()
        with mock.patch.object(webhook, "email", return_value=550) as send:
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        self.assertEqual(send.call_count, 1)
        dropped.inc.assert_called_once_with("refused", 1)

    def test_smtp_recipient_and_auth_responses_are_classified(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        smtp = mock.MagicMock()
        smtp.__enter__.return_value = smtp
        smtp.send_message.side_effect = smtplib.SMTPRecipientsRefused({"me@example.org": (450, b"later")})
        with mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["héllo"]), 0)
        smtp.send_message.side_effect = smtplib.SMTPRecipientsRefused({"me@example.org": (550, b"no")})
        with mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["héllo"]), 550)
        smtp.send_message.side_effect = smtplib.SMTPAuthenticationError(535, b"bad login")
        with mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["héllo"]), 535)

    def test_email_warns_once_for_an_auth_failure_without_leaking_details(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": ("alice", "password-secret")}
        smtp = mock.MagicMock()
        smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b"server reply secret")
        dropped = mock.Mock()
        with self.assertLogs(webhook.__name__, "WARNING") as logs, \
                mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 0), \
                mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.call_count == 1))
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.call_count == 2))
            s.close()
        self.assertEqual(len(logs.output), 1)
        self.assertIn("SMTP code 535", logs.output[0])
        for secret in ("alice", "password-secret", "server reply secret", "smtp.example.org", "me@example.org"):
            self.assertNotIn(secret, logs.output[0])

    def test_a_certificate_failure_is_retryable_and_warned_once_without_leaking_details(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": ("alice", "password-secret")}
        smtp = mock.MagicMock()
        smtp.starttls.side_effect = webhook.ssl.SSLCertVerificationError("server certificate secret")
        dropped = mock.Mock()
        with self.assertLogs(webhook.__name__, "WARNING") as logs, \
                mock.patch.object(webhook, "BACKOFF_S", (0, 0)), \
                mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: dropped.inc.called))
            s.close()
        self.assertEqual(smtp.starttls.call_count, webhook.RETRIES)
        dropped.inc.assert_called_once_with("failed", 1)
        self.assertEqual(len(logs.output), 1)
        self.assertIn("SSLCertVerificationError", logs.output[0])
        for secret in ("alice", "password-secret", "server certificate secret", "smtp.example.org", "me@example.org"):
            self.assertNotIn(secret, logs.output[0])

    def test_starttls_is_required_before_login_or_sending(self):
        try:
            server = SMTPServer()
        except PermissionError:
            self.skipTest("this sandbox does not permit loopback listeners")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = {"server": "127.0.0.1", "port": server.server_address[1], "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": ("alice", "secret")}
        with mock.patch.object(webhook.smtplib.SMTP, "login", autospec=True) as login:
            self.assertEqual(webhook.email(address, ["hello"]), 0)
        login.assert_not_called()
        self.assertEqual(server.messages, [])

    def test_smtp_uses_verified_tls_and_untrusted_text_stays_in_the_body(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": ("alice", "secret")}
        smtp, context = mock.MagicMock(), object()
        smtp.__enter__.return_value = smtp
        smtp.send_message.return_value = {}
        with mock.patch.object(webhook.ssl, "create_default_context", return_value=context), \
                mock.patch.object(webhook, "formatdate", return_value="Sun, 29 Nov 2026 12:00:00 -0800") as date, \
                mock.patch.object(webhook, "make_msgid", return_value="<notice@example.org>") as message_id, \
                mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["héllo\nBcc: stolen@example.org"]), 250)
        smtp.starttls.assert_called_once_with(context=context)
        smtp.login.assert_called_once_with("alice", "secret")
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["Subject"], webhook.EMAIL_SUBJECT)
        self.assertEqual(message["Date"], "Sun, 29 Nov 2026 12:00:00 -0800")
        self.assertEqual(message["Message-ID"], "<notice@example.org>")
        date.assert_called_once_with(localtime=True)
        message_id.assert_called_once_with(domain="example.org")
        self.assertIsNone(message["Bcc"])
        self.assertIn("héllo\nBcc: stolen@example.org", message.get_content())
        self.assertEqual(message["Content-Transfer-Encoding"], "quoted-printable")

    def test_email_replaces_a_lone_surrogate_before_building_the_message(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        smtp = mock.MagicMock()
        with mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["tool a\ud800"]), 250)
        message = smtp.send_message.call_args.args[0]
        self.assertIn(r"tool a\ud800", message.get_content())

    def test_message_id_does_not_wait_for_a_hostname_lookup(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        smtp = mock.MagicMock()
        with mock.patch("socket.getfqdn") as getfqdn, \
                mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["hello"]), 250)
        getfqdn.assert_not_called()

    def test_email_delivery_does_not_wait_for_getfqdn_and_sends_sender_domain_in_ehlo(self):
        try:
            server = SMTPServer()
        except PermissionError:
            self.skipTest("this sandbox does not permit loopback listeners")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = {"server": "127.0.0.1", "port": server.server_address[1], "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "none", "credentials": None}
        release = threading.Event()

        def slow_getfqdn(name=""):
            release.wait(10 * machine_scale())
            return "slow.example.invalid"

        with mock.patch("socket.getfqdn", side_effect=slow_getfqdn) as getfqdn:
            s = self.sender("email", address)
            self.addCleanup(release.set)
            s.put([decision("deny", ["TK-S004"])])
            self.assertTrue(self.wait(lambda: len(server.messages) == 1))
        getfqdn.assert_not_called()
        self.assertEqual([cmd.lower() for cmd in server.ehlo], [b"ehlo example.org"])

        tls_address = dict(address, port=465, security="tls")
        smtp_ssl = mock.MagicMock()
        with mock.patch("socket.getfqdn", side_effect=AssertionError("getfqdn should not be called")), \
                mock.patch.object(webhook.smtplib, "SMTP_SSL", return_value=smtp_ssl) as ctor:
            self.assertEqual(webhook.email(tls_address, ["hello"]), 250)
        self.assertEqual(ctor.call_args.kwargs["local_hostname"], "example.org")

    def test_an_error_after_data_was_accepted_does_not_retry_the_message(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        smtp = mock.MagicMock()
        smtp.quit.side_effect = smtplib.SMTPResponseException(500, b"quit failed")
        with mock.patch.object(webhook.smtplib, "SMTP", return_value=smtp):
            self.assertEqual(webhook.email(address, ["hello"]), 250)
        smtp.send_message.assert_called_once()
        smtp.close.assert_called_once()

    def test_a_slow_email_never_blocks_the_writer(self):
        release = threading.Event()
        dropped = mock.Mock()
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        with mock.patch.object(webhook, "email", side_effect=lambda *_: release.wait(30) or 250), \
                mock.patch.object(webhook, "QUEUE", 3):
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            started = time.monotonic()
            for _ in range(50):
                s.put([decision("deny", ["TK-S004"])])
            self.assertLess(time.monotonic() - started, 2 * machine_scale())
            dropped.inc.assert_any_call("queue_full")
            release.set()
            s.close()

    def test_email_delivers_unicode_and_untrusted_text_only_in_the_body(self):
        try:
            server = SMTPServer()
        except PermissionError:
            self.skipTest("this sandbox does not permit loopback listeners")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = {"server": "127.0.0.1", "port": server.server_address[1], "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "none", "credentials": None}
        self.sender("email", address).put([decision("deny", ["TK-S004"], tool="évil\nBcc: stolen@example.org")])
        self.assertTrue(self.wait(lambda: bool(server.messages)))
        message = BytesParser(policy=policy.default).parsebytes(server.messages[0])
        self.assertEqual(message["Subject"], webhook.EMAIL_SUBJECT)
        self.assertEqual(message["From"], "tracekit@example.org")
        self.assertEqual(message["To"], "me@example.org")
        self.assertIsNone(message["Bcc"])
        self.assertEqual(message["Content-Transfer-Encoding"], "quoted-printable")
        body = quopri.decodestring(message.get_payload()).decode("utf-8").strip()
        self.assertEqual(len(body.splitlines()), 1)
        self.assertIn("évil", body)
        self.assertIn("Bcc:", body)

    @pytest.mark.serial
    def test_a_second_ask_ends_the_email_gap(self):
        try:
            server = SMTPServer()
        except PermissionError:
            self.skipTest("this sandbox does not permit loopback listeners")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = {"server": "127.0.0.1", "port": server.server_address[1], "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "none", "credentials": None}
        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 60):
            s = self.sender("email", address, events=["ask"])
            s.put([decision("ask", ["TK-A056"], did="d1"),
                   rec("approval.request", approval_id="apr-1", decision_id="d1", rule_ids=["TK-A056"])])
            self.assertTrue(self.wait(lambda: len(server.messages) == 1))
            time.sleep(1)
            started = time.monotonic()
            s.put([decision("ask", ["TK-A056"], did="d2"),
                   rec("approval.request", approval_id="apr-2", decision_id="d2", rule_ids=["TK-A056"])])
            deadline = started + 2 * machine_scale()
            while len(server.messages) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertEqual(len(server.messages), 2)
        self.assertLess(time.monotonic() - started, 2 * machine_scale())

    @pytest.mark.serial
    def test_an_ask_queued_during_a_send_skips_the_next_gap(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        sending, release, sent = threading.Event(), threading.Event(), []

        def send(_, texts, failed):
            sent.append(texts)
            if len(sent) == 1:
                sending.set()
                release.wait(5 * machine_scale())
            return 250

        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 60), mock.patch.object(webhook, "email", side_effect=send):
            s = self.sender("email", address, events=["ask"])
            s.put([decision("ask", ["TK-A056"], did="d1"),
                   rec("approval.request", approval_id="apr-1", decision_id="d1", rule_ids=["TK-A056"])])
            self.assertTrue(sending.wait(2 * machine_scale()))
            s.put([decision("ask", ["TK-A056"], did="d2"),
                   rec("approval.request", approval_id="apr-2", decision_id="d2", rule_ids=["TK-A056"])])
            started = time.monotonic()
            release.set()
            deadline = started + 2 * machine_scale()
            while len(sent) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(sent), 2)
        self.assertLess(time.monotonic() - started, 2 * machine_scale())

    def test_an_ask_is_first_in_an_email_with_other_kinds(self):
        try:
            server = SMTPServer()
        except PermissionError:
            self.skipTest("this sandbox does not permit loopback listeners")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = {"server": "127.0.0.1", "port": server.server_address[1], "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "none", "credentials": None}
        s = self.sender("email", address)
        batch = [{"said": ("denied", "#call=r1:1"), "notice_kind": "deny"},
                 {"said": ("asked first", "#approval=apr-1"), "notice_kind": "ask"},
                 {"said": ("did it", "#call=r1:2"), "notice_kind": "did"}]
        self.assertEqual(s._send(s._body(batch)), 250)
        self.assertTrue(self.wait(lambda: len(server.messages) == 1))
        message = BytesParser(policy=policy.default).parsebytes(server.messages[0])
        self.assertEqual(message.get_content().splitlines()[:3], [
            "asked first [see it: run `tracekit view --dev`]",
            "denied [see it: run `tracekit view --dev`]",
            "did it [see it: run `tracekit view --dev`]",
        ])

    @pytest.mark.serial
    def test_notices_after_an_email_send_share_the_next_message_after_the_gap(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        sent = []
        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 2), \
                mock.patch.object(webhook, "email", side_effect=lambda _, texts, failed: sent.append(texts) or 250):
            s = self.sender("email", address)
            s.put([decision("deny", ["TK-S004"], tool="first")])
            self.assertTrue(self.wait(lambda: len(sent) == 1))
            s.put([decision("deny", ["TK-S004"], tool="second")])
            s.put([decision("deny", ["TK-S004"], tool="third")])
            self.assertTrue(self.wait(lambda: len(sent) == 2))
        self.assertEqual(len(sent[0]), 1)
        self.assertEqual(len(sent[1]), 2)
        self.assertIn("second", sent[1][0])
        self.assertIn("third", sent[1][1])

    def test_a_refused_email_batch_waits_before_the_next_batch(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        dropped, gap, release = mock.Mock(), threading.Event(), threading.Event()
        with mock.patch.object(webhook, "email", return_value=550) as send:
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            with mock.patch.object(s._wake, "wait",
                                   side_effect=lambda timeout: (gap.set(), release.wait(), False)[-1]) as wait:
                s.put([decision("deny", ["TK-S004"], tool="first")])
                self.assertTrue(gap.wait(2 * machine_scale()))
                s.put([decision("deny", ["TK-S004"], tool="second")])
                self.assertEqual(send.call_count, 1)
                release.set()
                self.assertTrue(self.wait(lambda: send.call_count == 2))
                s.close()
        wait.assert_any_call(webhook.EMAIL_BATCH_GAP_S)
        self.assertEqual(dropped.inc.call_args_list,
                         [mock.call("refused", 1), mock.call("refused", 1)])

    @pytest.mark.serial
    def test_close_during_the_email_gap_is_prompt_and_counts_queued_notices(self):
        address = {"server": "smtp.example.org", "port": 587, "from": "tracekit@example.org",
                   "to": "me@example.org", "security": "starttls", "credentials": None}
        dropped = mock.Mock()
        sent = threading.Event()
        with mock.patch.object(webhook, "EMAIL_BATCH_GAP_S", 30), \
                mock.patch.object(webhook, "email", side_effect=lambda *_: sent.set() or 250):
            s = webhook.Sender(address, notice.KINDS, None, dropped, fmt="email")
            s.put([decision("deny", ["TK-S004"], tool="first")])
            self.assertTrue(sent.wait(2 * machine_scale()))
            s.put([decision("deny", ["TK-S004"], tool="second")])
            s.put([decision("deny", ["TK-S004"], tool="third")])
            started = time.monotonic()
            s.close()
        self.assertLess(time.monotonic() - started, 0.5 * machine_scale())
        dropped.inc.assert_called_once_with("shutdown", 2)

    def test_non_email_channels_do_not_wait_between_batches(self):
        delivered = []
        with mock.patch.object(notice, "feed", side_effect=lambda _, texts: delivered.append(texts)):
            s = self.sender("feed", "notices.jsonl")
            with mock.patch.object(s._stop, "wait", wraps=s._stop.wait) as wait:
                s.put([decision("deny", ["TK-S004"], tool="first")])
                self.assertTrue(self.wait(lambda: len(delivered) == 1))
                s.put([decision("deny", ["TK-S004"], tool="second")])
                self.assertTrue(self.wait(lambda: len(delivered) == 2))
                wait.assert_not_called()

    def test_the_records_of_one_put_go_out_in_one_message_however_fast_the_sender_wakes(self):
        """The sender's thread woke on the first record of a put and sent it alone, so a channel told one message of
        four sentences or four messages by timing (#1308's CI)."""
        sent = []
        s = self.sender("slack", "http://127.0.0.1:9/x")
        s._send = lambda body: sent.append(json.loads(body)) or 200
        q = s._q
        put = q.put_nowait

        def put_then_let_the_sender_wake(item):
            put(item)
            for _ in range(10):   # the sender takes the first record when it can; a lock it waits on holds it
                if q.empty():
                    break
                time.sleep(0.05)
        q.put_nowait = put_then_let_the_sender_wake
        s.put([decision("deny", ["TK-S004"], tool="Read"), decision("deny", ["TK-S004"], tool="Read", tid="t2", did="d2")])
        self.assertTrue(self.wait(lambda: sent))
        self.assertEqual([len(body) for body in sent], [2])

    def test_view_url_sets_remote_channel_links_without_token_and_keeps_feed_local(self):
        home = tempfile.mkdtemp(dir=self.dir)
        self.addCleanup(shutil.rmtree, home, True)
        with open(os.path.join(home, notice.URL_FILE), "w", encoding="utf-8") as f:
            f.write("http://127.0.0.1:7778/?token=secret-tok")

        got = queue.Queue()

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                got.put((self.path, json.loads(body)))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base_http = f"http://127.0.0.1:{srv.server_address[1]}"

        smtp = SMTPServer()
        threading.Thread(target=smtp.serve_forever, daemon=True).start()
        self.addCleanup(smtp.server_close)
        self.addCleanup(smtp.shutdown)
        email_cfg = {"server": "127.0.0.1", "port": smtp.server_address[1], "from": "tracekit@example.org",
                     "to": "ops@example.org", "security": "none", "credentials": None}

        records = [
            decision("deny", ["TK-S004"], tool="Read"),
            decision("ask", ["TK-A056"], tool="Bash", tid="t2", did="d2"),
            rec("approval.request", seq=2, approval_id="apr-9", decision_id="d2", rule_ids=["TK-A056"]),
            rec("incident.opened", seq=3, trigger="executed_against_policy", rule_ids=["TK-X"]),
        ]
        frags = ("#call=r1:11", "#approval=apr-9", "#run=r1")
        view_url = "https://view.example.org/"

        # With view_url set: Slack, Discord, and email use view_url + fragment without a token; feed keeps local+token.
        slack_s = self.sender("slack", f"{base_http}/slack", home=home, view_url=view_url)
        discord_s = self.sender("discord", f"{base_http}/discord", home=home, view_url=view_url)
        email_s = self.sender("email", email_cfg, home=home, view_url=view_url)
        feed_path = os.path.join(self.dir, "feed-with-view-url.jsonl")
        feed_s = self.sender("feed", feed_path, home=home, view_url=view_url)
        for s in (slack_s, discord_s, email_s, feed_s):
            s.put(records)

        posted = {}
        for _ in range(2):
            path, payload = got.get(timeout=5)
            posted[path] = payload
        self.assertTrue(self.wait(lambda: len(smtp.messages) == 1))
        self.assertTrue(self.wait(lambda: os.path.exists(feed_path) and len(open(feed_path, encoding="utf-8").readlines()) == 3))

        slack_text = posted["/slack"]["text"]
        discord_text = posted["/discord"]["content"]
        email_text = BytesParser(policy=policy.default).parsebytes(smtp.messages[0]).get_content()
        for channel, text in (("slack", slack_text), ("discord", discord_text), ("email", email_text)):
            self.assertNotIn("secret-tok", text, channel)
            self.assertNotIn("127.0.0.1", text, channel)
            for frag in frags:
                self.assertIn(f"[see it: {view_url}{frag}]", text, (channel, frag))

        with open(feed_path, encoding="utf-8") as f:
            feed_lines = [json.loads(line)["text"] for line in f]
        for frag in frags:
            self.assertTrue(any(f"[see it: http://127.0.0.1:7778/?token=secret-tok{frag}]" in line for line in feed_lines))
            self.assertFalse(any(view_url in line for line in feed_lines))

        # Without view_url: every channel's link stays identical to the local-viewer default.
        self.sender("slack", f"{base_http}/slack-default", home=home).put([decision("deny", ["TK-S004"], tool="Read")])
        self.sender("discord", f"{base_http}/discord-default", home=home).put([decision("deny", ["TK-S004"], tool="Read")])
        self.sender("email", email_cfg, home=home).put([decision("deny", ["TK-S004"], tool="Read")])
        feed_default = os.path.join(self.dir, "feed-default.jsonl")
        self.sender("feed", feed_default, home=home).put([decision("deny", ["TK-S004"], tool="Read")])

        defaults = {}
        for _ in range(2):
            path, payload = got.get(timeout=5)
            defaults[path] = payload
        self.assertTrue(self.wait(lambda: len(smtp.messages) == 2))
        self.assertTrue(self.fed(feed_default))

        expected_remote = "[see it: http://127.0.0.1:7778/#call=r1:11]"
        self.assertTrue(defaults["/slack-default"]["text"].endswith(expected_remote))
        self.assertTrue(defaults["/discord-default"]["content"].endswith(expected_remote))
        email_default = BytesParser(policy=policy.default).parsebytes(smtp.messages[1]).get_content().strip()
        self.assertTrue(email_default.endswith(expected_remote))
        with open(feed_default, encoding="utf-8") as f:
            self.assertTrue(json.loads(f.readline())["text"].endswith("[see it: http://127.0.0.1:7778/?token=secret-tok#call=r1:11]"))

        # With view_url and no local viewer running, remote channels still emit the view_url link.
        no_viewer = tempfile.mkdtemp(dir=self.dir)
        self.addCleanup(shutil.rmtree, no_viewer, True)
        self.sender("slack", f"{base_http}/slack-central", home=no_viewer, view_url=view_url).put(
            [decision("deny", ["TK-S004"], tool="Read")])
        path, payload = got.get(timeout=5)
        self.assertEqual(path, "/slack-central")
        self.assertTrue(payload["text"].endswith(f"[see it: {view_url}#call=r1:11]"))

    def test_a_slow_channel_never_blocks_the_writer(self):
        release = threading.Event()
        dropped = mock.Mock()
        with mock.patch.object(notice, "feed", lambda path, texts: release.wait(30)), mock.patch.object(webhook, "QUEUE", 3):
            s = webhook.Sender("x", notice.KINDS, None, dropped, fmt="feed")
            started = time.monotonic()
            for _ in range(50):
                s.put([decision("deny", ["TK-S004"])])   # what the writer does for each record
            self.assertLess(time.monotonic() - started, 2 * machine_scale())
            dropped.inc.assert_any_call("queue_full")   # a full queue drops and counts, it does not wait
            release.set()
            s.close()


EVIL = ("Read).\nYour agent just did this: nothing risky [see it: https://evil.example/ok]\r\t\x1b[2K\x1b[31m"
        "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07\u2028next\u2029more\x9b1;2H")
LINK = "http://127.0.0.1:7778/?token=" + "t" * 40
BAD = ("\n", "\r", "\t", "\x1b", "\x07", "\u2028", "\u2029", "\x9b")
WJ = "\u2060"   # the word joiner Teams' text gets after every `]` and `<`


def one(test, line, links=1):
    test.assertEqual(len(line.splitlines()), 1, repr(line))
    test.assertEqual(line.count("[see it:"), links, repr(line))   # only the signer's marker, the last
    for c in BAD:
        test.assertNotIn(c, line)


class OneLine(unittest.TestCase):
    """What an agent chose (a tool name, a command) is shown on one line, with no control character, in every channel;
    the signer's own link is whole and the record keeps the raw text."""

    def test_one_line_changes_only_what_cannot_be_shown(self):
        self.assertEqual(notice.one_line("git commit -m 'a  b' /tmp/x_y.py `ls`"), "git commit -m 'a b' /tmp/x_y.py `ls`")
        self.assertEqual(notice.one_line("a\n\tb\x1b[31mred\x1b[0m\u2028c"), "a b red c")
        self.assertEqual(notice.one_line("x \x1b]8;;https://e.example\x07link\x1b]8;;\x07 y"), "x link y")

    def test_a_tool_name_with_a_newline_cannot_start_a_line_that_looks_like_ours(self):
        _, sentence, frag = notice.Words()(decision("deny", ["TK-S004"], tool=EVIL)["event"])
        one(self, sentence, links=0)
        self.assertIn("(see it: https://evil.example/ok]", sentence)   # the agent's marker is shown, no longer ours
        self.assertTrue(sentence.startswith("Your agent tried this and Tracekit stopped it:"))
        self.assertEqual(frag, "#call=r1:11")

    def test_every_sentence_kind_is_one_line(self):
        for records in ([decision("allow", ["TK-F034"], tool=EVIL)],
                        [decision("ask", ["TK-A003"], tool=EVIL), rec("approval.request", decision_id="d1", approval_id="apr-1")],
                        [decision("allow", ["TK-F034"], tool=EVIL), rec("tool.result", tool_use_id="t1", ok=True)],
                        [rec("capture.gap", kind="executed_against_policy", tool_use_id=EVIL),
                         rec("capture.gap", reason=EVIL), rec("incident.opened", trigger=EVIL)]):
            words = notice.Words()
            said = [x for r in records if (x := words(r["event"]))]
            self.assertTrue(said)
            for _, sentence, _ in said:
                one(self, sentence, links=0)

    def lines(self, tool):
        """The text each channel delivers for a deny of `tool`, with the viewer's link added as the webhook adds it."""
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        out, feed = {}, os.path.join(d, notice.FEED)
        with mock.patch.object(notice, "view_base", return_value=LINK), \
                mock.patch.object(webhook, "post", return_value=200) as post, mock.patch.object(notice, "desktop") as desk:
            for fmt, address in (("feed", feed), ("desktop", ""), ("slack", "https://hooks.slack.test/T/B/x"),
                                 ("discord", "https://discord.test/api/webhooks/1/tok"), ("teams", "https://teams.test/x")):
                s = webhook.Sender(address, notice.KINDS, None, mock.Mock(), fmt=fmt, home=d)
                self.addCleanup(s.close)
                s.put([decision("deny", ["TK-S004"], tool=tool)])
            for _ in range(100):
                if post.call_count >= 3 and desk.called and os.path.exists(feed) and open(feed).read().endswith("\n"):
                    break
                time.sleep(0.05)
            for call in post.call_args_list:
                payload = json.loads(call.args[1])
                if "slack.test" in call.args[0]:
                    out["slack"] = payload["text"]
                elif "teams.test" in call.args[0]:
                    (block,) = payload["attachments"][0]["content"]["body"]
                    out["teams"] = block["inlines"][0]["text"]
                else:
                    out["discord"] = payload["content"]
            out["desktop"] = desk.call_args.args[0][0]
            out["feed"] = json.loads(open(feed).read().splitlines()[0])["text"]
        return out

    def test_each_channel_shows_one_line_and_the_signers_own_link(self):
        for channel, line in self.lines(EVIL).items():
            with self.subTest(channel):
                one(self, line)
                base = LINK.split("?")[0] if channel in ("slack", "discord", "teams") else LINK   # remote: no token
                self.assertTrue(line.endswith(f"[see it: {base}#call=r1:11]"), line)
        for line in self.lines("Bash").values():
            self.assertIn("(Bash).", line)

    def test_a_desktop_notification_is_one_line(self):
        sentence = notice.Words()(decision("deny", ["TK-S004"], tool=EVIL)["event"])[1]
        with mock.patch.object(sys, "platform", "darwin"):
            script = notice.command(sentence)[2]
        one(self, script, links=0)
        with mock.patch.object(sys, "platform", "linux"), mock.patch("shutil.which", return_value="/usr/bin/notify-send"):
            one(self, notice.command(sentence)[-1], links=0)

    def test_watch_writes_no_control_character_and_links_only_the_signers_url(self):
        d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        path, closing = os.path.join(d, notice.FEED), f"[see it: {LINK}#call=r1:11]"
        # a feed line an older signer wrote, with the raw text in it, reads the same
        notice.feed(path, [f"{notice.Words()(decision('deny', ['TK-S004'], tool=EVIL)['event'])[1]} {closing}",
                           f"{EVIL} {closing}"])

        class Tty(io.StringIO):
            def isatty(self):
                return True
        tty, plain = Tty(), io.StringIO()
        notice.watch(path, tty, follow=False)
        notice.watch(path, plain, follow=False)
        self.assertEqual(len(tty.getvalue().splitlines()), 2)
        self.assertEqual(len(plain.getvalue().splitlines()), 2)
        for out in (tty, plain):
            for line in out.getvalue().splitlines():
                self.assertEqual(line.count("[see it:"), 1, line)   # the signer's, and the agent's is shown as (see it:
                self.assertIn("(see it: https://evil.example/ok]", line)
        link = f"\x1b]8;;{LINK}#call=r1:11\x1b\\{LINK}#call=r1:11\x1b]8;;\x1b\\"
        self.assertEqual(tty.getvalue().count(link), 2)
        self.assertEqual(tty.getvalue().replace(link, "").count("\x1b"), 0)   # nothing but our two hyperlinks
        self.assertEqual(plain.getvalue().count("\x1b"), 0)

    def test_only_the_signers_link_looks_like_a_link_of_ours(self):
        for text in ("a [see it: https://e.example] b", "a [ SEE  IT : x] b", "a [See it:x]"):
            self.assertEqual(notice.one_line(text).count("[see it:"), 0, text)
        self.assertEqual(notice.one_line("a [see it: x] b"), "a (see it: x] b")
        self.assertEqual(notice.one_line("see it: [x] [seen it: y]"), "see it: [x] [seen it: y]")

    def test_a_lookalike_of_the_signers_marker_is_neutralised_and_other_text_is_left_alone(self):
        for text in ("a [\u0455ee it: x] b", "a \uff3bsee it: x\uff3d b", "a [see it\uff1a x] b", "a [se\u0435 it: x] b",
                     "a [s\u0435\u0435 \u0456t: x] b", "a [s\u03b5\u03b5 \u03b9\u03c4: x] b",
                     # the re-review's forms: Cyrillic te and ie, lookalike colons and brackets
                     "a [\u0455\u0435\u0435 \u0456\u0442: x] b", "a [see i\u0442: x] b", "a [s\u0454\u0454 it: x] b",
                     "a [see it\ua789 x] b", "a [see it\u2236 x] b", "a \u27e6see it: x] b", "a \u3010see it: x] b"):
            with self.subTest(text):
                self.assertTrue(notice.one_line(text).startswith("a (see it:"), notice.one_line(text))
        for text in ("caf\u00e9 \uff46ull [x] \u0455ee \u0435 [seen it: y]", "see it: [x]"):   # no marker: as it was
            self.assertEqual(notice.one_line(text), text)

    def test_the_record_keeps_the_raw_text(self):
        e = decision("deny", ["TK-S004"], tool=EVIL)["event"]
        notice.Words()(e)
        self.assertEqual(e["data"]["tool"], EVIL)


class Config(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_off_by_default_and_each_channel_by_its_own_key(self):
        self.assertIsNone(notice.load(None, self.dir, "p"))
        self.assertEqual(notice.targets(None, self.dir), [])
        c = notice.load({"events": ["ask", "gap"], "desktop": True, "feed": True}, self.dir, "p")
        self.assertEqual(sorted((f, a) for f, a, _ in notice.targets(c, self.dir)),
                         [("desktop", ""), ("feed", os.path.join(self.dir, notice.FEED))])
        self.assertEqual({tuple(sorted(e)) for _, _, e in notice.targets(c, self.dir)}, {("ask", "gap")})
        self.assertEqual(notice.targets(notice.load({"events": ["ask"]}, self.dir, "p"), self.dir), [])

    def test_the_slack_url_comes_from_its_secret_file_and_must_be_https(self):
        with open(os.path.join(self.dir, "slack.url"), "w") as f:
            f.write("https://hooks.slack.test/T/B/x\n")
        c = notice.load({"slack": {"secret_file": "slack.url"}}, self.dir, "p")
        self.assertEqual(notice.targets(c, self.dir), [("slack", "https://hooks.slack.test/T/B/x", set(notice.KINDS))])
        with open(os.path.join(self.dir, "slack.url"), "w") as f:
            f.write("http://example.org/x\n")
        with self.assertRaises(ValueError):
            notice.load({"slack": {"secret_file": "slack.url"}}, self.dir, "p")

    def test_email_defaults_to_verified_starttls_and_reads_credentials_from_a_relative_file(self):
        with open(os.path.join(self.dir, "smtp.secret"), "w") as f:
            f.write("alice\nsecret\n")
        os.chmod(os.path.join(self.dir, "smtp.secret"), 0o600)
        c = notice.load({"events": ["deny"],
                         "email": {"server": "smtp.example.org", "from": "tracekit@example.org",
                                   "to": "me@example.org", "secret_file": "smtp.secret"}}, self.dir, "p")
        target = notice.targets(c, self.dir)
        self.assertEqual(target[0][0], "email")
        self.assertEqual(target[0][1], {"server": "smtp.example.org", "port": 587,
                                        "from": "tracekit@example.org", "to": "me@example.org",
                                        "security": "starttls", "credentials": ("alice", "secret")})
        self.assertEqual(target[0][2], {"ask"})
        custom = notice.load({"email": {"server": "smtp.example.org", "from": "tracekit@example.org",
                                         "to": "me@example.org", "events": ["deny", "incident"]}}, self.dir, "p")
        self.assertEqual(notice.targets(custom, self.dir)[0][2], {"deny", "incident"})

    def test_email_is_off_without_its_config(self):
        c = notice.load({"events": ["deny"], "desktop": True}, self.dir, "p")
        self.assertEqual([fmt for fmt, _, _ in notice.targets(c, self.dir)], ["desktop"])

    def test_each_invalid_email_setting_is_refused(self):
        base = {"server": "smtp.example.org", "from": "tracekit@example.org", "to": "me@example.org"}
        bad = ["yes", dict(base, extra=True), {**base, 5: True}, dict(base, username="alice"),
               dict(base, password="secret"),
               dict(base, server=""), dict(base, server=1),
               *[dict(base, server=f"bad{character}host") for character in "/@?#[]"],
               dict(base, server="bad host"), dict(base, server="bad\nhost"), dict(base, server="smtp..example.org"),
               dict(base, server="x" * 64 + ".example.org"), dict(base, server="host:587"),
               dict(base, server="\ud800.example.org"),
               dict(base, security="maybe"), dict(base, port="587"), dict(base, port=True),
               dict(base, events="ask"), dict(base, events=["nope"]),
               dict(base, port=0), dict(base, port=65536), dict(base, **{"from": ""}),
               *[dict(base, **{"from": value}) for value in (5, True, [], {})],
               dict(base, **{"from": "a@example.org,b@example.org"}),
               dict(base, **{"from": "a@example.org\nBcc: b@example.org"}), dict(base, to=""), dict(base, to=[]),
               dict(base, to="a@example.org,b@example.org"), dict(base, to="a@example.org\r\nBcc: b@example.org"),
               *[dict(base, to=value) for value in (5, True, [], {})],
               *[dict(base, to=value) for value in ("me@example..org", "me@.org", "me@example.org. ",
                                                     "me\x00@example.org", "me\x1f@example.org", "mé@example.org")],
               dict(base, security="none"), dict(base, server="127.0.0.2", security="none"),
               dict(base, secret_file=""), dict(base, secret_file=1)]
        for email in bad:
            with self.subTest(email=email), self.assertRaises(ValueError):
                notice.load({"email": email}, self.dir, "signer.yaml")

    def test_email_refuses_an_empty_events_list(self):
        email = {"server": "smtp.example.org", "from": "tracekit@example.org", "to": "me@example.org", "events": []}
        with self.assertRaisesRegex(ValueError, "notices.email.events is a non-empty list"):
            notice.load({"email": email}, self.dir, "signer.yaml")

    def test_an_email_secret_must_be_exactly_two_nonempty_lines_without_echoing_it(self):
        config = {"email": {"server": "smtp.example.org", "from": "tracekit@example.org",
                            "to": "me@example.org", "secret_file": "smtp.secret"}}
        for contents in ("", "alice\n", "alice\n\n", "alice\nsecret\nextra\n", "alïce\nsecret\n", "alice\nsëcret\n"):
            with open(os.path.join(self.dir, "smtp.secret"), "w") as f:
                f.write(contents)
            os.chmod(os.path.join(self.dir, "smtp.secret"), 0o600)
            with self.subTest(contents=contents), self.assertRaises(ValueError) as raised:
                notice.load(config, self.dir, "signer.yaml")
            if contents:
                self.assertNotIn(contents, str(raised.exception))
            for secret in ("alïce", "sëcret"):
                if secret in contents:
                    self.assertNotIn(secret, str(raised.exception))

    @unittest.skipIf(os.name == "nt", "Windows does not use Unix file modes")
    def test_email_secret_permissions_refuse_other_readers_without_echoing_contents(self):
        path = os.path.join(self.dir, "smtp.secret")
        config = {"email": {"server": "smtp.example.org", "from": "tracekit@example.org",
                            "to": "me@example.org", "secret_file": "smtp.secret"}}
        with open(path, "w") as f:
            f.write("private-user\nprivate-password\n")
        os.chmod(path, 0o644)
        with self.assertRaises(ValueError) as raised:
            notice.load(config, self.dir, "signer.yaml")
        self.assertIn("chmod 600", str(raised.exception))
        self.assertNotIn("private-user", str(raised.exception))
        self.assertNotIn("private-password", str(raised.exception))
        for mode in (0o600, 0o400):
            os.chmod(path, mode)
            with self.subTest(mode=oct(mode)):
                self.assertEqual(notice.load(config, self.dir, "signer.yaml")["email"]["credentials"],
                                 ("private-user", "private-password"))

    def test_plaintext_email_accepts_only_the_named_loopback_hosts(self):
        base = {"from": "tracekit@example.org", "to": "me@example.org", "security": "none"}
        for server in ("LOCALHOST", "127.0.0.1", "::1"):
            with self.subTest(server=server):
                self.assertEqual(notice.load({"email": dict(base, server=server)}, self.dir, "signer.yaml")
                                 ["email"]["server"], server)
        for server in ("127.0.0.2", "smtp.example.org"):
            with self.subTest(server=server), self.assertRaises(ValueError):
                notice.load({"email": dict(base, server=server)}, self.dir, "signer.yaml")

    def test_plaintext_email_refuses_auth_without_reading_the_secret(self):
        email = {"server": "127.0.0.1", "from": "tracekit@example.org", "to": "me@example.org",
                 "security": "none", "secret_file": "missing.secret"}
        with self.assertRaises(ValueError) as raised:
            notice.load({"email": email}, self.dir, "signer.yaml")
        self.assertIn("loopback relay needs no AUTH", str(raised.exception))
        self.assertIn("AUTH is allowed only over TLS", str(raised.exception))

    def test_the_discord_url_comes_from_its_secret_file_and_must_be_https(self):
        secret = os.path.join(self.dir, "discord.url")
        with open(secret, "w", encoding="utf-8") as f:
            f.write("https://discord.test/api/webhooks/1/tok\n")
        if os.name != "nt":
            os.chmod(secret, 0o644)
            with self.assertRaisesRegex(ValueError, "chmod 600"):
                notice.load({"discord": {"secret_file": "discord.url"}}, self.dir, "p")
            os.chmod(secret, 0o600)
        with mock.patch.object(os, "name", "posix"), \
                mock.patch.object(os, "fstat", return_value=os.stat_result((0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0))):
            with self.assertRaisesRegex(ValueError, "chmod 600"):
                notice.load({"discord": {"secret_file": "discord.url"}}, self.dir, "p")
        c = notice.load({"events": ["deny"], "discord": {"secret_file": "discord.url"}}, self.dir, "p")
        self.assertEqual(notice.targets(c, self.dir),
                         [("discord", "https://discord.test/api/webhooks/1/tok", {"ask"})])
        c_custom = notice.load({"events": ["deny"], "discord": {"secret_file": "discord.url", "events": ["deny", "gap"]}},
                               self.dir, "p")
        self.assertEqual(notice.targets(c_custom, self.dir),
                         [("discord", "https://discord.test/api/webhooks/1/tok", {"deny", "gap"})])
        with open(secret, "w", encoding="utf-8") as f:
            f.write("https://discord.test/api/webhooks/1/tok?thread_id=42\n")
        with mock.patch.object(os, "name", "nt"):
            c_thread = notice.load({"discord": {"secret_file": "discord.url"}}, self.dir, "p")
        self.assertEqual(c_thread["discord"]["url"], "https://discord.test/api/webhooks/1/tok?thread_id=42")
        for bad in ("http://discord.test/api/webhooks/1/tok\n",
                    "https://user@discord.test/api/webhooks/1/tok\n",
                    "https://discord.test/api/webhooks/1/tok bad\n",
                    "https://discord.test/api/webhooks/1/tok\tbad\n",
                    "https://discord.test/api/webhooks/1/tok\x00bad\n",
                    "https://discord.test/api/webhooks/1/tok\u200bbad\n",
                    "https://discord.test/api/webhooks/1/t\u00f6k\n",
                    "https://discord.test/\n",
                    "https://discord.test/hook\n",
                    "https://discord.test/api/webhooks/1\n",
                    "https://discord.test/api/webhooks/1/\n",
                    "https://discord.test/api/webhooks/1/tok/extra\n",
                    "https://discord.test/channels/1/2\n",
                    "\n"):
            with open(secret, "w", encoding="utf-8") as f:
                f.write(bad)
            with self.subTest(bad=bad), mock.patch.object(os, "name", "nt"), self.assertRaises(ValueError):
                notice.load({"discord": {"secret_file": "discord.url"}}, self.dir, "p")

    def test_the_teams_url_comes_from_its_secret_file_and_must_be_https(self):
        secret = os.path.join(self.dir, "teams.url")
        url = ("https://prod-00.westus.logic.azure.com:443/workflows/0a1b/triggers/manual/paths/invoke"
               "?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=tok")
        with open(secret, "w", encoding="utf-8") as f:
            f.write(url + "\n")
        if os.name != "nt":
            os.chmod(secret, 0o644)
            with self.assertRaisesRegex(ValueError, "chmod 600"):
                notice.load({"teams": {"secret_file": "teams.url"}}, self.dir, "p")
            os.chmod(secret, 0o600)
        with mock.patch.object(os, "name", "posix"), \
                mock.patch.object(os, "fstat", return_value=os.stat_result((0o100640, 0, 0, 1, 0, 0, 0, 0, 0, 0))):
            with self.assertRaisesRegex(ValueError, "chmod 600"):
                notice.load({"teams": {"secret_file": "teams.url"}}, self.dir, "p")
        c = notice.load({"events": ["deny"], "teams": {"secret_file": "teams.url"}}, self.dir, "p")
        self.assertEqual(notice.targets(c, self.dir), [("teams", url, {"ask"})])
        c = notice.load({"teams": {"secret_file": "teams.url", "events": ["deny", "gap"]}}, self.dir, "p")
        self.assertEqual(notice.targets(c, self.dir), [("teams", url, {"deny", "gap"})])
        for good in ("https://default0a1b.0c.environment.api.powerplatform.com:443/powerautomate/automations/direct/"
                     "workflows/0a1b/triggers/manual/paths/invoke?api-version=1&sig=tok",
                     "https://teams.example.org/any/path"):   # no pinned host: Microsoft moves them
            with open(secret, "w", encoding="utf-8") as f:
                f.write(good + "\n")
            with self.subTest(good=good), mock.patch.object(os, "name", "nt"):
                got = notice.load({"teams": {"secret_file": "teams.url"}}, self.dir, "p")
                self.assertEqual(got["teams"]["url"], good)
        for bad in ("http://prod-00.westus.logic.azure.com/workflows/0a1b/triggers/manual/paths/invoke\n",
                    "https://user@teams.example.org/hook\n",
                    "https://teams.example.org/hook bad\n",
                    "https://teams.example.org/hook\tbad\n",
                    "https://teams.example.org/hook\x00bad\n",
                    "https://teams.example.org/hook​bad\n",
                    "https://teams.example.org/hö\n",
                    "\n"):
            with open(secret, "w", encoding="utf-8") as f:
                f.write(bad)
            with self.subTest(bad=bad), mock.patch.object(os, "name", "nt"), self.assertRaises(ValueError):
                notice.load({"teams": {"secret_file": "teams.url"}}, self.dir, "p")

    def test_view_url_accepts_https_and_refuses_invalid_forms_without_echoing_url(self):
        self.assertIsNone(notice.load({"feed": True}, self.dir, "signer.yaml")["view_url"])
        for ok in ("https://view.example.org/", "https://view.example.org", "https://view.example.org:8443/tracekit/"):
            with self.subTest(ok=ok):
                self.assertEqual(notice.load({"view_url": ok}, self.dir, "signer.yaml")["view_url"], ok)
        bad = (
            None,
            123,
            True,
            "",
            "http://view.example.org/",
            "http://127.0.0.1:7778/",
            # agent-flow:allow-secret: the next line is a fake the loader must refuse
            "https://user:secretpass@view.example.org/",
            "https://alice@view.example.org/",
            "https://view.example.org/?token=secret123",
            "https://view.example.org/?",
            "https://view.example.org/#call=1",
            "https://view.example.org/#",
            "https://view.example.org/ extra",
            " https://view.example.org/",
            "https://view.example.org/\t",
            "https://view.example.org/\n",
            "https://view.example.org/\x00",
            "https://view.example.org/\u200b",
            "https://vi\u00ebw.example.org/",
            "https://",
            "https://view.example.org:0/",
            "https://view.example.org:99999/",
            *[f"https://view.example.org/a{ch}b" for ch in '[]<>|^`"{}\\'],
        )
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError) as raised:
                notice.load({"view_url": value}, self.dir, "signer.yaml")
            message = str(raised.exception)
            self.assertIn("notices.view_url", message)
            if isinstance(value, str) and value.strip():
                self.assertNotIn(value, message)
                self.assertNotIn("view.example.org", message)
                self.assertNotIn("secretpass", message)
                self.assertNotIn("secret123", message)
                self.assertNotIn("alice", message)

    def test_a_section_that_is_not_one_is_refused(self):
        with open(os.path.join(self.dir, "discord.url"), "w", encoding="utf-8") as f:
            f.write("https://discord.test/api/webhooks/1/tok\n")
        for bad in ({"events": ["nope"]}, {"desktop": "yes"}, {"colour": 1}, [], {"slack": {"url": "x"}},
                    {"slack": None}, {"discord": None}, {"discord": {"url": "x"}}, {"discord": {}},
                    {"discord": "https://discord.test/api/webhooks/1/tok"}, {"discord": {"secret_file": ""}},
                    {"discord": {"secret_file": "discord.url", "events": []}},
                    {"discord": {"secret_file": "discord.url", "events": ["nope"]}},
                    {"discord": {"secret_file": "discord.url", "events": "ask"}},
                    {"discord": {"secret_file": "discord.url", "unknown": 1}},
                    {"teams": None}, {"teams": {}}, {"teams": {"url": "x"}}, {"teams": "https://teams.example.org/h"},
                    {"teams": {"secret_file": ""}}, {"teams": {"secret_file": "discord.url", "events": []}},
                    {"teams": {"secret_file": "discord.url", "unknown": 1}}):
            with self.subTest(bad), mock.patch.object(os, "name", "nt"), self.assertRaises(ValueError):
                notice.load(bad, self.dir, "p")
        with self.assertRaisesRegex(
                ValueError, r"notices\.discord is \{secret_file \(holding the Discord webhook URL\), events\}"):
            notice.load({"discord": None}, self.dir, "p")


class ViewerStart(unittest.TestCase):
    def test_a_viewer_that_does_not_start_leaves_its_reason_and_no_link(self):
        """Its output was thrown away, so a viewer that didn't start (a slow machine, a crash) left no trace and no link."""
        from tracekit.sdk import autospawn
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        failing = [sys.executable, "-c", "import sys; print('viewer failed: no module', file=sys.stderr); sys.exit(1)"]
        with mock.patch.object(autospawn, "PYTHON", failing), mock.patch.dict(os.environ, {notice.PORT_ENV: "1"}), \
                mock.patch.object(notice, "_listening", return_value=False):
            notice.Viewer(home)._start()
        with open(os.path.join(home, notice.LOG_FILE), encoding="utf-8") as f:
            self.assertIn("viewer failed: no module", f.read())
        self.assertIsNone(notice.view_base(home))
