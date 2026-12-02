"""The signer's notices (tracekit.signer.notice): a sentence per record kind, and each channel it is delivered by."""
import io
import json
import os
import quopri
import shutil
import socketserver
import smtplib
import sys
import tempfile
import threading
import time
import unittest
from email import policy
from email.parser import BytesParser
from unittest import mock

import pytest

from factories import machine_scale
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

    def sender(self, fmt, address="", events=notice.KINDS, home=None):
        s = webhook.Sender(address, events, None, self.dropped, fmt=fmt, home=home)
        self.addCleanup(s.close)
        return s

    def secret_read(self):
        return [dict(decision("allow", ["TK-F034"]), said=None)]

    def wait(self, condition):
        for _ in range(100):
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
            for fmt, address in (("feed", feed), ("desktop", ""), ("slack", "https://hooks.slack.test/T/B/x")):
                s = webhook.Sender(address, notice.KINDS, None, mock.Mock(), fmt=fmt, home=d)
                self.addCleanup(s.close)
                s.put([decision("deny", ["TK-S004"], tool=tool)])
            for _ in range(100):
                if post.called and desk.called and os.path.exists(feed) and open(feed).read().endswith("\n"):
                    break
                time.sleep(0.05)
            out["slack"] = json.loads(post.call_args.args[1])["text"]
            out["desktop"] = desk.call_args.args[0][0]
            out["feed"] = json.loads(open(feed).read().splitlines()[0])["text"]
        return out

    def test_each_channel_shows_one_line_and_the_signers_own_link(self):
        for channel, line in self.lines(EVIL).items():
            with self.subTest(channel):
                one(self, line)
                base = LINK.split("?")[0] if channel == "slack" else LINK   # Slack's link has no token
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

    def test_a_section_that_is_not_one_is_refused(self):
        for bad in ({"events": ["nope"]}, {"desktop": "yes"}, {"colour": 1}, [], {"slack": {"url": "x"}}):
            with self.subTest(bad), self.assertRaises(ValueError):
                notice.load(bad, self.dir, "p")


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
