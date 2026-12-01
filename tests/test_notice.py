"""The signer's notices (tracekit.signer.notice): a sentence per record kind, and each channel it is delivered by."""
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from tracekit.signer import metrics, notice, webhook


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
                        rec("approval.consumed", tool_use_id="t1"), rec("tool.result", tool_use_id="t1", ok=True))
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

    def sender(self, fmt, address="", events=notice.KINDS):
        s = webhook.Sender(address, events, None, self.dropped, fmt=fmt)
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

    def test_a_slow_channel_never_blocks_the_writer(self):
        release = threading.Event()
        dropped = mock.Mock()
        with mock.patch.object(notice, "feed", lambda path, texts: release.wait(30)), mock.patch.object(webhook, "QUEUE", 3):
            s = webhook.Sender("x", notice.KINDS, None, dropped, fmt="feed")
            started = time.monotonic()
            for _ in range(50):
                s.put([decision("deny", ["TK-S004"])])   # what the writer does for each record
            self.assertLess(time.monotonic() - started, 2)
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
