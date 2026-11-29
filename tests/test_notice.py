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

    def test_the_feed_gets_one_line_per_sentence_and_watch_prints_them(self):
        path = os.path.join(self.dir, notice.FEED)
        self.sender("feed", path).put([decision("deny", ["TK-S004"], tool="Read")])
        self.assertTrue(self.wait(lambda: os.path.exists(path)))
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
        self.assertTrue(self.wait(lambda: os.path.exists(path)))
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
        link = "http://127.0.0.1:7778/?token=" + "t" * 40 + "#run=r1&seq=3"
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
        link = "http://127.0.0.1:7778/?token=" + "t" * 60 + "#run=r1&seq=3"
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
