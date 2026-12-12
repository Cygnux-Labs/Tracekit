"""The technical report's tables are generated from eval/results/*.json and must not drift from them; `tracekit report`
summarises a window of a signer's store on one page."""
import argparse
import collections
import contextlib
import datetime
import io
import json
import os
import pathlib
import re
import shlex
import socket
import sys
import time
import types
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import patch_env, report_problems, v2rec, wait_for  # noqa: E402
from report import tables  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import __version__, cli, report as weekly, view  # noqa: E402
from tracekit.format import canon  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.sdk import autospawn  # noqa: E402
from tracekit.sdk.client import Client, Incompatible  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.signer.pipeline import SIGNER_RUN  # noqa: E402
from tracekit.verify import v2  # noqa: E402


class ReaderWithoutKeyRecords:
    """A store reader without key_records, as PostgresReader: an export reads the whole log up to the checkpoint for
    the key records; counts those reads."""

    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.key_scans = 0

    def __getattr__(self, name):
        if name == "key_records":
            raise AttributeError(name)
        return getattr(self.wrapped, name)

    def iter_range(self, start, stop):
        if start == 0 and stop == self.wrapped.checkpoint_latest()[0]:
            self.key_scans += 1
        return self.wrapped.iter_range(start, stop)


class Report(unittest.TestCase):
    def setUp(self):
        with open(tables.REPORT) as f:
            self.text = f.read()

    def test_tables_match_the_eval_results(self):
        self.assertEqual(tables.render(self.text), self.text, "run python3 report/tables.py")

    def test_a_hand_edited_number_is_caught(self):
        edited = self.text.replace("| 30/30 |", "| 29/30 |", 1)
        self.assertNotEqual(edited, self.text)
        self.assertNotEqual(tables.render(edited), edited)

    def test_an_e8_case_the_signer_failed_to_refuse_says_so(self):
        # a case answered by the signer, not a hook: its success sentence must not stand in for a failure
        row = tables.e8({"E8v2.5": {"caught": False, "meaning": "the agent's own approve is refused"},
                         "E8v2.2": {"caught": False, "hook_exit_code": None}, "_gate": {"passed": False}})
        self.assertIn("| E8v2.5 | **no** | not refused |", row)
        self.assertIn("| E8v2.2 | **no** | not refused |", row)

    def test_every_table_is_in_the_report(self):
        self.assertEqual(sorted(re.findall(r"<!-- table (\S+) -->", self.text)), sorted(tables.TABLES))

    def test_relative_links_resolve(self):
        for link in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", self.text):
            if not link.startswith(("http://", "https://")):
                self.assertTrue(os.path.exists(os.path.join(ROOT, "report", link)), link)


POLICY = """description: report test
deny:
  - {id: T-RM, tool: rm, pattern: '^', reason: deleting files}
  - {id: T-PUSH, tool: Bash, pattern: 'git push', reason: pushing}
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
flag:
  - {id: T-NET, tool: Bash, pattern: curl, reason: reaching the network}
  - {id: T-PATH, tool: rm, pattern: path, reason: a path}
  - {id: LEAKMARK-rule.acme-prod-db.internal, tool: Bash, pattern: LEAKMARK-host, reason: a host of our own}
"""
SECRET = "ghp_" + "Zx9" * 12   # a GitHub token: redaction changes the call's arguments, so they are never shown
BETA = CallerIdentity("uid", "999003", True)


class WorkDone(unittest.TestCase):
    def records(self):
        records = [v2rec(0, "run.registered", {"agent": {"name": "codex"}})]
        commands = ((1, "git commit -m x", "allow", True), (3, "git push origin main", "deny", None),
                    (4, "pytest -q", "allow", True), (6, "python -m pytest", "allow", False),
                    (8, "python -m build", "allow", True))
        args = {}
        for seq, command, decision, ok in commands:
            tid, did = f"t{seq}", f"d{seq}"
            records.append(v2rec(seq, "policy.decision", {"tool_use_id": tid, "decision_id": did, "tool": "Bash",
                                                           "decision": decision}))
            args[(("default", "r1"), seq)] = {"command": command}
            if ok is not None:
                records.append(v2rec(seq + 1, "tool.result", {"tool_use_id": tid, "decision_id": did, "ok": ok}))
        records += [
            v2rec(10, "ext", {"name": "workspace.effect", "changes": [{"op": "created"}, {"op": "modified"}],
                              "more": 2, "truncated": True}),
            v2rec(11, "model.exchange", {"phase": "response", "model": "priced", "exchange_id": "x1",
                                          "usage": {"input_tokens": 100, "output_tokens": 20}}),
            v2rec(12, "model.exchange", {"phase": "response", "model": "unknown", "exchange_id": "x2",
                                          "usage": {"input_tokens": 30, "output_tokens": 5}})]
        return records, args

    def command_work(self, commands, tool="Bash"):
        """Work for `(command, result ok or None)` calls; None means no result record."""
        records, args = [], {}
        for i, (command, ok) in enumerate(commands):
            seq, tid, did = i * 2, f"t{i}", f"d{i}"
            records.append(v2rec(seq, "policy.decision", {"tool_use_id": tid, "decision_id": did, "tool": tool,
                                                            "decision": "allow"}))
            args[(("default", "r1"), seq)] = {"command": command}
            if ok is not None:
                records.append(v2rec(seq + 1, "tool.result", {"tool_use_id": tid, "decision_id": did, "ok": ok}))
        return weekly._work_done([(("default", "r1"), "codex", "person", records)], args), records, args

    def test_every_work_number_and_text(self):
        records, args = self.records()
        prices = weekly.Prices({"models": {"priced": {"input": 1, "output": 2}}})
        work = weekly._work_done([(("default", "r1"), "codex", "uid:501 (attested)", records)], args, prices,
                                 "prices.json")
        self.assertEqual(work["files"], {"reported": 1, "created": 1, "modified": 1, "deleted": 0, "more": 2,
                                         "truncated": 1})
        self.assertEqual(work["pushes"], {"asked": 1, "ran": 0, "failed": 0, "denied": 1})
        self.assertEqual((work["commits"], work["tests"], work["builds"]),
                         ({"asked": 1, "made": 1}, {"asked": 2, "ran": 2, "passed": 1},
                          {"asked": 1, "ran": 1, "passed": 1}))
        self.assertEqual((work["shell_calls"], work["tokens"], work["unpriced_tokens"]),
                         ({"total": 5, "read": 5, "complete": True}, 155, 35))
        self.assertAlmostEqual(work["cost"], .00014)
        rendered = "\n".join(weekly._work_lines(work))
        for want in ("1 created, 1 modified, 2 more, maybe more (the hook's look was cut short)",
                     "1 push asked, 0 ran (0 failed, 1 denied)",
                     "2 tests asked, 2 ran (1 passed)", "1 build asked, 1 ran (1 passed)",
                     "tokens: 155 tokens   cost: USD 0.00014   35 tokens unpriced"):
            self.assertIn(want, rendered)
        self.assertNotIn("git commit", rendered)
        self.assertEqual(weekly._work_tokens({"tokens": 1, "cost": None, "unpriced_tokens": 0}, compact=True),
                         "1 token")

    def test_empty_and_unreadable_states(self):
        empty = weekly._work_done([], {})
        text = "\n".join(weekly._work_lines(empty))
        self.assertIn("none reported", text)
        self.assertIn("none recorded", text)
        self.assertIn("shell calls not read: 0", text)
        records, args = self.records()
        unreadable = weekly._work_done([(("default", "r1"), "codex", "person", records)], {})
        self.assertEqual(unreadable["shell_calls"], {"total": 5, "read": 0, "complete": False})
        self.assertIsNone(unreadable["pushes"]["asked"])
        self.assertIn("shell calls not read: 5 (pass --content)",
                      "\n".join(weekly._work_lines(unreadable)))
        readable = weekly._work_done([(("default", "r1"), "codex", "person", records)], args)
        self.assertEqual(readable["shell_calls"], {"total": 5, "read": 5, "complete": True})

    def test_a_rejected_held_push_is_not_a_deny(self):
        records, args = self.records()
        decision = next(r for r in records if r["event"]["run_seq"] == 3)
        decision["event"]["data"]["decision"] = "ask"
        records += [v2rec(13, "approval.request", {"approval_id": "a1", "binding": {"tool_call_id": "t3"}}),
                    v2rec(14, "approval", {"approval_id": "a1", "decision": "reject"})]
        work = weekly._work_done([(("default", "r1"), "codex", "person", records)], args)
        self.assertEqual(work["pushes"], {"asked": 1, "ran": 0, "failed": 0, "denied": 0})

    def test_approved_retries_fold_into_the_held_push_and_test(self):
        """The blocked call owns the retry's result: neither command is a second piece of work."""
        records = []
        args = {}
        for seq, name, command in ((0, "push", "git push --tags"), (6, "test", "pytest -q")):
            held, retry, approval = f"held-{name}", f"retry-{name}", f"approval-{name}"
            held_decision, retry_decision = f"decision-held-{name}", f"decision-retry-{name}"
            records += [
                v2rec(seq, "policy.decision", {"tool_use_id": held, "decision_id": held_decision,
                                                "tool": "Bash", "decision": "ask"}),
                v2rec(seq + 1, "approval.request", {"approval_id": approval,
                                                     "binding": {"tool_call_id": held}}),
                v2rec(seq + 2, "approval", {"approval_id": approval, "tool_use_id": held,
                                             "decision": "approve", "approver": "uid:1"}),
                v2rec(seq + 3, "policy.decision", {"tool_use_id": retry, "decision_id": retry_decision,
                                                    "tool": "Bash", "decision": "ask"}),
                v2rec(seq + 4, "approval.consumed", {"approval_id": approval, "tool_use_id": retry},
                      tool_call_id=retry, ext={"approval.decision": retry_decision}),
                v2rec(seq + 5, "tool.result", {"tool_use_id": retry, "decision_id": retry_decision, "ok": True}),
            ]
            args[(('default', 'r1'), seq)] = {"command": command}
            args[(('default', 'r1'), seq + 3)] = {"command": command}

        work = weekly._work_done([(("default", "r1"), "codex", "person", records)], args)
        self.assertEqual(work["pushes"], {"asked": 1, "ran": 1, "failed": 0, "denied": 0})
        self.assertEqual(work["tests"], {"asked": 1, "ran": 1, "passed": 1})

    def test_latest_approved_retry_result_decides_whether_a_commit_was_made(self):
        def decision(seq, call, attempt=None):
            return {"event": {"type": "policy.decision", "run_seq": seq,
                              "tool_call_id": call, "attempt": attempt,
                              "data": {"tool_use_id": call, "tool": "Bash",
                                       "decision": "ask"}}}

        held = {"decision": decision(1, "held"), "seq": 1,
                "approval": {"ran_by": "retry"}}
        failed = {"decision": decision(2, "retry", 1), "seq": 2,
                  "approval": {"retry_of": "held"},
                  "result": {"event": {"data": {"ok": False}}}}
        passed = {"decision": decision(3, "retry", 2), "seq": 3,
                  "approval": {"retry_of": "held"},
                  "result": {"event": {"data": {"ok": True}}}}
        with mock.patch.object(weekly, "_calls",
                               return_value={1: held, 2: failed, 3: passed}):
            work = weekly._work_done(
                [(("default", "r1"), "codex", "person", [])],
                {(("default", "r1"), 1): {"command": "git commit -m x"}})
        self.assertEqual(work["commits"], {"asked": 1, "made": 1})

    def test_git_stash_push_is_not_a_push(self):
        records = [v2rec(0, "policy.decision", {"tool_use_id": "t", "decision_id": "d", "tool": "Bash",
                                                 "decision": "allow"}),
                   v2rec(1, "tool.result", {"tool_use_id": "t", "decision_id": "d", "ok": True})]
        args = {(('default', 'r1'), 0): {"command": "git stash push -m wip"}}
        work = weekly._work_done([(("default", "r1"), "codex", "person", records)], args)
        self.assertEqual(work["pushes"], {"asked": 0, "ran": 0, "failed": 0, "denied": 0})

    def test_all_command_running_tools_and_argument_shapes_are_read(self):
        records, args = [], {}
        shapes = (("Bash", {"command": "pytest -q"}), ("bash", {"cmd": "pytest -q"}),
                  ("shell", {"commands": ["pytest -q"]}), ("local_shell", {"command": ["pytest", "-q"]}),
                  ("exec_command", {"cmd": ["pytest", "-q"]}),
                  ("container.exec", {"commands": ["pytest -q"]}), ("Bash", {"script": "pytest -q"}))
        for i, (tool, body) in enumerate(shapes):
            seq, tid, did = i * 2, f"t{i}", f"d{i}"
            records += [v2rec(seq, "policy.decision", {"tool_use_id": tid, "decision_id": did, "tool": tool,
                                                        "decision": "allow"}),
                        v2rec(seq + 1, "tool.result", {"tool_use_id": tid, "decision_id": did, "ok": True})]
            args[(("default", "r1"), seq)] = body
        work = weekly._work_done([(("default", "r1"), "codex", "person", records)], args)
        self.assertEqual(work["tests"], {"asked": 7, "ran": 7, "passed": 7})
        self.assertEqual(work["shell_calls"], {"total": 7, "read": 7, "complete": True})

    def test_unread_and_partly_read_shell_counts_are_not_false_zeroes(self):
        _, records, args = self.command_work((("git push origin main", True), ("pytest -q", True)))
        unread = weekly._work_done([(("default", "r1"), "codex", "person", records)], {})
        self.assertEqual(unread["shell_calls"], {"total": 2, "read": 0, "complete": False})
        self.assertIsNone(unread["pushes"]["asked"])
        self.assertTrue({"run_terminal_command", "execute_command", "attempt_completion", "run_shell_command",
                         "Bash"} <= weekly.SHELL_TOOLS)   # attempt_completion: Cline's legacy table maps it to Bash
        self.assertIsNone(unread["by_agent"]["codex"]["tests"]["ran"])
        self.assertIn("not counted (no shell call's arguments read)", "\n".join(weekly._work_lines(unread)))

        partial = weekly._work_done([(("default", "r1"), "codex", "person", records)],
                                    {next(iter(args)): next(iter(args.values()))})
        self.assertEqual(partial["shell_calls"], {"total": 2, "read": 1, "complete": False})
        self.assertEqual(partial["pushes"]["asked"], 1)
        self.assertIn("at least 1 push asked", "\n".join(weekly._work_lines(partial)))

    def test_commits_need_a_successful_result_and_dry_run_is_not_a_commit(self):
        work, _, _ = self.command_work((("git commit -m failed", False), ("git commit -m unfinished", None),
                                         ("git commit --dry-run", True), ("git commit -n -m made", True),
                                         ("git commit -am x --dry-run", True), ("git commit -m '--dry-run'", True)))
        self.assertEqual(work["commits"], {"asked": 4, "made": 2})   # a message reading --dry-run is a commit
        self.assertIn("4 commits asked, 2 made", "\n".join(weekly._work_lines(work)))

    def test_tests_and_builds_without_results_are_still_asked(self):
        work, _, _ = self.command_work((("pytest -q", None), ("python -m build", None)))
        self.assertEqual(work["tests"], {"asked": 1, "ran": 0, "passed": 0})
        self.assertEqual(work["builds"], {"asked": 1, "ran": 0, "passed": 0})
        rendered = "\n".join(weekly._work_lines(work))
        self.assertIn("1 test asked, 0 ran (0 passed)", rendered)
        self.assertIn("1 test asked/0 ran", rendered)
        self.assertIn("1 build asked/0 ran", rendered)

    def test_a_failed_push_is_named(self):
        work, _, _ = self.command_work((("git push origin main", False),))
        self.assertEqual(work["pushes"], {"asked": 1, "ran": 1, "failed": 1, "denied": 0})
        self.assertIn("1 push asked, 1 ran (1 failed, 0 denied)", "\n".join(weekly._work_lines(work)))

    def test_model_turns_without_usage_are_not_called_no_model_exchange(self):
        missing = [v2rec(0, "model.exchange", {"phase": "response", "model": "m", "exchange_id": "x"})]
        only = weekly._work_done([(("default", "r1"), "codex", "person", missing)], {})
        self.assertEqual(only["model_turns_without_usage"], 1)
        self.assertEqual(weekly._work_tokens(only), "none recorded (1 model turn without usage)")
        some = missing + [v2rec(1, "model.exchange", {"phase": "response", "model": "m", "exchange_id": "y",
                                                        "usage": {"input_tokens": 2, "output_tokens": 1}})]
        mixed = weekly._work_done([(("default", "r1"), "codex", "person", some)], {})
        self.assertEqual((mixed["tokens"], mixed["model_turns_without_usage"]), (3, 1))
        self.assertIn("at least 3 tokens   1 model turn without usage", weekly._work_tokens(mixed))

        zero = [v2rec(0, "model.exchange", {"phase": "response", "model": "m", "exchange_id": "z",
                                             "usage": {}})]
        zero_work = weekly._work_done([(("default", "r1"), "codex", "person", zero)], {})
        self.assertEqual(weekly._work_tokens(zero_work), "none recorded (1 model turn with zero token usage)")

    def test_report_classifier_matches_programs_not_mentions(self):
        commands = (("git commit -m 'make pytest config stricter'", True), ("cat pytest.ini", True),
                    ("pip install pytest", True), ("npm install --save-dev vitest", True), ("which tsc", True))
        commands += (("pytest '", True),)   # parser failure: the report guesses no category
        work, _, _ = self.command_work(commands)
        self.assertEqual(work["tests"], {"asked": 0, "ran": 0, "passed": 0})
        self.assertEqual(work["builds"], {"asked": 0, "ran": 0, "passed": 0})

    def test_report_classifier_reads_wrapped_and_chained_programs(self):
        commands = tuple((c, True) for c in ("uv run pytest -q", "npx vitest run", "python3 -m pytest",
                                              "cd x && pytest", "sudo -E make test", "npm run build",
                                              "python -m build", ".venv/bin/pytest -q", "./gradlew test",
                                              "make -C sub test", "make -j 4 check", "make V=1 all"))
        work, _, _ = self.command_work(commands)
        self.assertEqual(work["tests"], {"asked": 9, "ran": 9, "passed": 9})
        self.assertEqual(work["builds"], {"asked": 3, "ran": 3, "passed": 3})
        work, _, _ = self.command_work((("make -C test", True), ("make", True), ("make --directory test", True),
                                         ("python -c 'import pytest'", True), ("npm run lint", True)))
        self.assertEqual(work["tests"]["asked"], 0)   # a directory named test, no target, no runner

    def test_report_classifier_reads_versioned_pythons_scripts_and_workspace_runners(self):
        tests = ("python3.12 -m pytest", "python -u -m pytest", "python -W ignore -m pytest", "py -m pytest",
                 "npm run test:unit", "yarn test:ci", "./mvnw test", "pnpm -r test", "pnpm --filter a test",
                 "yarn workspace a test", "cargo +nightly test", "go -C x test", "gradle check")
        work, _, _ = self.command_work(tuple((c, True) for c in tests) + (("bun run build", True),))
        self.assertEqual(work["tests"]["asked"], len(tests))
        self.assertEqual(work["builds"]["asked"], 1)

    def test_report_classifier_skips_non_running_invocations(self):
        commands = ("pytest --version", "pytest -V", "pytest --help", "pytest -h", "pytest --collect-only",
                    "pytest --co -q", "python3 -m pytest --version", "python -m pytest --collect-only",
                    "make -n test", "make --dry-run test", "make --just-print test", "make --recon test",
                    "make -nj4 test", "make -kn test", "rake -n test", "rake -qn test", "rake --dry-run test",
                    "bundle exec rake -n spec", "webpack serve", "webpack watch", "webpack --watch", "webpack -w",
                    "tsc --version", "tsc -v", "cargo test --help", "make -n build", "cargo build --help",
                    "go build -h", "flutter -h", "sbt -h", "python -m unittest -h", "just -h", "deno -h",
                    "mix -h", "swift -h", "bazel -h", "rake -h", "vite -h", "next -h", "webpack -h",
                    "python -m build -h", "mocha -h", "rspec -h", "phpunit -h", "ctest -h", "mvn test -h",
                    "gradle test -h", "dotnet test -h", "npm test -h", "yarn test -h", "pnpm test -h",
                    "bun test -h", "bazelisk test -h", "docker build -h", "cmake --build out -h",
                    "jest --listTests", "vitest list", "./gradlew test --dry-run", "gradle test -m")
        work, _, _ = self.command_work(tuple((command, True) for command in commands))
        self.assertEqual(work["tests"], {"asked": 0, "ran": 0, "passed": 0})
        self.assertEqual(work["builds"], {"asked": 0, "ran": 0, "passed": 0})

        work, _, _ = self.command_work(tuple((command, True) for command in
                                             ("pytest -q", "make test", "make -j 4 test")))
        self.assertEqual(work["tests"], {"asked": 3, "ran": 3, "passed": 3})

    def test_report_classifier_reads_common_runners(self):
        tests = ("just test", "bazel test //...", "bazelisk test //...", "deno test", "rake test", "rake spec",
                 "bundle exec rake spec", "swift test", "mix test", "sbt test", "flutter test", "npm t",
                 "make -j 4 test", "make -C dir test", "make -Cdir test", "make -fMakefile.n test",
                 "rake -fRakefile.n test")
        builds = ("vite build", "next build", "webpack", "cmake --build out", "docker build .", "mvn verify",
                  "docker buildx build .", "docker image build .", "bazel build //...", "swift build",
                  "deno compile app.ts")
        work, _, _ = self.command_work(tuple((command, True) for command in tests + builds))
        self.assertEqual(work["tests"], {"asked": len(tests), "ran": len(tests), "passed": len(tests)})
        self.assertEqual(work["builds"], {"asked": len(builds), "ran": len(builds), "passed": len(builds)})

        work, _, _ = self.command_work(tuple((command, True) for command in
                                             ("npm install", "docker run img pytest", "python setup.py test")))
        self.assertEqual(work["tests"]["asked"], 0)
        self.assertEqual(work["builds"]["asked"], 0)

    def test_status_options_and_option_clusters_of_git_commit(self):
        work, _, _ = self.command_work((("git commit --porcelain", True), ("git commit --short", True),
                                         ("git commit -am --dry-run", True), ("git commit -qm x", True)))
        self.assertEqual(work["commits"], {"asked": 2, "made": 2})   # --porcelain and --short imply --dry-run

    def test_a_turn_without_usage_that_another_source_counted_is_not_missing(self):
        def resp(i, exchange, usage=None):
            return v2rec(i, "model.exchange", {"phase": "response", "model": "m", "exchange_id": exchange,
                                               **({"usage": usage} if usage else {})})
        joined = weekly._work_done([(("default", "r1"), "codex", "person",
                                     [resp(0, "x"), resp(1, "x", {"input_tokens": 5, "output_tokens": 2})])], {})
        self.assertEqual((joined["tokens"], joined["model_turns_without_usage"]), (7, 0))
        self.assertEqual(weekly._work_tokens(joined), "7 tokens")
        twice = weekly._work_done([(("default", "r1"), "codex", "person", [resp(0, "y"), resp(1, "y")])], {})
        self.assertEqual(twice["model_turns_without_usage"], 1)
        odd = [v2rec(i, "model.exchange", {"phase": "response", "model": "m", "tool_uses": uses})
               for i, uses in enumerate(([{"name": "Bash"}], [{"name": "Read"}], 7, [None]))]
        self.assertEqual(weekly._turns_without_usage(odd), 4)   # no id joins them, and odd shapes don't crash
        def bridged(exchange, *tools):
            return {"event": {"type": "model.exchange", "data": {"phase": "response", "exchange_id": exchange,
                                                                  "tool_uses": [{"id": t} for t in tools]}}}
        chain = [bridged("a", 1), bridged("b", 1), bridged("b", 2)]
        for order in (chain, chain[::-1], [chain[0], chain[2], chain[1]]):
            self.assertEqual(weekly._turns_without_usage(order), 1)   # one turn, joined through the middle record

    def test_run_terminal_command_is_a_shell_tool_with_or_without_content(self):
        readable, records, _ = self.command_work((("git push origin main", True),), tool="run_terminal_command")
        self.assertEqual(readable["pushes"]["asked"], 1)
        unread = weekly._work_done([(("default", "r1"), "codex", "person", records)], {})
        self.assertEqual(unread["shell_calls"], {"total": 1, "read": 0, "complete": False})
        self.assertIsNone(unread["pushes"]["asked"])

    def test_file_change_label_and_empty_truncated_wording(self):
        work = weekly._work_done([(("default", "r1"), "codex", "person",
                                   [v2rec(0, "ext", {"name": "workspace.effect", "changes": [],
                                                     "truncated": True})])], {})
        rendered = "\n".join(weekly._work_lines(work))
        self.assertIn("file changes (hook's report, summed per call):", rendered)
        self.assertIn("the hook could not finish looking for file changes", rendered)

    def test_per_agent_cost_matches_fleet(self):
        records, args = self.records()
        prices = weekly.Prices({"models": {"priced": {"input": 1, "output": 2}}})
        work = weekly._work_done([(("default", "r1"), "codex", "person", records)], args, prices, "p.json")
        summary = weekly.fleet.summarize(records, lambda _: [])
        page = weekly.fleet.build({("default", "r1"): summary}, weekly.ts_seconds(records[-1]["event"]["ts"]) + 1,
                                  "24h", "UTC", prices)
        self.assertEqual(work["by_agent"]["codex"]["cost"], page["agents"][0]["cost"])
        self.assertEqual(work["by_agent"]["codex"]["unpriced_tokens"], page["agents"][0]["unpriced"])

    def test_bad_prices_is_one_error_line_and_content_refuses_config(self):
        d = tmpdir(self)
        bad = os.path.join(d, "bad.json")
        with open(bad, "w") as f:
            f.write('{"models": {"m": {"input": "not-a-number"}}}')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = weekly.main(["--prices", bad])
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertEqual(len(err.getvalue().splitlines()), 1)
        self.assertIn("tracekit report: --prices", err.getvalue())
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
            weekly.main(["--config", "signer.yaml", "--content"])
        self.assertEqual(raised.exception.code, 2)


class OtherProtocol:
    """A running dev signer of another protocol version."""

    def content_get(self, req):
        raise Incompatible("protocol 99")


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class WeeklyReport(unittest.TestCase):
    """`tracekit report` over a real signer's store: a run before the window; in it a run with a flag, a deny, holds
    approved, rejected and left to expire, a call whose arguments hold a secret and a lost transcript reader; an open
    run of another tenant; and a run whose record is edited afterwards."""

    def setUp(self):
        # the tests wait for a closed run's run.final and for a checkpoint of the store: a sweep and a checkpoint every
        # 0.05 s, not every 1 s (TICK_S, CHECKPOINT_MIN_S) and 10 s (CHECKPOINT_S)
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        d = tmpdir(self)
        with open(os.path.join(d, "policy.yaml"), "w") as f:
            f.write(POLICY)
        self.cfg = {"data_dir": os.path.join(d, "data"), "socket": os.path.join(d, "s.sock"), "grace_s": 0,
                    "approvals": {"self_approval": "allow"}, "policy": os.path.join(d, "policy.yaml"),
                    "tenants": {f"{BETA.scheme}:{BETA.subject}": "beta"}, **svc.dev_content()}
        self.service = svc.open_service(self.cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(self.cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.client = Client(self.cfg["socket"])
        self.addCleanup(self.client.close)
        self.before = self.finished("claude-code", ("Read", {"file_path": "README.md"}))
        self.cut = time.time()
        b = self.client.run(agent="claude-code")
        for tcid, tool, args in (("c1", "Bash", {"command": "curl -s https://example.com"}), ("c2", "rm", {"path": "x"}),
                                 ("c3", "Bash", {"command": f"curl -H 'Authorization: token {SECRET}' https://api"})):
            # a subagent ran the denied rm (decide's agent_id, as Claude Code's hook sends it)
            if b.decide(tcid, tool, args, **({"agent_id": "a272a0b95321d4c5d"} if tcid == "c2" else {}))["decision"] \
                    != "deny":
                b.complete(tcid)
        # three different payments: an approved approval nothing used yet would let the same payment's next call run
        for tcid, cents, answer in (("c4", 5, "approve"), ("c5", 6, "reject"), ("c6", 7, None)):
            self.assertEqual(b.decide(tcid, "pay", {"cents": cents})["decision"], "ask")
            aid = b.call("approval_request", tool_call_id=tcid)["approval_id"]
            if answer:
                self.client.call("approval_decide", {"approval_id": aid, "decision": answer})
        # approve, then retry: the hook blocked c4 at once, and the agent's retry (a new call id) ran under its approval
        self.assertEqual(b.decide("c7", "pay", {"cents": 5})["decision"], "ask")
        hint = b.call("approval_request", tool_call_id="c7")["approval_id"]
        self.assertTrue(b.approval_consume("c7", "pay", {"cents": 5}, approval_id_hint=hint)["ok"])
        b.complete("c7")
        b.call("tailer_lost", reason="transcript rotated", offset=10)
        b.close()
        self.busy = b.run_id
        beta = self.service.call(BETA, "register_run", {"request_id": "r1", "agent": {"name": "codex"}})
        self.service.call(BETA, "decide", {"request_id": "r2", "run_id": beta["run_id"], "run_token": beta["run_token"],
                                           "stream": "s", "client_seq": 0, "tool_call_id": "b1", "tool": "Read",
                                           "args_source": "parsed", "args": {"file_path": "a.py"}})
        self.open = beta["run_id"]
        self.edited = self.finished("cursor", ("Glob", {"pattern": "*.md"}))

    def finished(self, agent, call):
        """A run of one call, closed; its id once its run.final is checkpointed."""
        run = self.client.run(agent=agent)
        run.decide("x1", *call)
        run.complete("x1")
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        return run.run_id

    def test_the_hooks_account_of_a_signer_outage_is_counted_with_its_integrity(self):
        """A run whose hook kept two calls while the signer was down: the signer's spool call, one line cut from it."""
        from tracekit import spool
        run = self.client.run(agent="claude-code")
        key = run.registered["spool_key"]
        sp = spool.Spool(os.path.join(os.path.dirname(self.cfg["socket"]), "spool"))
        for k in range(2):
            sp.append(run.run_id, key, {"event": "pre", "tool_call_id": f"s{k}", "tool": "Bash", "args": {"command": "ls"},
                                        "decision": "allowed"})
        [(lines, seal, skip)] = sp.batches()
        run.call("spool", stream="outage", client_seq=1 + skip, spooled_under=run.run_id, lines=lines[:1], seal=seal)
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] == "run.final"
                                 and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        rep = self.build()
        self.assertEqual(rep["outages"], {"windows": 1, "events": 1, "failed": 1})   # (the second line was cut: truncated)
        code, out, _ = self.command()
        self.assertIn("1 signer outage account failed its integrity check.", out)
        self.assertNotIn("The record of every run checks out", out)
        self.assertIn("Signer outages: 1, 1 event in the hooks' accounts (1 failed its integrity check)", out)
        sh = weekly.share(rep)
        self.assertIn("1 signer outage account failed its integrity check.", sh.splitlines()[1])
        self.assertNotIn("The record of every run checks out", sh)

    def build(self, since=None, until=None, cfg=None, **kw):
        return weekly.build(cfg or self.cfg, self.cut if since is None else since,
                            time.time() + 60 if until is None else until, **kw)

    def command(self, *args):
        """(exit code, stdout, stderr) of `tracekit report` on the store, from just before the window."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["report", "--data-dir", self.cfg["data_dir"], "--since",
                             time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.cut - 1)), *args])
        return code, out.getvalue(), err.getvalue()

    def test_work_done_end_to_end_through_the_store(self):
        run = self.client.run(agent="work-agent")
        self.assertEqual(run.decide("commit", "Bash", {"command": "git commit -m x"})["decision"], "allow")
        run.complete("commit")
        run.call("observe_workspace", tool_call_id="commit", scan="git",
                 changes=[{"op": "modified", "path": "src/a.py", "size": 3}], more=0, truncated=False)
        self.assertEqual(run.decide("test", "Bash", {"command": "pytest -q"})["decision"], "allow")
        run.complete("test")
        self.assertEqual(run.decide("push", "Bash", {"command": "git push origin main"})["decision"], "deny")
        run.call("model_event", provider="test", model="priced", phase="response", exchange_id="mx",
                 usage={"input_tokens": 10, "output_tokens": 5})
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))

        content = view.dev_content_source("tracekit report", lambda: Client(self.cfg["socket"]))
        # without --content the example calls' arguments are read (a flagged curl here), never counted in Work done
        examples_only = self.build(content=content)
        self.assertTrue(any("curl" in x["call"] for g in examples_only["rules"] for x in g["examples"]))
        self.assertEqual(examples_only["work"]["shell_calls"], {"total": 5, "read": 0, "complete": False})
        rep = self.build(content=content, work_content=True)
        row = rep["work"]["by_agent"]["work-agent"]
        self.assertEqual(row["files"], {"reported": 1, "created": 0, "modified": 1, "deleted": 0, "more": 0,
                                        "truncated": 0})
        self.assertEqual(row["pushes"], {"asked": 1, "ran": 0, "failed": 0, "denied": 1})
        self.assertEqual((row["commits"], row["tests"], row["tokens"]),
                         ({"asked": 1, "made": 1}, {"asked": 1, "ran": 1, "passed": 1}, 15))
        self.assertEqual(row["shell_calls"], {"total": 3, "read": 3, "complete": True})
        page = weekly.text(rep, data_dir=self.cfg["data_dir"], work_content=True)
        # the work agent's 3 calls were all read; another agent's shell call wasn't, so the totals are a floor
        self.assertIn("      1 push asked   1 commit asked/1 made   1 test asked/1 ran   0 builds asked/0 ran", page)
        self.assertIn("at least 1 push asked, at least 0 ran (at least 0 failed, at least 1 denied)   "
                      "at least 1 commit asked, at least 1 made", page)
        self.assertIn("at least 1 test asked, at least 1 ran (at least 1 passed)", page)

        unreadable = self.build()
        self.assertEqual(unreadable["work"]["by_agent"]["work-agent"]["shell_calls"],
                         {"total": 3, "read": 0, "complete": False})
        self.assertEqual(unreadable["work"]["by_agent"]["work-agent"]["commits"],
                         {"asked": None, "made": None})
        self.assertIn("shell calls not read: 5 (pass --content)",
                      weekly.text(unreadable, data_dir=self.cfg["data_dir"]))

    def test_work_commands_are_read_only_when_content_is_requested(self):
        run = self.client.run(agent="content-agent")
        self.assertEqual(run.decide("stash", "Bash", {"command": "git stash push -m wip"})["decision"], "allow")
        run.complete("stash")
        run.close()
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        asked = []
        source = view.dev_content_source("tracekit report", lambda: Client(self.cfg["socket"]))

        def counted(run_id, records):
            asked.append((run_id, len(records)))
            return source(run_id, records)

        without = self.build(content=counted)
        self.assertFalse(any(run_id == run.run_id for run_id, _ in asked))
        self.assertEqual(without["work"]["by_agent"]["content-agent"]["shell_calls"],
                         {"total": 1, "read": 0, "complete": False})
        asked.clear()
        with_content = self.build(content=counted, work_content=True)
        self.assertTrue(any(run_id == run.run_id for run_id, _ in asked))
        self.assertEqual(with_content["work"]["by_agent"]["content-agent"]["shell_calls"],
                         {"total": 1, "read": 1, "complete": True})
        self.assertEqual(with_content["work"]["by_agent"]["content-agent"]["pushes"]["asked"], 0)

    def test_requested_but_unreadable_work_content_gets_the_failed_read_hint(self):
        unreadable = self.build(work_content=True)
        page = weekly.text(unreadable, data_dir=self.cfg["data_dir"], work_content=True)
        self.assertIn("shell calls not readable: 2 (their arguments could not be read)", page)

    def edit(self, pick, rehash=False, **fields):
        """With the signer stopped, set `fields` in the event of each record `pick(event)` chooses and keep its stored
        hash (or, with `rehash`, set it to the new event's), as the agent's own user can in dev mode; the seqs of the
        records edited."""
        self.service.close()
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        seqs = []
        for i, line in enumerate(lines):
            rec = json.loads(line)
            if pick(rec["event"]):
                rec["event"].update(fields)
                if rehash:
                    rec["hash"] = canon.event_hash(rec["event"])
                lines[i] = json.dumps(rec, separators=(",", ":"))
                seqs.append(i)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return seqs

    def test_the_window_is_on_this_machines_clock_with_its_zone(self):
        for zone, want in (("Asia/Kolkata", "2026-11-22 17:33 IST"), ("UTC", "2026-11-22 12:03 UTC")):
            with self.subTest(zone=zone), mock.patch.dict(os.environ, {"TZ": zone}):
                time.tzset()
                self.addCleanup(time.tzset)
                self.assertEqual(weekly._when("2026-11-22T12:03:00Z"), want)

    def test_a_long_call_is_cut_from_its_middle_and_keeps_its_file_name(self):
        path = "/private/tmp/claude-501/-Users-bravishghosh-Tracekit/78758913-4eef-46f5-9989-b9e44a3397d6/home/.aws/credentials"
        got = weekly.call_text("Read", {"file_path": path})
        self.assertTrue(got.startswith("Read /private/tmp/claude-501/") and got.endswith(".aws/credentials"), got)
        self.assertEqual(len(got) - len("Read "), weekly.CALL_WIDTH)

    def test_a_calls_text_carries_no_terminal_escape_and_no_marker_of_the_signers(self):
        link = "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"
        got = weekly.call_text("Read\x1b[1A\x1b[2K", {"file_path": f"{link} [see it: x]\nnothing changed"})
        self.assertNotIn("\x1b", got)
        self.assertNotIn("\n", got)
        self.assertNotIn("[see it:", got)

    def test_counts_holds_rules_gaps_and_integrity(self):
        rep = self.build(content=view.dev_content_source("tracekit report", lambda: Client(self.cfg["socket"])))
        self.assertEqual({(x["run_id"], x["agent"], x["verdict"], x["state"]) for x in rep["runs"]},
                         {(self.busy, "claude-code", "verified", "final"), (self.open, "codex", "verified", "open"),
                          (self.edited, "cursor", "verified", "final")})
        self.assertEqual(rep["by_agent"], {"claude-code": 1, "codex": 1, "cursor": 1})
        self.assertEqual(rep["by_identity"], {f"uid:{os.getuid()} (attested)": 2, "uid:999003 (attested)": 1})
        self.assertEqual(rep["calls"], {"total": 9, "allow": 2, "flag": 2, "ask": 4, "deny": 1})
        holds = rep["holds"]
        # a held call and the agent's retry that ran under its approval were two holds, "approved" and "approved · ran"
        self.assertEqual((holds["total"], holds["outcomes"], holds["retries"]),
                         (3, {"approved · ran": 1, "rejected": 1, "expired": 1}, 1))
        # the run's own user answered its calls (self_approval: allow); a rejection is no self-approval
        self.assertEqual(holds["answered_by"], {f"uid:{os.getuid()} (attested) · self-approved": 1,
                                                f"uid:{os.getuid()} (attested)": 1})
        self.assertEqual((holds["longest_wait"]["tool"], holds["longest_wait"]["run_id"]), ("pay", self.busy))
        # holds had no example calls, as denies and flags have: one of each outcome
        self.assertEqual({o: (x["call"], x["run_id"]) for o, x in holds["examples"].items()},
                         {o: (f'pay {{"cents":{c}}}', self.busy)
                          for o, c in (("approved · ran", 5), ("rejected", 6), ("expired", 7))})
        self.assertEqual([(g["decision"], g["rule"], g["why"], g["reason"], g["count"],
                           [x["call"] for x in g["examples"]]) for g in rep["rules"]],
                         [("ask", "T-PAY", True, "paying money", 3, []),   # its example is the Holds section's
                          ("flag", "T-NET", True, "reaching the network", 2,
                           ["Bash curl -s https://example.com", f"Bash · {weekly.NO_ARGS}"]),
                          ("deny", "T-PATH", False, "a path", 1, []),   # a flag rule: not why rm was denied
                          ("deny", "T-RM", True, "deleting files", 1, ['rm {"path":"x"}'])])
        # a subagent's call says so; the main agent's names none
        self.assertEqual({x["call"]: x.get("agent_id") for g in rep["rules"] for x in g["examples"]},
                         {"Bash curl -s https://example.com": None, f"Bash · {weekly.NO_ARGS}": None,
                          'rm {"path":"x"}': "a272a0b95321d4c5d"})
        # what people did with the rule's holds, from the signed approval records: the retry counted with its hold
        self.assertEqual([(g["approved"], g["rejected_or_expired"]) for g in rep["rules"] if g["decision"] == "ask"],
                         [(1, 2)])
        self.assertEqual(rep["gaps"]["by_kind"], {"tailer_lost": 1})
        page = weekly.text(rep)
        span = weekly._days(weekly.when(rep["window"]["until"]) - weekly.when(rep["window"]["since"]))
        # a run id a person copies is a whole one: tracekit export --v2 --run takes no prefix
        for line in (f"claude-code, codex and cursor ran 3 runs and 9 calls over {span}. They were asked 3 times, "
                     "and you answered none; the run's own user approved 1 and rejected 1; 1 ran and 2 did not run. "
                     "Tracekit denied 1 call. The record of every run checks out, with 1 gap noted "
                     "(something may be missing). 1 run is still going.",
                     "Tool calls: 9   allow 2, flag 2, ask 4, deny 1",
                     "Holds (calls held for a person): 3   approved · ran 1, rejected 1, expired 1",
                     "  and 1 of the agent's retries of a held call, under its approval: counted with it",
                     f"  answered by: uid:{os.getuid()} (attested) · self-approved 1, uid:{os.getuid()} (attested) 1",
                     f'  e.g. rejected: pay {{"cents":6}}  (run {self.busy})',
                     "Denied calls (1), by rule (one call can match several rules):",
                     "  T-RM  1  deleting files", "  also matched (not why it was denied): T-PATH 1",
                     "Flagged calls (2), by rule (one call can match several rules):",
                     f"      e.g. Bash curl -s https://example.com  (run {self.busy})",
                     f'      e.g. rm {{"path":"x"}}  (run {self.busy}, subagent a272a0b95321d4c5d as reported)',
                     "  tailer_lost 1: the transcript reader stopped: model messages may be missing",
                     f"  most: run {self.busy} (claude-code) 1",
                     "Integrity: 3 of 3 runs verify (assurance: dev)",
                     f"  open     run {self.open} (codex): verified to its latest checkpoint",
                     "  tracekit export --v2 --run <run id> -o run.tkb", "  tracekit signer trust -o trust.json"):
            self.assertIn(line + "\n", page + "\n")
        self.assertNotIn(SECRET, page + json.dumps(rep))   # nor any part of it the redaction left
        self.assertNotIn(SECRET[4:20], page + json.dumps(rep))

    def test_a_report_reads_the_key_records_once_for_all_its_runs(self):
        """Issue #1289: a reader without key_records, as PostgresReader, scans keys once for all runs."""
        readers, real_reader = [], view.reader

        def reader(cfg):
            wrapped = ReaderWithoutKeyRecords(real_reader(cfg))
            readers.append(wrapped)
            return wrapped

        with mock.patch.object(weekly.view, "reader", side_effect=reader):
            rep = self.build()
        self.assertGreaterEqual(sum(row["verdict"] == "verified" for row in rep["runs"]), 2)
        self.assertEqual(sum(reader.key_scans for reader in readers), 1)

        with self.subTest("a read that fails"):
            with mock.patch.object(weekly.bundle_v2, "key_records", side_effect=OSError("disk gone")):
                failed = self.build()
            failed_by_run = {row["run_id"]: row for row in failed["runs"]}
            for row in rep["runs"]:
                if row["verdict"] == "verified":
                    self.assertEqual(failed_by_run[row["run_id"]]["verdict"], "error")
                    self.assertTrue(failed_by_run[row["run_id"]]["detail"].startswith("not checked: OSError"))

    def test_a_report_fails_an_over_limit_run_as_the_file_check_does(self):
        """Issue #1289: a run over the bundle limits fails the report's in-memory check exactly as the exported file's
        check fails it. This pins that the in-memory and file checks agree; it passes on the old code too, so it is not
        a regression test for a bug."""
        work = tmpdir(self)
        trust = view.write_trust(os.path.join(work, "trust.json"), view.store_trust(self.cfg, None)[0])
        out = os.path.join(work, "run.tkb")
        reader = view.reader(self.cfg)
        self.addCleanup(reader.close)
        note = reader.checkpoint_latest()[1]

        with mock.patch.object(v2, "MAX_TOTAL", 1):
            report = self.build()
            file_report, file_code, file_text, _ = view.check(
                reader, "default", self.busy, note, trust, out=out)
            memory_report, memory_code, memory_text, _ = view.check(
                reader, "default", self.busy, note, trust)

        [row] = [row for row in report["runs"] if row["run_id"] == self.busy]
        self.assertEqual(row["verdict"], "failed")
        self.assertEqual(file_code, v2.EXIT_FAIL)
        self.assertEqual((memory_code, memory_text), (file_code, file_text))
        self.assertEqual(row["detail"], weekly._failed(file_report))
        self.assertEqual(weekly._failed(memory_report), weekly._failed(file_report))
        self.assertFalse(os.path.exists(out))

    def test_share_is_counts_only(self):
        """#521: --share, a field report a person posts where anyone reads it, holds the report's counts and the
        window's length, never a run id, path, identity, tenant, time, call, rule description or what a run said, though
        the report it comes from holds them. It reads no content: each read is a signed record. An agent name or rule
        id that isn't Tracekit's own (a script's file name, a customer, a host, or whatever an agent registers its run
        as) is counted as "other" or "custom rule": they were printed as they were."""
        mark = "LEAKMARK"
        hostile = f"acme_payroll_sync @octocat [x](https://e.example) {mark}-agent"
        self.finished(hostile, ("Read", {"file_path": "a.py"}))
        b = self.client.run(agent="claude-code")
        b.observe(f"{mark}-prompt: tidy /srv/{mark}-repo", "user", trust="trusted")
        b.decide("m1", "Bash", {"command": f"curl -s https://{mark}-host.example/{mark}-path"})   # flagged: it runs
        b.complete("m1", result=f"{mark}-result")
        self.assertEqual(b.decide("m2", "rm", {"path": f"/home/{mark}-user/{mark}-file"})["decision"], "deny")
        self.assertEqual(b.decide("m3", "pay", {"cents": 9, "memo": f"{mark}-memo"})["decision"], "ask")
        aid = b.call("approval_request", tool_call_id="m3")["approval_id"]
        self.client.call("approval_decide", {"approval_id": aid, "decision": "reject"})
        b.call("tailer_lost", reason=f"{mark}-gap", offset=1)
        b.close(reason=f"{mark}-close")
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", b.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        rep = self.build(content=view.dev_content_source("tracekit report", lambda: Client(self.cfg["socket"])))
        self.assertIn(f"/home/{mark}-user/", json.dumps(rep))   # an example call
        self.assertIn(hostile, rep["by_agent"])
        self.assertIn(f"{mark}-rule.acme-prod-db.internal", {g["rule"] for g in rep["rules"]})
        page = weekly.share(rep)
        self.assertNotIn("Work done", page)
        self.assertEqual(page.splitlines(), [
            f"Tracekit {__version__} field report (tracekit report --share): 1 minute",
            "claude-code, codex and 2 others ran 5 runs and 13 calls over 1 minute. They were asked 4 times, "
            "and you answered none; the run's own user approved 1 and rejected 2; 1 ran and 3 did not run. "
            "Tracekit denied 2 calls. The record of every run checks out, with 2 gaps noted "
            "(something may be missing). 1 run is still going.",
            "Integrity: the store verified, 5 of 5 runs verify",
            "Runs that verify, by agent: claude-code 2, codex 1, cursor 1, other 1",
            "Tool calls: 13   allow 3, flag 3, ask 5, deny 2",
            # an ask that is no hold of its own: the agent's retry, under its approval, of a call held at once
            "Holds: 4   rejected 2, approved · ran 1, expired 1   (1 of the agent's retries of a held call, counted "
            "with it)",
            "Gaps (signed records that something may be missing): 2   tailer_lost 2",
            "Denied and flagged calls, by rule (one call can match several rules):",
            # T-RM; T-PATH; T-NET 3 and the marker's rule 1: the test policy's ids are custom
            "  deny custom rule 2", "  deny custom rule 2 (also matched, not why)", "  flag custom rule 4",
            # what became of each hold of a rule: the rejected 2 and expired 1 against the approved 1 above
            "Holds by rule: held, approved (by a person or the run's own user), rejected or expired:",
            "  custom rule 4, 1, 3"])
        # a gap kind that isn't one this Tracekit names (another signer's, or any string) is counted as "other"
        odd = weekly.share(dict(rep, gaps={"total": 3, "by_kind": {"tailer_lost": 2, f"{mark}-kind": 1}}))
        self.assertIn("Gaps (signed records that something may be missing): 3   tailer_lost 2, other 1\n", odd)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(weekly.autospawn, "data_dir", return_value=self.cfg["data_dir"]), \
                mock.patch.object(weekly, "running", lambda: Client(self.cfg["socket"])), \
                mock.patch.object(view, "dev_content_source", wraps=view.dev_content_source) as content, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):   # the dev signer's store
            code = cli.main(["report", "--share", "--since",
                             datetime.datetime.fromtimestamp(self.cut, datetime.timezone.utc).isoformat(), "--until",
                             datetime.datetime.fromtimestamp(self.cut + 60, datetime.timezone.utc).isoformat()])
        self.assertEqual((code, out.getvalue()), (0, page + "\n"))
        content.assert_not_called()
        self.assertIn(f"tracekit report: {weekly.SHARE_NOTE}\n", err.getvalue())
        for text in (page, out.getvalue(), odd):
            self.assertNotIn(mark, text)
            for x in rep["runs"]:
                self.assertNotIn(x["run_id"][:8], text)
            for g in rep["rules"]:
                self.assertNotIn(g["reason"], text)
                self.assertNotIn(g["rule"], text)
            for word in (os.path.dirname(self.cfg["data_dir"]), "uid:", "beta", "acme", "@octocat", "e.example"):
                self.assertNotIn(word, text)   # the store's folder, identities, the tenant, the agent's chosen name
            self.assertNotRegex(text, r"\d{4}-\d\d-\d\d|\d\d:\d\d")   # no date or time

    def test_rules_read_the_policy_the_signer_kept(self):
        """On a store decided under a policy this Tracekit doesn't ship (an older pack, the signer's own file), every
        rule had no description, and a flag rule that also matched a denied call was counted as why it was denied: the
        signer keeps each policy it ran in data_dir/policies, named by the SHA-256 of its bytes. A policy it can't read
        places no rule: every rule that matched a denied call was counted as why it was denied."""
        cfg = {k: v for k, v in self.cfg.items() if k != "policy"}
        rules = lambda rep: {(g["decision"], g["rule"], g["reason"], g["why"]) for g in rep["rules"]}   # noqa: E731
        rep = self.build(cfg=cfg)
        self.assertEqual(rules(rep), {("flag", "T-NET", "reaching the network", True), ("ask", "T-PAY", "paying money", True),
                                      ("deny", "T-RM", "deleting files", True), ("deny", "T-PATH", "a path", False)})
        self.assertEqual(rep["notes"], [])
        kept = os.path.join(cfg["data_dir"], "policies")
        [name] = os.listdir(kept)
        with open(os.path.join(kept, name), encoding="utf-8") as f:
            pol = f.read()
        with open(os.path.join(kept, name), "w", encoding="utf-8") as f:   # no longer the policy its name says
            f.write(pol.replace("deleting files", "tidying up"))
        rep = self.build(cfg=cfg)
        self.assertEqual(rules(rep), {("flag", "T-NET", "", None), ("deny", "T-RM", "", None),
                                      ("deny", "T-PATH", "", None), ("ask", "T-PAY", "", None)})
        page = weekly.text(rep)
        self.assertIn("Denied calls (1), by rule (one call can match several rules):\n  not placed (engine checks, which "
                      "may be why, and rules of a policy this report can't read): T-PATH 1, T-RM 1\n", page)
        self.assertIn("Note: 1 denied call cites a policy this report can't read", page)
        self.assertIn("Note: 2 flagged calls cite a policy this report can't read", page)

    def test_oversight_counts_self_approval_apart_and_scales_nothing_up(self):
        # the fixture's signer lets a run's own user answer: neither its approval nor its rejection is a person's
        rep = self.build(since=self.cut, until=self.cut + 2 * 86400)
        o = rep["holds"]["oversight"]
        self.assertEqual((o["total"], o["approved"], o["rejected"], o["self_answered"], o["by_agent"], o["unanswered"]),
                         (3, 0, 0, {"approved": 1, "rejected": 1}, 0, 1))
        self.assertEqual(o["fast_approvals"], 0)   # the only approval is the self-approval
        self.assertGreater(o["span_s"], 86400)
        self.assertLess(o["per_day"], 3)   # three holds over about two days, not three a day
        page = weekly.text(rep)
        self.assertIn("a person approved 0 (0%), rejected 0 (0%); 1 (33%) with no answer "
                      "(expired, abandoned or still waiting)\n", page + "\n")
        self.assertIn("  answered by the run's own user (which the agent can be: not a person's check): approved 1, "
                      "rejected 1\n", page + "\n")
        short = self.build()   # minutes of window: the count over it, no daily rate
        self.assertIsNone(short["holds"]["oversight"]["per_day"])
        self.assertRegex(weekly.text(short), r"oversight: 3 in \d+m \d+s; a person approved 0")

    def test_twenty_holds_with_no_rejection_say_approvals_may_not_be_read(self):
        time.sleep(0.05)
        since = time.time()
        time.sleep(0.05)
        b = self.client.run(agent="claude-code")
        for i in range(weekly.UNREAD_HOLDS):
            self.assertEqual(b.decide(f"m{i}", "pay", {"cents": 100 + i})["decision"], "ask")
            aid = b.call("approval_request", tool_call_id=f"m{i}")["approval_id"]
            self.client.call("approval_decide", {"approval_id": aid, "decision": "approve"})
        b.close()   # no call used the approvals: they expire with the run, answered all the same
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", b.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        rep = self.build(since=since)
        self.assertEqual(rep["holds"]["outcomes"], {"expired": 20})
        o = rep["holds"]["oversight"]
        # the signer here lets the run's own user answer, which no person's check: none of the 20 is a person's
        self.assertEqual((o["total"], o["approved"], o["self_answered"], o["rejected"], o["unanswered"]),
                         (20, 0, {"approved": 20, "rejected": 0}, 0, 0))
        self.assertNotIn("approvals may not be read", weekly.text(rep))
        self.assertIn("run's own user (which the agent can be: not a person's check): approved 20, rejected 0",
                      weekly.text(rep))

    def test_the_warning_needs_twenty_approvals_by_a_person_and_no_rejection(self):
        base = {"total": 25, "span_s": 0, "per_day": None, "approved": 20, "rejected": 0,
                "self_answered": {"approved": 0, "rejected": 0}, "by_agent": 0, "unanswered": 5, "median_s": 3, "p90_s": 9, "fast_approvals": 0}
        said = lambda **kw: any("approvals may not be read" in x for x in   # noqa: E731
                                weekly._oversight_lines({**base, **kw}))
        self.assertTrue(said())
        self.assertIn("  A person approved 20 holds and rejected none, so approvals may not be read. Run "
                      "tracekit audit to find the calls that keep being held.", weekly._oversight_lines(base))
        self.assertFalse(said(approved=19))
        self.assertFalse(said(rejected=1))
        self.assertFalse(said(approved=0, self_answered={"approved": 25, "rejected": 0}, unanswered=0))   # 25 holds, none a person's approval
        self.assertFalse(said(approved=0, total=25, unanswered=25))   # 25 holds, no answer at all

    def test_holds_are_what_became_of_them_and_answers_are_of_holds_in_the_window(self):
        """A hold kept its first answer, so an approval whose use was refused (other arguments) read approved; and an
        answer in the window to a hold asked before it was counted under answered by, though Holds didn't count it."""
        b = self.client.run(agent="claude-code")
        for tcid, cents in (("d1", 8), ("d2", 9)):
            self.assertEqual(b.decide(tcid, "pay", {"cents": cents})["decision"], "ask")
        first = b.call("approval_request", tool_call_id="d1")["approval_id"]
        late = b.call("approval_request", tool_call_id="d2")["approval_id"]
        self.client.call("approval_decide", {"approval_id": first, "decision": "approve"})
        self.assertFalse(b.approval_consume("d1", "pay", {"cents": 80})["ok"])   # not the approved arguments
        time.sleep(0.05)
        cut = time.time()
        time.sleep(0.05)
        self.client.call("approval_decide", {"approval_id": late, "decision": "approve"})
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        mine = lambda rep: [x for x in rep["runs"] if x["run_id"] == b.run_id]   # noqa: E731
        rep = self.build()
        self.assertEqual(mine(rep)[0]["verdict"], "verified")
        self.assertEqual(rep["holds"]["outcomes"], {"approved · ran": 1, "rejected": 1, "expired": 1, "approved": 1,
                                                    "refused: arguments changed": 1})
        rep = self.build(since=cut)
        self.assertEqual([x["calls"] for x in mine(rep)], [{}])   # in the window by d2's answer, but no call in it
        self.assertEqual((rep["holds"]["total"], rep["holds"]["answered_by"]), (0, {}))
        self.assertNotIn("answered by", weekly.text(rep))

    def test_a_run_whose_record_times_were_edited_is_listed_failed_whatever_its_times(self):
        """Runs were placed in the window by record times read from the store unverified: in dev mode the agent's
        user can move a run's last record out of the window, and the report said every run verified while tracekit
        view showed that run FAILED. With its hash rewritten too, the checkpoint's tree no longer holds the record,
        and no record of the store can place a run."""
        self.service.close()
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        [i] = [n for n, line in enumerate(lines)
               if (json.loads(line)["event"]["run_id"], json.loads(line)["event"]["type"]) == (self.edited, "run.final")]
        rec = json.loads(lines[i])
        rec["event"]["ts"] = "2001-01-01T00:00:00.000000Z"

        def write():
            lines[i] = json.dumps(rec, separators=(",", ":"))
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        write()
        rep = self.build()
        self.assertEqual({x["run_id"]: x["verdict"] for x in rep["runs"]},
                         {self.busy: "verified", self.open: "verified", self.edited: "failed"})
        self.assertEqual(rep["by_agent"], {"claude-code": 1, "codex": 1})   # only runs that verify name an agent
        page = weekly.text(rep)
        self.assertIn("\nRuns: 3   by agent (the 2 that verify): ", page)
        for line in ("Integrity: the store FAILED; 2 of 3 runs verify (assurance: dev)",
                     f"  FAILED   run {self.edited} (cursor): record {i} {weekly.EDITED}"):
            self.assertIn(line + "\n", page)
        rec["hash"] = canon.event_hash(rec["event"])
        write()
        rep = self.build(security=True)
        self.assertEqual({x["run_id"]: x["verdict"] for x in rep["runs"]},
                         {r: "failed" for r in (self.before, self.busy, self.open, self.edited)})
        self.assertEqual({x["detail"] for x in rep["runs"]}, {weekly.STORE_FAILED})
        security = rep["security"]
        self.assertFalse(security["counted"])
        self.assertIsNone(security["policies"])
        self.assertIsNone(security["calls_without_policy_hash"])
        self.assertEqual(security["asks"], {"total": None, "answerers": None, "unanswered": None})
        self.assertEqual(security["observed_effects"], {"runs": None, "verified_runs": 0})
        security_page = weekly.security_text(rep)
        self.assertIn("no run verifies, so nothing here is counted", security_page)
        self.assertIn("Asks: not counted", security_page)
        page = weekly.text(rep)
        for line in ("Integrity: the store FAILED; 0 of 4 runs verify",
                     "  FAILED   the store: its records' hashes don't make the root of the signer's checkpoint: a "
                     "record's hash was rewritten"):
            self.assertIn(line + "\n", page)

    def test_content_on_a_store_the_signer_refuses_still_gives_the_page(self):
        """The signer replays the store when `--content` opens it and refuses one whose last record was edited: the
        command printed that and exited with no page. It reads commands for no run, the page comes, and stderr says why."""
        [i] = self.edit(lambda e: (e["run_id"], e["type"]) == (self.edited, "run.final"), ts="2001-01-01T00:00:00.000000Z")
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(i, len(lines) - 1)   # the last record: the signer always re-checks it on open
        code, out, err = self.command("--content")
        self.assertEqual(code, 1)   # a run failed
        self.assertIn("\nIntegrity: the store FAILED; ", out)
        self.assertIn(f"  FAILED   run {self.edited} (cursor): record {i} {weekly.EDITED}\n", out)
        self.assertIn("tracekit report: the store has an edited record, so commands aren't shown; "
                      "run `tracekit signer fsck` to see it\n", err)
        self.assertNotIn("Traceback", err)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), lines)   # nothing written: no content.accessed for any run

    def test_content_on_a_store_with_an_edited_record_before_its_snapshot_reads_and_signs_nothing(self):
        """The signer's replay starts from the newest snapshot and re-checks only its last record: an edit before that
        wasn't seen, so `--content` read the commands of the runs that verify and signed a content.accessed for each onto
        a store with an edited record. No signer is opened over a store that fails its check."""
        [i] = self.edit(lambda e: (e["run_id"], e["type"]) == (self.before, "run.final"), ts="2001-01-01T00:00:00.000000Z")
        store = os.path.join(self.cfg["data_dir"], "store")

        def state():
            return ([pathlib.Path(store, n).read_bytes() for n in ("records.jsonl", "checkpoint.note")],
                    sorted(os.listdir(os.path.join(store, "snapshots"))))
        before = state()
        self.assertLess(i, max(int(n.split(".")[0]) for n in before[1]) - 1)   # the replay doesn't reach the edit
        code, out, err = self.command("--content")
        self.assertEqual(state(), before)   # no content.accessed, no snapshot, no checkpoint
        self.assertEqual(code, 1)
        self.assertIn("\nIntegrity: the store FAILED; ", out)
        self.assertIn(f"  FAILED   run {self.before} (claude-code): record {i} {weekly.EDITED}\n", out)
        self.assertIn("tracekit report: the store has an edited record, so commands aren't shown; "
                      "run `tracekit signer fsck` to see it\n", err)
        self.assertNotIn("Traceback", err)

    def test_content_on_a_store_whose_record_was_edited_and_rehashed_reads_and_signs_nothing(self):
        """The edit's hash is rewritten too, so every record matches its own hash and only the signer's checkpoint
        still disagrees: the check against it stops the read before a signer is opened over the store."""
        [i] = self.edit(lambda e: (e["run_id"], e["type"]) == (self.before, "run.final"), rehash=True,
                        ts="2001-01-01T00:00:00.000000Z")
        data = self.cfg["data_dir"]

        def state():
            return {os.path.join(d, n): pathlib.Path(d, n).read_bytes() for d, _, names in os.walk(data) for n in names}
        before = state()
        self.assertLess(i, max(int(n.split(".")[0]) for n in os.listdir(os.path.join(data, "store", "snapshots"))) - 1)
        code, out, err = self.command("--content")
        self.assertEqual(state(), before)   # no content.accessed, no snapshot, no checkpoint, lock and witnessed.json too
        self.assertEqual(code, 1)
        self.assertIn("\nIntegrity: the store FAILED; ", out)
        line = ("tracekit report: the store failed its check (its records' hashes don't make the root of the signer's "
                "checkpoint: a record's hash was rewritten), so commands aren't shown; run `tracekit signer fsck` to see it\n")
        self.assertEqual(err.count(line), 1)
        self.assertNotIn("Traceback", err)

    def test_build_reads_no_content_from_a_store_that_fails_its_check(self):
        """The gate is in build(), so the dev signer's content source is held back as `--data-dir --content`'s is."""
        self.edit(lambda e: (e["run_id"], e["type"]) == (self.before, "run.final"), ts="2001-01-01T00:00:00.000000Z")
        read, said = mock.Mock(return_value={}), []
        rep = self.build(content=read, say=said.append, work_content=True)
        read.assert_not_called()
        self.assertEqual(rep["store"]["verdict"], "failed")
        self.assertIn("the store has an edited record, so commands aren't shown; run `tracekit signer fsck` to see it", said)

    def test_a_run_renamed_to_the_signer_run_is_listed_failed(self):
        """The report skipped every run named tracekit/signer, in any tenant, unchecked, and a file store files a record
        under the run_id its event holds: in dev mode the agent's user renamed a run's records to the signer's run,
        keeping their hashes, and the report left out the run and its deny, said every run verified and exited 0."""
        first = self.edit(lambda e: e["run_id"] == self.busy, run_id=SIGNER_RUN[1])
        rep = self.build()
        self.assertEqual({(x["tenant"], x["run_id"]): x["verdict"] for x in rep["runs"]},
                         {("default", SIGNER_RUN[1]): "failed", ("beta", self.open): "verified",
                          ("default", self.edited): "verified"})
        self.assertEqual(rep["calls"]["deny"], 0)   # its deny is in a run that fails: listed, not counted
        self.assertEqual(rep["store"]["verdict"], "failed")
        page = weekly.text(rep)
        for line in ("Integrity: the store FAILED; 2 of 3 runs verify (assurance: dev)",
                     f"  FAILED   the store: {len(first)} records edited (a record's hash doesn't match its event): each "
                     "run holding one is listed FAILED",
                     f"  FAILED   run {SIGNER_RUN[1]}, tenant default (claude-code): record {first[0]} {weekly.EDITED}"):
            self.assertIn(line + "\n", page)
        code, out, _ = self.command()
        self.assertEqual(code, 1)
        self.assertIn(f"  FAILED   run {SIGNER_RUN[1]}, tenant default (claude-code): ", out)

    def test_a_run_moved_to_another_tenant_is_listed_failed_with_or_without_tenant(self):
        """With --tenant the report skipped every other tenant's run unchecked: a run whose records' tenant was edited,
        keeping their hashes, left its own tenant's report, which said every run verified and exited 0."""
        first = self.edit(lambda e: e["run_id"] == self.busy, tenant="beta")[0]
        for tenant, verdicts, where in ((None, {self.busy: "failed", self.open: "verified", self.edited: "verified"}, ""),
                                        ("default", {self.busy: "failed", self.edited: "verified"}, ", tenant beta")):
            with self.subTest(tenant=tenant):
                rep = self.build(tenant=tenant)
                self.assertEqual({x["run_id"]: x["verdict"] for x in rep["runs"]}, verdicts)
                self.assertEqual(rep["calls"]["deny"], 0)
                page = weekly.text(rep)
                self.assertIn(f"Integrity: the store FAILED; {len(verdicts) - 1} of {len(verdicts)} runs verify", page)
                self.assertIn(f"  FAILED   run {self.busy}{where} (claude-code): record {first} {weekly.EDITED}\n", page)
                self.assertEqual(self.command(*(("--tenant", tenant) if tenant else ()))[0], 1)

    def test_an_edited_record_of_a_tenants_signer_run_is_listed_failed(self):
        """A tenant's signer run (its content reads, suspensions and incidents) was never checked: an edit of one of its
        records left the report saying every run verified."""
        self.build(content=view.dev_content_source("tracekit report", lambda: Client(self.cfg["socket"])))
        seq = self.edit(lambda e: e["type"] == "content.accessed", ts="2001-01-01T00:00:00.000000Z")[0]
        rep = self.build()
        self.assertEqual({(x["tenant"], x["run_id"]): x["verdict"] for x in rep["runs"]},
                         {("default", SIGNER_RUN[1]): "failed", ("default", self.busy): "verified",
                          ("beta", self.open): "verified", ("default", self.edited): "verified"})
        page = weekly.text(rep)
        self.assertIn("Integrity: the store FAILED; 3 of 4 runs verify (assurance: dev)\n", page)
        self.assertIn(f"  FAILED   run {SIGNER_RUN[1]}, tenant default (?): record {seq} {weekly.EDITED}\n", page)
        self.assertEqual(self.command()[0], 1)

    @pytest.mark.unverified_bundles
    def test_an_edited_record_of_the_signers_own_run_is_listed_failed(self):
        """The signer's own run was never checked: the report didn't name it, though its edited key record failed
        every run, and exited 0."""
        [seq] = self.edit(lambda e: e["type"] == "signer.epoch", ts="2001-01-01T00:00:00.000000Z")
        rep = self.build()
        self.assertEqual({(x["tenant"], x["run_id"]): x["verdict"] for x in rep["runs"]},
                         {(SIGNER_RUN[0], SIGNER_RUN[1]): "failed", ("default", self.busy): "failed",
                          ("beta", self.open): "failed", ("default", self.edited): "failed"})
        page = weekly.text(rep)
        self.assertIn("Integrity: the store FAILED; 0 of 4 runs verify\n", page)
        self.assertIn(f"  FAILED   run {SIGNER_RUN[1]}, tenant {SIGNER_RUN[0]} (?): record {seq} {weekly.EDITED}\n",
                      page)
        self.assertEqual(self.command()[0], 1)

    def test_records_newer_than_the_checkpoint_are_counted_across_the_store(self):
        """Records not counted yet were summed over the runs that verify in the window: a run whose records the
        checkpoint covers all fall before the window, with newer ones in it, was left out and nothing said so."""
        note = os.path.join(self.cfg["data_dir"], "store", "checkpoint.note")
        late = self.client.run(agent="aider")
        late.decide("y1", "Read", {"file_path": "a.py"})
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        with open(note, "rb") as f:
            old = f.read()
        time.sleep(0.05)
        cut = time.time()
        late.complete("y1")
        late.close()
        self.service.close()
        with open(note, "wb") as f:   # the checkpoint before the run's newer records
            f.write(old)
        with open(os.path.join(self.cfg["data_dir"], "store", "records.jsonl"), "rb") as f:
            newer = len(f.read().splitlines()) - int(old.split(b"\n")[1])
        rep = self.build(since=cut)
        self.assertIn(f"  not counted yet: {newer} records in the store newer than the latest checkpoint\n",
                      weekly.text(rep))
        self.assertEqual((rep["runs"], rep["store"]["newer"]), ([], newer))
        for out in (weekly.text(rep), weekly.share(rep)):
            self.assertIn(f"{newer} records are newer than the last checkpoint and not counted yet. No runs were recorded ", out)
            self.assertNotIn("checks out", out)

    def test_a_note_that_is_no_checkpoint_note_says_so(self):
        """A checkpoint.note that isn't one failed with int()'s message, or with a traceback without a line break."""
        self.service.close()
        note = os.path.join(self.cfg["data_dir"], "store", "checkpoint.note")
        for data in (b"garbage", b"origin\nnot a size\nroot\n\n", b"\xff\xfe\n12\n"):
            with self.subTest(data=data):
                with open(note, "wb") as f:
                    f.write(data)
                code, out, err = self.command()
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(err.splitlines()[-1], f"tracekit report: {note} is not a checkpoint note (an origin, "
                                 "a tree size and a root, then signatures): the store was edited or damaged")

    def test_a_signer_of_another_protocol_is_said_in_the_report(self):
        notes = []
        rep = self.build(content=view.dev_content_source("tracekit report", OtherProtocol, notes.append), notes=notes)
        self.assertEqual(rep["notes"], ["calls show their rules, not their arguments: protocol 99"])
        self.assertIn("\nNote: calls show their rules, not their arguments: protocol 99\n", weekly.text(rep))

    def test_the_last_lines_are_commands_that_export_and_verify_a_run(self):
        """They left out --tenant, after --data-dir named a command that exports from the dev signer's store, and said
        to verify with a trust.json that nothing wrote: tracekit export --v2 writes none. With --data-dir they named a
        signer.yaml the person had to write first: export and signer trust take --data-dir too."""
        self.assertIn("\n  tracekit export --v2 --tenant beta --run <run id> -o run.tkb\n",
                      weekly.text(self.build(tenant="beta")))
        page = weekly.text(self.build(), data_dir=self.cfg["data_dir"])
        where = f"--data-dir {shlex.quote(self.cfg['data_dir'])}"
        self.assertIn(f"\n  tracekit export --v2 {where} --run <run id> -o run.tkb\n"
                      f"  tracekit signer trust {where} -o trust.json\nThey check", page)
        self.assertNotIn("signer.yaml", page)
        cwd = tmpdir(self)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(cwd)
        # each command as printed, with a run id copied from the page
        tail = page.split("This is an operator summary")[1].replace("<run id>", self.busy).splitlines()
        commands = [x.strip() for x in tail if x.startswith("  tracekit ")] + [tail[-1].split("then: ")[1]]
        self.assertEqual([c.split()[:2] for c in commands],
                         [["tracekit", "export"], ["tracekit", "signer"], ["tracekit", "verify"]])
        for c in commands:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(shlex.split(c)[1:]), 0, c)

    def test_the_window_and_the_tenant_choose_the_runs(self):
        ids = lambda rep: {x["run_id"] for x in rep["runs"]}   # noqa: E731
        self.assertEqual(ids(self.build(0, self.cut)), {self.before})
        self.assertEqual(ids(self.build(0)), {self.before, self.busy, self.open, self.edited})
        self.assertEqual(ids(self.build(tenant="beta")), {self.open})
        self.assertEqual(ids(self.build(0, tenant="default")), {self.before, self.busy, self.edited})
        self.assertEqual(self.build(tenant="beta")["calls"], {"total": 1, "allow": 1, "flag": 0, "ask": 0, "deny": 0})

    @pytest.mark.unverified_bundles
    def test_a_run_that_fails_verification_is_listed_never_counted(self):
        """A record whose signature fails, its event and hash intact: the store matches its checkpoint, the run's
        check fails it, and the command exits 1."""
        self.service.close()
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        [i] = [n for n, line in enumerate(lines) if json.loads(line)["event"]["run_id"] == self.edited
               and json.loads(line)["event"]["type"] == "policy.decision"]
        rec = json.loads(lines[i])
        rec["sig"] = rec["sig"][::-1]
        lines[i] = json.dumps(rec, separators=(",", ":"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        rep = self.build()
        self.assertEqual(rep["store"]["verdict"], "verified")
        [run] = [x for x in rep["runs"] if x["run_id"] == self.edited]
        self.assertEqual((run["verdict"], run["calls"]), ("failed", {}))
        self.assertEqual(rep["calls"]["total"], 8)
        page = weekly.text(rep)
        self.assertIn("Integrity: 2 of 3 runs verify (assurance: dev)\n", page)
        self.assertIn(f"  FAILED   run {self.edited} (cursor): ", page)
        self.assertIn("  a run that doesn't verify is listed, not counted\n", page)
        self.assertEqual(self.command()[0], 1)
        code, security, _ = self.command("--security")
        self.assertEqual(code, 1)
        block = security[security.index("In short:"):security.index("This is an operator summary")]
        self.assertIn("failed verification", block)
        self.assertIn(f"FAILED   run {self.edited}", block)

    def test_the_command_prints_json_or_text_without_reading_content(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["report", "--data-dir", self.cfg["data_dir"], "--since",
                                       time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.cut - 1)), "--json"]), 0)
        rep = json.loads(out.getvalue())
        self.assertEqual(set(rep), {"window", "source", "trust", "tenant", "store", "runs", "by_agent", "by_identity",
                                    "calls", "work", "holds", "rules", "gaps", "outages", "notes", "alerts", "label"})
        self.assertEqual(set(rep["store"]), {"verdict", "detail", "records", "covered", "newer"})
        self.assertEqual(set(rep["runs"][0]), {"tenant", "run_id", "agent", "identity", "first_ts", "last_ts", "state",
                                               "verdict", "detail", "calls", "gaps", "not_covered"})
        self.assertIn("tracekit report is experimental", err.getvalue())
        # --data-dir, as tracekit view: no content vault, so no call shows its arguments
        self.assertEqual({x["call"] for g in rep["rules"] for x in g["examples"]},
                         {f"Bash · {weekly.NO_ARGS}", f"rm · {weekly.NO_ARGS}"})
        self.assertEqual(set(rep["holds"]["examples"]), set(rep["holds"]["outcomes"]))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["report", "--data-dir", self.cfg["data_dir"]]), 0)
        self.assertTrue(out.getvalue().startswith("Tracekit report: "), out.getvalue()[:200])
        self.assertIn("This is an operator summary, not evidence.", out.getvalue())

    def test_security_uses_the_same_verified_records_and_adds_json_only_when_asked(self):
        since, until = self.cut, time.time() + 60
        rep = self.build(since=since, until=until, security=True)
        security = rep["security"]
        verified = sum(run["verdict"] == "verified" for run in rep["runs"])
        self.assertEqual([(p["name"], p["calls"], p["runs"], p["readable"]) for p in security["policies"]],
                         [("report test", rep["calls"]["total"], verified, True)])
        self.assertEqual(security["calls_without_policy_hash"], 0)
        self.assertEqual(security["asks"]["total"], rep["holds"]["total"])
        self.assertEqual(security["observed_effects"], {"runs": 0, "verified_runs": verified})
        self.assertTrue(security["counted"])

        from tracekit import doctor
        with mock.patch.object(doctor, "collect") as collect:
            code, page, err = self.command(
                "--since", datetime.datetime.fromtimestamp(since, datetime.timezone.utc).isoformat(),
                "--until", datetime.datetime.fromtimestamp(until, datetime.timezone.utc).isoformat(), "--security")
        self.assertEqual(code, 0, err)
        collect.assert_not_called()
        block = page[page.index("In short:"):page.index("This is an operator summary")]
        self.assertIn(f"Runs that verify: {verified} of {len(rep['runs'])}", block)
        self.assertIn("report test", block)
        self.assertIn("not read: this store was given with --config/--data-dir", block)
        self.assertIn("no egress observer or kernel sensor reported in these runs", block)
        exempt = ("Source: ", "  tracekit export ", "  tracekit signer trust ")
        self.assertTrue(all(len(line) <= 80 or line.startswith(exempt) for line in page.splitlines()), page)

        code, raw, err = self.command("--json", "--security")
        self.assertEqual(code, 0, err)
        self.assertIn("security", json.loads(raw))

    def test_a_data_dir_that_isnt_there_is_named(self):
        """`tracekit report --data-dir` with no directory there printed a raw [Errno 2]."""
        nope = os.path.join(self.cfg["data_dir"], "nope")
        for argv in ([], ["--log-vkey", svc.read_vkeys(self.cfg["data_dir"])[0]]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                    code = cli.main(["report", "--data-dir", nope, *argv])
                self.assertEqual((code, err.getvalue().splitlines()[-1]),
                                 (1, f"tracekit report: no signer data dir at {nope}"))

    def test_a_malformed_signer_yaml_is_an_error_line_not_a_traceback(self):
        config = os.path.join(self.cfg["data_dir"], "bad.yaml")
        with open(config, "w", encoding="utf-8") as f:
            f.write("::: [\n")
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["report", "--config", config])
        self.assertEqual(code, 1)
        self.assertIn("tracekit report:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_the_dev_report_creates_no_data_dir(self):
        """#515: a dev report made the dev signer's data dir, which the plugin's hook reads as "Tracekit is set up"."""
        nope = os.path.join(self.cfg["data_dir"], "nope")
        with mock.patch.object(weekly.autospawn, "data_dir", return_value=nope), \
                contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["report"])
        self.assertEqual((code, err.getvalue().splitlines()[-1]),
                         (1, f"tracekit report: no dev signer data dir at {nope} yet: start the dev signer once "
                             "(tracekit up)"))
        self.assertFalse(os.path.exists(nope))


def _hold_and_answer(tcid, held_at, answered_at, seq=0, **answer):
    """The records of one hold (its decision at run_seq `seq`), its approval request (apr-`seq`) and its first answer,
    as the signer writes them."""
    def rec(ts, type, seq, **data):
        return {"event": {"ts": ts, "type": type, "run_seq": seq, "data": data}}
    return [rec(held_at, "policy.decision", seq, decision="ask", tool_use_id=tcid, tool="pay"),
            rec(held_at, "approval.request", seq + 1, approval_id=f"apr-{seq}", binding={"tool_call_id": tcid}),
            rec(answered_at, "approval", seq + 2, tool_use_id=tcid, approval_id=f"apr-{seq}", **answer)]


def _expired(seq, aid, at="2026-11-05T11:00:00Z"):
    """The signer's record that approval `aid` expired."""
    return {"event": {"ts": at, "type": "approval.expired", "run_seq": seq, "data": {"approval_id": aid}}}


class Oversight(unittest.TestCase):
    """Who answered each hold and how fast, from the records alone."""

    def test_a_hold_approved_then_left_to_expire_counts_as_approved_and_review_stays_counts(self):
        """The signer expires an approved approval no call used: that hold was approved, not rejected or expired.
        Each hold's outcome comes to the report through the dict it passes; review's own answer, which the viewer
        keeps in its rows, holds counts only."""
        records = (_hold_and_answer("t0", "2026-11-05T10:00:00Z", "2026-11-05T10:00:03Z", decision="approve",
                                    approver="uid:1", self_approved=True)
                   + _hold_and_answer("t1", "2026-11-05T10:00:00Z", "2026-11-05T10:00:04Z", 3, decision="reject",
                                      approver="uid:1")
                   + [_expired(6, "apr-0")])
        outcomes = {}
        rv = view.review(records, types.SimpleNamespace(integrity="VERIFIED", assurance="dev"), "verified", outcomes)
        self.assertEqual(outcomes, {0: "expired", 3: "rejected"})   # each hold's decision
        self.assertFalse([k for k, v in rv.items() if isinstance(v, dict) and set(v) & {0, 3, "t0", "t1"}])
        self.assertEqual(self.hold_rules(records, outcomes), [("ask", 2, 1, 1)])

    def test_a_deny_or_a_hold_nobody_answered_that_ran_anyway_says_so_in_the_review(self):
        """The review counted a call with a result under a deny as blocked, one under an unanswered hold as held, and
        one under a rejected hold as rejected; the rule rows still count that rejection."""
        def rec(seq, type, **data):
            return {"event": {"ts": "2026-11-05T10:00:00Z", "type": type, "run_seq": seq, "data": data}}
        records = [rec(0, "policy.decision", decision="deny", tool_use_id="t0", decision_id="d0"),
                   rec(1, "tool.result", tool_use_id="t0", decision_id="d0"),
                   rec(2, "policy.decision", decision="deny", tool_use_id="t1", decision_id="d1"),
                   rec(3, "policy.decision", decision="ask", tool_use_id="t2", decision_id="d2"),
                   rec(4, "tool.result", tool_use_id="t2", decision_id="d2"),
                   rec(5, "policy.decision", decision="ask", tool_use_id="t3", decision_id="d3"),
                   rec(6, "approval", tool_use_id="t3", decision="reject", approver="uid:1"),
                   rec(7, "tool.result", tool_use_id="t3", decision_id="d3")]
        outcomes = {}
        rv = view.review(records, types.SimpleNamespace(integrity="VERIFIED", assurance="dev"), "verified", outcomes)
        self.assertEqual(dict(rv["permissions"]), {"blocked · ran anyway": 1, "blocked": 1,
                                                   "not answered · ran anyway": 1, "rejected · ran anyway": 1})
        self.assertEqual(dict(rv["holds"]), {"not answered · ran anyway": 1, "rejected · ran anyway": 1})
        self.assertEqual(self.hold_rules(records[3:], outcomes), [("ask", 2, 0, 1)])

    def hold_rules(self, records, outcomes):
        """(decision, count, approved, rejected or expired) of each rule row of `records`' holds."""
        tr, rules = view.Translator(view.policy_reasons()), {}
        _, waits = weekly._tally(("default", "r"), records, tr, rules, collections.Counter())
        weekly._hold_rules(tr, rules, records, waits, outcomes)
        return [(g["decision"], g["count"], g["approved"], g["rejected_or_expired"]) for g in rules.values()]

    def test_two_holds_of_one_call_id_are_two_in_the_rules_as_in_the_holds_line(self):
        """A call answered and then held again under its id, with an approval of its own, is two holds: the rule rows
        count each held decision, as review's holds line does, each with the answer to its own approval request. Both
        read the first hold's answer: rejected then approved counted the approval nowhere, approved then expired
        counted two approvals."""
        first = lambda answer: _hold_and_answer("t0", "2026-11-05T10:00:00Z", "2026-11-05T10:00:03Z",  # noqa: E731
                                                decision=answer, approver="uid:1")
        for name, records, holds in (
                ("rejected, then approved", first("reject") + _hold_and_answer(
                    "t0", "2026-11-05T10:01:00Z", "2026-11-05T10:01:05Z", 3, decision="approve", approver="uid:1"),
                 {"rejected": 1, "approved": 1}),
                ("approved, then expired", first("approve") + _hold_and_answer(
                    "t0", "2026-11-05T10:01:00Z", None, 3)[:2] + [_expired(5, "apr-3")],
                 {"approved": 1, "expired": 1})):
            with self.subTest(name):
                outcomes = {}
                rv = view.review(records, types.SimpleNamespace(integrity="VERIFIED", assurance="dev"), "verified",
                                 outcomes)
                self.assertEqual(rv["holds"], holds)
                self.assertEqual(self.hold_rules(records, outcomes), [("ask", 2, 1, 1)])

    def oversight(self, *answers):
        records = [r for i, (took, answer) in enumerate(answers) for r in _hold_and_answer(
            f"t{i}", "2026-11-05T10:00:00Z", "2026-11-05T10:00:%06.3fZ" % took, 3 * i, **answer)]
        held, waits = weekly._tally(("default", "r"), records, None, {}, collections.Counter())
        self.assertEqual(len(held), len(answers))
        return weekly._oversight(collections.Counter({"approved": len(answers)}), waits, 3600)

    def test_each_kind_of_answer_is_counted_apart(self):
        o = self.oversight((9, {"decision": "approve", "approver": "uid:1"}),
                           (4, {"decision": "reject", "approver": "uid:1"}),
                           (3, {"decision": "reject", "approver": "uid:2", "self_approved": True}),
                           (1, {"decision": "approve", "approver": "uid:2", "self_approved": True}),
                           (0.5, {"decision": "approve", "approver": "m", "approver_kind": "agent"}))
        self.assertEqual((o["approved"], o["rejected"], o["self_answered"], o["agent_answered"], o["by_agent"],
                          o["unanswered"]),
                         (1, 1, {"approved": 1, "rejected": 1}, {"approved": 1, "rejected": 0}, 1, 0))
        # a person's times alone: the run's own user's at 1 s and 3 s and the agent's at 0.5 s are in none
        self.assertEqual((o["median_s"], o["p90_s"], o["fast_approvals"]), (6.5, 9, 0))

    def test_a_rejection_by_the_requester_is_no_persons_and_cannot_silence_the_warning(self):
        o = self.oversight((3, {"decision": "reject", "approver": "uid:1", "self_approved": True}),
                           *[(5, {"decision": "approve", "approver": "uid:1"})] * weekly.UNREAD_HOLDS)
        self.assertEqual((o["rejected"], o["self_answered"]), (0, {"approved": 0, "rejected": 1}))
        self.assertTrue(any("approvals may not be read" in x for x in weekly._oversight_lines(o)))

    def test_an_approval_under_two_seconds_is_fast_and_one_at_two_and_a_half_is_not(self):
        o = self.oversight((1.5, {"decision": "approve", "approver": "uid:1"}),
                           (2.5, {"decision": "approve", "approver": "uid:1"}))
        self.assertEqual(o["fast_approvals"], 1)

    def test_a_hold_with_no_answer_is_unanswered(self):
        records = _hold_and_answer("a", "2026-11-05T10:00:00Z", "2026-11-05T10:00:03Z", decision="approve",
                                   approver="uid:1") + _hold_and_answer("b", "2026-11-05T10:00:00Z",
                                                                         "2026-11-05T10:00:04Z", 3, decision="timeout")
        _, waits = weekly._tally(("default", "r"), records, None, {}, collections.Counter())
        o = weekly._oversight(collections.Counter({"approved": 1, "expired": 1}), waits, 100)
        self.assertEqual((o["approved"], o["unanswered"]), (1, 1))


class Window(unittest.TestCase):
    def test_since_and_until_read_days_hours_and_iso_dates(self):
        self.assertEqual(weekly.when("7d", now=1_000_000), 1_000_000 - 7 * 86400)
        self.assertEqual(weekly.when("24h", now=1_000_000), 1_000_000 - 86400)
        self.assertEqual(weekly.when("2026-10-22"), weekly.when("2026-10-22T00:00:00Z"))
        self.assertEqual(weekly.when("2026-10-22T02:00:00+02:00"), weekly.when("2026-10-22"))
        with self.assertRaises(argparse.ArgumentTypeError):
            weekly.when("last week")


class Rules(unittest.TestCase):
    def test_an_engine_check_is_never_counted_as_why_a_call_was_denied(self):
        """TK-SHELL-PARSE (on_parse_error, an ask by default) has no section: it was counted as why a call that a deny
        rule denied was denied (the docs' own sample listed it under Denied)."""
        pol, errors = view.policy_compile.build(os.path.join(ROOT, "tracekit", "policy2", "packs", "coding.yaml"))
        self.assertEqual(errors, [])
        rec = {"event": {"type": "policy.decision", "run_seq": 4, "ts": "2026-10-29T00:00:00Z", "data": {
            "tool": "Bash", "decision": "deny", "rule_ids": ["TK-D002", "TK-SHELL-PARSE"],
            "policy_hash": view.policy_compile.policy_hash(pol)}}}
        rules, unread = {}, collections.Counter()
        weekly._tally(("default", "r1"), [rec], view.Translator(view.policy_reasons()), rules, unread)
        self.assertEqual({(g["rule"], g["why"], g["reason"]) for g in rules.values()},
                         {("TK-D002", True, "running a downloaded script"),
                          ("TK-SHELL-PARSE", None, "a shell command Tracekit can't read")})
        self.assertEqual(unread["deny"], 0)

    def test_share_prints_tracekit_rule_ids_and_counts_the_others_as_one(self):
        """#521: --share printed every rule id as the policy named it, and a custom policy's id is any string."""
        self.assertEqual(weekly.share_rules({
            ("flag", "TK-F011", True): 5, ("flag", "TK-UNKNOWN-TOOL", None): 4, ("deny", "TK-F011", False): 2,
            ("deny", "TK-APPROVAL-EXPIRED", True): 1, ("ask", "TK-A001", True): 6, ("ask", "TK-L001", True): 1,
            ("flag", "acme-prod-db.internal", True): 3, ("flag", "[x](https://e.example)", True): 1,
            ("deny", "TK-APPROVAL-x @octocat", True): 1, ("deny", "TK-APPROVAL-ACMEPAYROLL", True): 1}), [
            "  deny custom rule 2", "  deny TK-APPROVAL-EXPIRED 1", "  deny TK-F011 2 (also matched, not why)",
            "  ask TK-A001 6", "  ask TK-L001 1",   # a shipped pack's limit
            "  flag TK-F011 5", "  flag TK-UNKNOWN-TOOL 4 (not placed)", "  flag custom rule 4"])

    def test_self_approved_and_break_glass_answers_are_marked(self):
        a = {"decision": "approve", "approver": "uid:501 (attested)", "self_approved": False, "break_glass": True}
        self.assertEqual(weekly._answer(a), "uid:501 (attested) · break-glass")
        self.assertEqual(weekly._answer(dict(a, self_approved=True, break_glass=False)),
                         "uid:501 (attested) · self-approved")
        # the requester rejecting their own call was counted as a self-approval
        self.assertEqual(weekly._answer(dict(a, decision="reject", self_approved=True, break_glass=False)),
                         "uid:501 (attested)")


class DevContent(unittest.TestCase):
    def test_a_report_never_starts_or_replaces_the_dev_signer(self):
        """The viewer's content source connects with Client(), which starts the dev signer when none runs and stops
        one of an older Tracekit: a report reads the content of a signer already running, else none."""
        patch_env(self, TRACEKIT_RUNTIME_DIR=os.path.join(tmpdir(self), "none"), TRACEKIT_SIGNER=None)
        recs = [{"event": {"log_id": "0" * 32, "seq": 1, "run_id": "r1", "run_seq": 1, "type": "policy.decision",
                           "data": {"tool": "Bash", "args_commitment": "hmac-sha256:a"}}, "hash": "sha256:1"}]
        with mock.patch.object(autospawn, "spawn") as spawn:
            self.assertEqual(view.dev_content_source("tracekit report", weekly.running)("r1", recs), {})
        spawn.assert_not_called()
        notes = []
        read = view.dev_content_source("tracekit report", OtherProtocol, notes.append)
        self.assertEqual((read("r1", recs), read("r1", recs)), ({}, {}))
        self.assertEqual(notes, ["calls show their rules, not their arguments: protocol 99"])   # said once
        # Windows: an endpoint.json without a port and token is no running signer, not an error of the report
        with mock.patch.object(autospawn, "address", side_effect=ValueError("endpoint.json has no port and token yet")):
            self.assertEqual(view.dev_content_source("tracekit report", weekly.running)("r1", recs), {})


class When(unittest.TestCase):
    """--since and --until (and tracekit audit's --since): days, hours or minutes before now, or an ISO time."""

    def test_counts_and_times_in_either_case(self):
        now = 1_000_000.0
        self.assertEqual(weekly.when("30m", now), now - 1800)
        self.assertEqual(weekly.when(" 7D ", now), now - 7 * 86400)
        self.assertEqual(weekly.when("2026-10-19T00:00:00z"), weekly.when("2026-10-19T00:00:00Z"))
        self.assertEqual(weekly.when("2026-10-19T00:00:00"), weekly.when("2026-10-19T00:00:00+00:00"))
        with self.assertRaises(argparse.ArgumentTypeError):
            weekly.when("last week")

    def test_a_time_no_date_can_name_is_refused_at_once(self):
        """1.5.3 review: 400 digits of days raised OverflowError (a traceback, exit 1); 3000000d and times past year 1
        or 9999 in UTC passed, and the report failed once it was built, minutes later."""
        for value in ("9" * 400 + "d", "3000000d", "0001-01-01T00:00+05:00", "9999-12-31T23:59-05:00"):
            with self.subTest(value=value[:24]), self.assertRaises(argparse.ArgumentTypeError):
                weekly.when(value)
        self.assertEqual(weekly._iso(-86400), "1969-12-31T00:00:00Z")

    def test_a_window_that_ends_before_it_starts_is_refused_before_any_run_is_read(self):
        """1.5.3 review: --since after --until, or in the future, printed a negative window (-1155.4 days)."""
        for argv in (["--since", "2026-11-02", "--until", "2026-11-01"], ["--since", "2999-01-01"]):
            with self.subTest(argv=argv), mock.patch.object(weekly, "build", side_effect=AssertionError("read")), \
                    contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as code:
                weekly.main(["--data-dir", "nowhere", *argv])
            self.assertEqual(code.exception.code, 2)
            self.assertIn("--since must be before --until", err.getvalue())

    def test_a_window_under_a_day_is_in_hours(self):
        self.assertEqual([weekly._days(s) for s in (3600, 5400, 86400, 7 * 86400)],
                         ["1 hour", "1.5 hours", "1 day", "7 days"])

    def test_a_window_under_an_hour_is_in_minutes_never_0_hours(self):
        """The 1.6.0 review: a window under about 3 minutes printed "0 hours"."""
        self.assertEqual([weekly._days(s) for s in (45, 60, 170, 1800)],
                         ["45 seconds", "1 minute", "2.8 minutes", "30 minutes"])

    def test_a_decision_with_no_rule_is_not_called_a_custom_rule(self):
        """1.5.3 review: --share counted a deny or flag with no rule id as "custom rule", a policy of the user's own."""
        self.assertEqual(weekly.share_rules({("deny", "no rule", True): 2}), ["  deny no rule 2"])


def _rep(*, days=7, store_verdict="verified", store_newer=0, runs=None, by_agent=None, calls=None, holds=None,
         gaps=None, outages=None):
    """Minimal report dict matching `build()`'s shape for unit-testing `text()` and `share()`."""
    until = 1_700_000_000
    since = until - days * 86400
    runs = [{"tenant": "default", "run_id": f"r{i}", "agent": "?", "detail": "dev", "gaps": 0, **r}
            for i, r in enumerate(runs or [])]
    by_agent = dict(by_agent or {})
    calls = {"total": 0, "allow": 0, "flag": 0, "ask": 0, "deny": 0, **(calls or {})}
    holds_in = dict(holds or {})
    ov_default = {"total": holds_in.get("total", 0), "span_s": 0, "per_day": None, "approved": 0, "rejected": 0,
                  "self_answered": {"approved": 0, "rejected": 0},
                  "agent_answered": {"approved": 0, "rejected": 0}, "by_agent": 0, "unanswered": 0,
                  "median_s": None, "p90_s": None, "fast_approvals": 0}
    holds_in["oversight"] = {**ov_default, **(holds_in.get("oversight") or {})}
    holds = {"total": 0, "outcomes": {}, "retries": 0, "answered_by": {}, "longest_wait": None, "examples": {},
             **holds_in}
    gaps = {"total": 0, "by_kind": {}, "words": {}, **(gaps or {})}
    outages = {"windows": 0, "events": 0, "failed": 0, **(outages or {})}
    return {"window": {"since": weekly._iso(since), "until": weekly._iso(until)}, "source": "/tmp/store",
            "trust": "dev", "tenant": None,
            "store": {"verdict": store_verdict, "detail": "ok", "records": 0, "covered": 0, "newer": store_newer},
            "runs": runs, "by_agent": by_agent, "by_identity": {}, "calls": calls, "holds": holds,
            "rules": [], "gaps": gaps, "outages": outages, "notes": [], "alerts": [], "label": "operator-side"}


class DataPage(unittest.TestCase):
    def records(self):
        long_path = "/workspace/" + "long-segment-" * 8 + "client.py"
        records = [
            v2rec(1, "ext", {"name": "workspace.effect", "changes": [
                {"op": "created"}, {"op": "modified"}], "more": 2, "truncated": True}),
            v2rec(2, "ext", {"name": "workspace.effect", "changes": [{"op": "deleted"}],
                              "more": 0, "truncated": False}),
            v2rec(3, "policy.decision", {"tool_use_id": "denied", "decision_id": "d3", "tool": "Read",
                                          "decision": "deny"}),
            v2rec(4, "policy.decision", {"tool_use_id": "rejected", "decision_id": "d4", "tool": "Write",
                                          "decision": "ask"}),
            v2rec(5, "approval.request", {"approval_id": "a4", "binding": {"tool_call_id": "rejected"}},
                  tool_call_id="rejected"),
            v2rec(6, "approval", {"approval_id": "a4", "tool_use_id": "rejected", "decision": "reject"}),
            v2rec(7, "policy.decision", {"tool_use_id": "waiting", "decision_id": "d7", "tool": "Glob",
                                          "decision": "ask"}),
            v2rec(8, "policy.decision", {"tool_use_id": "missing", "decision_id": "d8", "tool": "Edit",
                                          "decision": "allow"}),
            v2rec(9, "policy.decision", {"tool_use_id": "fetch", "decision_id": "d9", "tool": "WebFetch",
                                          "decision": "allow"}),
            v2rec(10, "tool.result", {"tool_use_id": "fetch", "decision_id": "d9", "ok": True}),
            v2rec(11, "effect.observed", {"kind": "net",
                                           "host": "seen.example",
                                           "connections": 39}),
            v2rec(12, "effect.observed", {"kind": "connect",
                                           "host": "seen.example",
                                           "connections": 1}),
            v2rec(13, "effect.observed", {"kind": "file", "path": "/tmp/x"}),
            v2rec(14, "run.final", {"matrix": {
                "network": {"status": "observed", "layers": ["egress"]}}}),
        ]
        key = ("default", "r1")
        opened = {
            (key, 1): {"paths": ["same.py", "other.py"]},
            (key, 2): {"paths": ["same.py"]},
            (key, 3): {"file_path": long_path},
            (key, 4): {"file_path": "rejected.py"},
            (key, 7): {"pattern": "tests/**/*.py"},
            (key, 8): {"path": "missing.py"},
            (key, 9): {"url": "https://user:secret@Collect.Example:8443/private?q=never-print"},
        }
        return key, long_path, records, opened

    def test_data_json_dedupes_last_workspace_op_and_keeps_asked_apart_from_seen(self):
        key, _, records, opened = self.records()
        data = weekly._data_report([(key, "codex", "uid:501 (attested)", records)], opened, True)
        [row] = data["runs"]
        self.assertEqual(row["files_changed"], {
            "reported": True, "count": 3,
            "changes": [{"path": "same.py", "op": "deleted"}, {"path": "other.py", "op": "modified"}],
            "unread": 0, "why": None, "more": 2, "truncated": True})
        self.assertEqual(row["hosts_seen"], {
            "coverage": "observed", "observed": True, "observer_lost": False,
            "reported_by": "a sensor and an egress observer",
            "hosts": [{"host": "seen.example", "count": 40,
                       "unit": "connections"}]})
        self.assertEqual(row["hosts_named"], {"calls": 1, "names": [
            {"host": "collect.example", "unreadable": False,
             "tool": "WebFetch", "outcomes": ["ran"]}],
            "unread": 0, "why": None})
        self.assertNotIn("user", str(row["hosts_named"]))
        self.assertNotIn("private", str(row["hosts_named"]))
        self.assertNotIn("never-print", str(row["hosts_named"]))

    def test_data_json_lists_srt_request_host_only(self):
        key = ("default", "srt")
        records = [
            v2rec(1, "policy.decision", {"tool_use_id": "srt", "decision_id": "d1",
                                           "tool": "srt:request", "decision": "allow"}),
            v2rec(2, "tool.result", {"tool_use_id": "srt", "decision_id": "d1", "ok": True}),
        ]
        opened = {(key, 1): {
            "url": "https://user:secret@Request.Example:8443/private?q=never-print"}
        }
        data = weekly._data_report([(key, "codex", "uid:501 (attested)", records)], opened, True)
        self.assertEqual(data["runs"][0]["hosts_named"], {"calls": 1, "names": [
            {"host": "request.example", "unreadable": False,
             "tool": "srt:request", "outcomes": ["ran"]}],
            "unread": 0, "why": None})
        payload = json.dumps(data)
        for private in ("user:secret", "8443", "/private", "never-print"):
            self.assertNotIn(private, payload)

    def test_denied_rejected_unanswered_and_no_result_outcomes_stay_beside_paths(self):
        key, _, records, opened = self.records()
        [row] = weekly._data_report([(key, "codex", "person", records)], opened, True)["runs"]
        outcomes = {x["path"]: x["outcomes"]
                    for x in row["paths_named"]["names"]}
        self.assertEqual(outcomes, {
            next(x["file_path"] for (k, _), x in opened.items() if k == key and x.get("file_path", "").startswith("/")):
                ["denied: never ran"],
            "rejected.py": ["rejected: never ran"],
            "tests/**/*.py": ["unanswered: never ran"],
            "missing.py": ["no result"]})

    def test_without_content_only_counts_are_exposed_and_observer_states_are_distinct(self):
        key, _, records, _ = self.records()
        [private] = weekly._data_report([(key, "codex", "person", records)], {}, False)["runs"]
        self.assertIsNone(private["files_changed"]["changes"])
        self.assertEqual(private["files_changed"]["count"], 3)
        self.assertEqual(private["paths_named"], {
            "calls": 4, "names": None, "unread": None, "why": None})
        self.assertEqual(private["hosts_named"], {
            "calls": 1, "names": None, "unread": None, "why": None})
        no_observer = weekly._data_report([(key, "codex", "person", records[:10])], {}, False)["runs"][0]
        observer_no_net = weekly._data_report([
            (key, "codex", "person", records[:10] + records[12:])],
            {}, False)["runs"][0]
        self.assertEqual(no_observer["hosts_seen"], {
            "coverage": "open", "observed": False, "observer_lost": False,
            "reported_by": None, "hosts": []})
        self.assertEqual(observer_no_net["hosts_seen"], {
            "coverage": "observed", "observed": True, "observer_lost": False,
            "reported_by": None, "hosts": []})

    def test_text_is_escaped_wrapped_and_keeps_a_long_path_copyable(self):
        key, long_path, records, opened = self.records()
        [row] = weekly._data_report([(key, "bad\x00agent", "uid:501 (attested)", records)], opened, True)["runs"]
        rep = _rep(runs=[{"run_id": "r1", "verdict": "verified", "state": "final", "agent": "bad\x00agent"}])
        rep["data"] = {"content_read": True, "runs": [row], "not_listed": []}
        page = weekly.data_text(rep)
        block = page[page.index("Data touched"):]
        self.assertIn("bad\\u0000agent", block)
        lines = block.splitlines()
        path_line = lines.index(f"    {long_path}")
        self.assertEqual(lines[path_line + 1], "      (asked, denied: never ran)")
        self.assertIn("hosts seen:\n    seen.example (40 connections)", block)
        self.assertIn("collect.example", block)
        self.assertTrue(all(len(line) <= 80 or long_path in line or line.startswith("Source: ")
                            for line in block.splitlines()), block)

    def test_empty_and_failed_runs_are_plain_and_not_listed(self):
        empty = _rep()
        empty["data"] = {"content_read": False, "runs": [], "not_listed": []}
        self.assertIn("No runs were recorded in this window.", weekly.data_text(empty))
        [row] = weekly._data_report([(("default", "quiet"), "codex", "person",
                                      [v2rec(1, "run.final", {})])], {}, False)["runs"]
        quiet = _rep(runs=[{"run_id": "quiet", "verdict": "verified", "state": "final", "agent": "codex"}])
        quiet["data"] = {"content_read": False, "runs": [row], "not_listed": []}
        quiet_page = weekly.data_text(quiet)
        quiet_words = " ".join(quiet_page.split())
        for line in ("  files changed (hook's report): none reported",
                     "  paths the agent's file tools named (asked, not seen): none (this run used no file tool)",
                     "  hosts seen: coverage was not recorded when this run was finalized",
                     "  hosts the agent's fetch tools named (asked, not seen): none (this run used no fetch tool)"):
            self.assertIn(line.strip(), quiet_words)
        self.assertNotIn("not listed from this run:", quiet_page)
        failed = _rep(runs=[{"run_id": "bad", "verdict": "failed", "state": None, "agent": "codex",
                             "detail": "signature failed"}])
        failed["data"] = {"content_read": False, "runs": [], "not_listed": ["bad"]}
        page = weekly.data_text(failed)
        self.assertIn("No run verifies, so nothing here is counted.", page)
        self.assertIn("Integrity: 0 of 1 runs verify\n"
                      "  FAILED   run bad", page)
        self.assertNotIn("paths the agent", page)

    def test_one_name_keeps_each_first_seen_outcome(self):
        key = ("default", "r")
        records = [
            v2rec(1, "policy.decision", {
                "tool_use_id": "ran", "decision_id": "d1",
                "tool": "WebFetch", "decision": "allow"}),
            v2rec(2, "tool.result", {
                "tool_use_id": "ran", "decision_id": "d1", "ok": True}),
            v2rec(3, "policy.decision", {
                "tool_use_id": "rejected", "decision_id": "d3",
                "tool": "WebFetch", "decision": "ask"}),
            v2rec(4, "approval.request", {
                "approval_id": "a3", "binding": {
                    "tool_call_id": "rejected"}},
                tool_call_id="rejected"),
            v2rec(5, "approval", {
                "approval_id": "a3", "tool_use_id": "rejected",
                "decision": "reject"})]
        opened = {(key, 1): {"url": "https://collect.example/a"},
                  (key, 3): {"url": "https://collect.example/b"}}
        row = weekly._data_report(
            [(key, "codex", "person", records)], opened, True)["runs"][0]
        [host] = row["hosts_named"]["names"]
        self.assertEqual(host["outcomes"],
                         ["ran", "rejected: never ran"])
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": True, "runs": [row],
                       "not_listed": []}
        self.assertIn("collect.example (ran; asked, rejected: never ran)",
                      weekly.data_text(rep))

    def test_url_names_keep_both_readings_and_an_unreadable_url(self):
        names = weekly._named_hosts("WebFetch", {
            "urls": [r"https://collect.example\@allowed.example/",
                     "http://[bad"]})
        self.assertEqual(names, [
            {"host": "collect.example", "unreadable": False},
            {"host": "allowed.example", "unreadable": False},
            {"host": None, "unreadable": True}])

    def test_fetch_host_names_apply_the_signer_host_rule(self):
        d = tmpdir(self)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            for seq, url in enumerate(("not a url at all", "a" * 254, "[2001:db8::1]",
                                       "https://bücher.de/x")):
                decided = rpc("decide", {**run, "stream": "hook", "client_seq": seq * 2,
                                         "tool_call_id": f"fetch-{seq}", "tool": "WebFetch",
                                         "args": {"url": url}, "args_source": "parsed"})
                rpc("complete", {**run, "stream": "hook", "client_seq": seq * 2 + 1,
                                 "tool_call_id": f"fetch-{seq}", "status": "ok",
                                 "decision_id": decided["decision_id"],
                                 "args_digest": canon.event_hash({
                                     "tool": "WebFetch", "args": {"url": url}})})
            rpc("close_run", run)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60,
                                content=content, data=True, data_content=True)

        rep = _write_store(d, setup, dev_content=True, inspect_fn=inspect)
        hosts = rep["data"]["runs"][0]["hosts_named"]
        self.assertEqual(hosts["calls"], 4)
        names = hosts["names"]
        self.assertEqual([x["host"] for x in names],
                         [None, "[2001:db8::1]", "xn--bcher-kva.de"])
        self.assertEqual(names[0]["outcomes"], ["ran"])
        page = weekly.data_text(rep)
        self.assertIn("a URL with no readable host", page)
        self.assertNotIn("not a url at all", page)
        self.assertNotIn("a" * 254, page)
        self.assertIn("xn--bcher-kva.de", page)
        self.assertEqual(weekly._named_hosts("WebFetch", {
            "url": "https://\ud800.example/x"}),
            [{"host": None, "unreadable": True}])

    def test_long_host_names_stay_whole_in_named_and_seen_lists(self):
        key = ("default", "r")
        host = "h" * 56 + "." + "i" * 55 + ".example"
        records = [
            v2rec(1, "policy.decision", {
                "tool_use_id": "fetch", "decision_id": "d1",
                "tool": "WebFetch", "decision": "allow"}),
            v2rec(2, "tool.result", {
                "tool_use_id": "fetch", "decision_id": "d1", "ok": True}),
            v2rec(3, "effect.observed", {"kind": "net", "host": host}),
            v2rec(4, "run.final", {"matrix": {
                "network": {"status": "observed", "layers": ["egress"]}}})]
        row = weekly._data_report(
            [(key, "codex", "person", records)],
            {(key, 1): {"url": f"https://{host}/private"}}, True)["runs"][0]
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": True, "runs": [row], "not_listed": []}
        lines = weekly.data_text(rep).splitlines()
        self.assertIn(f"    {host}", lines)
        self.assertIn(f"    {host} (1 report)", lines)

    def test_file_alias_uses_canonical_glob_keys(self):
        self.assertIn("glob", weekly.FILE_TOOLS)
        self.assertIn("deepagents:glob", weekly.FILE_TOOLS)
        self.assertEqual(
            weekly._named_paths("glob", {"pattern": "tests/**/*.py"}),
            ["tests/**/*.py"])

    def test_only_hook_tool_translation_tables_canonicalize_one_step(self):
        self.assertEqual(weekly._canonical_tool("read_file"), "Read")
        self.assertEqual(weekly._canonical_tool("NotebookRead"), "NotebookRead")
        self.assertEqual(weekly._canonical_tool("file_editor"), "file_editor")

    def test_unconfirmed_network_reports_name_the_source_and_open_coverage(self):
        key = ("default", "r")
        cases = (
            ([v2rec(1, "effect.observed", {"kind": "connect", "host": "sensor.example",
                                             "sensor": "tetragon"}),
              v2rec(2, "run.final", {"matrix": {"network": {"status": "reported"}}})],
             "reported", "reported by a sensor; coverage not confirmed"),
            ([v2rec(1, "effect.observed", {"kind": "net", "host": "observer.example",
                                             "observer": "egress"}),
              v2rec(2, "run.final", {"matrix": {"network": {"status": "reported"}}})],
             "observer_uncovered", "egress observer that did not cover this run"),
            ([v2rec(1, "effect.observed", {"kind": "net", "host": "open.example"})],
             "open", "reported by an egress observer; coverage is not known yet"),
            ([v2rec(1, "effect.observed", {"kind": "net", "host": "observer.example"}),
              v2rec(2, "effect.observed", {"kind": "connect", "host": "sensor.example",
                                             "sensor": "tetragon"}),
              v2rec(3, "run.final", {"matrix": {"network": {"status": "reported"}}})],
             "reported", "reported by a sensor and an egress observer; coverage not confirmed"))
        for records, coverage, phrase in cases:
            with self.subTest(host=records[0]["event"]["data"]["host"]):
                row = weekly._data_report(
                    [(key, "codex", "person", records)], {}, False)["runs"][0]
                self.assertEqual(row["hosts_seen"]["coverage"], coverage)
                rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                                  "state": "open" if coverage == "open" else "final", "agent": "codex"}])
                rep["data"] = {"content_read": False, "runs": [row],
                               "not_listed": []}
                page = " ".join(weekly.data_text(rep).split())
                self.assertIn(phrase, page)
                self.assertNotIn("not observed (no egress observer", page)

    def test_seen_hosts_keep_their_source_with_missing_or_unrecorded_final_coverage(self):
        key = ("default", "r")
        cases = (
            ([v2rec(1, "effect.observed", {"kind": "connect", "host": "sensor.example",
                                             "sensor": "tetragon"})],
             "reported by a sensor; coverage is not known yet (no final record for this run in what was checked; "
             "the run may still be open)"),
            ([v2rec(1, "effect.observed", {"kind": "net", "host": "observer.example"}),
              v2rec(2, "run.final", {})],
             "reported by an egress observer; coverage was not recorded when this run was finalized"))
        for records, phrase in cases:
            with self.subTest(phrase=phrase):
                row = weekly._data_report([(key, "codex", "person", records)], {}, False)["runs"][0]
                rep = _rep(runs=[{"run_id": "r", "verdict": "verified", "state": "final",
                                  "agent": "codex"}])
                rep["data"] = {"content_read": False, "runs": [row], "not_listed": []}
                page = " ".join(weekly.data_text(rep).split())
                self.assertIn(phrase, page)
                self.assertIn("sensor.example (1 report)" if "sensor" in phrase else
                              "observer.example (1 report)", page)

    def test_coverage_scan_uses_event_and_window_tests_without_record_equality(self):
        class NoEquality(dict):
            def __eq__(self, other):
                raise AssertionError("coverage must not use list membership")

        outside = "2000-01-01T00:00:00Z"
        records = [NoEquality(v2rec(1, "policy.decision", {}, ts=outside)),
                   NoEquality(v2rec(2, "run.final", {}, ts=outside))]
        self.assertEqual(weekly._data_coverage(records, 1_000_000_000, 1_000_000_100),
                         [records[1]])

    def test_network_coverage_and_observer_loss_are_from_run_final(self):
        key = ("default", "r")
        final = v2rec(3, "run.final", {"matrix": {
            "network": {"status": "observed", "layers": ["egress"]}}})
        kernel_only = [v2rec(1, "effect.observed", {
            "kind": "file", "path": "/tmp/x", "sensor": "falco"})]
        covered = weekly._data_report(
            [(key, "codex", "person", [*kernel_only, final])], {}, False)
        self.assertTrue(covered["runs"][0]["hosts_seen"]["observed"])
        uncovered = weekly._data_report(
            [(key, "codex", "person", kernel_only)], {}, False)
        self.assertFalse(uncovered["runs"][0]["hosts_seen"]["observed"])
        lost = v2rec(2, "capture.gap", {
            "kind": "observer_lost", "reason": "stopped"})
        lost_row = weekly._data_report(
            [(key, "codex", "person", [*kernel_only, lost, final])],
            {}, False)["runs"][0]
        self.assertTrue(lost_row["hosts_seen"]["observer_lost"])

        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        for row, phrase in (
                (covered["runs"][0],
                 "none observed (an egress observer covered this run)"),
                (uncovered["runs"][0],
                 "coverage is not known yet (no final record for this run in what was checked; "
                 "the run may still be open)"),
                (lost_row,
                 "observer lost during the run: hosts listed may be "
                 "incomplete")):
            rep["data"] = {"content_read": False, "runs": [row],
                           "not_listed": []}
            self.assertIn(phrase, " ".join(weekly.data_text(rep).split()))

    def test_enforced_network_status_counts_as_covered(self):
        key = ("default", "r")
        row = weekly._data_report(
            [(key, "codex", "person", [v2rec(1, "run.final", {"matrix": {
                "network": {"status": "enforced", "layers": ["egress"]}}})])],
            {}, False)["runs"][0]
        self.assertEqual(row["hosts_seen"]["coverage"], "observed")
        self.assertTrue(row["hosts_seen"]["observed"])

    def test_unobserved_network_names_only_the_final_records_coverage(self):
        key = ("default", "r")
        row = weekly._data_report(
            [(key, "codex", "person", [v2rec(1, "run.final", {"matrix": {
                "network": {"status": "not_observed"}}})])], {}, False)["runs"][0]
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": False, "runs": [row], "not_listed": []}
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("not observed (the run's final record names no egress observer or sensor coverage)", page)
        self.assertNotIn("no egress observer or sensor in this run", page)

    def test_per_run_counts_calls_whose_paths_and_hosts_are_not_listed(self):
        key = ("default", "r")
        records = [
            v2rec(1, "policy.decision", {"tool_use_id": "shell", "tool": "Bash", "decision": "allow"}),
            v2rec(2, "policy.decision", {"tool_use_id": "mcp", "tool": "mcp__db__query",
                                           "decision": "allow"}),
            v2rec(3, "policy.decision", {"tool_use_id": "search", "tool": "WebSearch",
                                           "decision": "allow"}),
            v2rec(4, "policy.decision", {"tool_use_id": "read", "tool": "Read", "decision": "allow"}),
            v2rec(5, "policy.decision", {"tool_use_id": "missing", "decision": "allow"}),
            v2rec(6, "policy.decision", {"tool_use_id": "empty", "tool": "", "decision": "allow"}),
            v2rec(7, "run.final", {"matrix": {"network": {"status": "observed"}}})]
        row = weekly._data_report([(key, "codex", "person", records)], {}, False)["runs"][0]
        self.assertEqual(row["unlisted_calls"], {"shell_calls": 1, "other_calls": 1})
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified", "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": False, "runs": [row], "not_listed": []}
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("1 fetch call; hosts kept privately", page)
        self.assertNotIn("call named hosts", page)
        self.assertIn("not listed from this run: 1 shell call and 1 other tool call", page)
        self.assertIn("MCP calls and other non-file, non-fetch tools", page)

    def test_long_run_header_stays_within_80_columns_and_keeps_identity_when_it_fits(self):
        header = weekly._data_run_header({
            "run": "a" * 52, "agent": "c", "identity": "uid:1000 (attested)"})
        self.assertIn("uid:1000 (attested)", header)
        self.assertNotIn("…", header)
        self.assertLessEqual(len(header), 80)
        crowded = weekly._data_run_header({
            "run": "b" * 52, "agent": "a" * 30, "identity": "uid:1000 (attested)"})
        self.assertIn("uid:1000 (attested)", crowded)
        self.assertLessEqual(len(crowded), 80)
        escaped = weekly._data_run_header({
            "run": "r", "agent": "agent\x00with\u202ename", "identity": "uid:1000 (attested)"})
        self.assertIn("uid:1000 (attested)", escaped)
        self.assertLessEqual(len(escaped), 80)
        spiffe = weekly._data_run_header({
            "run": "f3cb", "agent": "short-agent",
            "identity": "spiffe://example.org/" + "production/" * 8 + "sa/agent-runner"})
        self.assertIn("short-agent", spiffe)
        self.assertLessEqual(len(spiffe), 80)
        controls = weekly._data_run_header({
            "run": "f3cb", "agent": "\u202e" * 30, "identity": "uid:1000 (attested)"})
        self.assertIn("uid:1000 (attested)", controls)
        self.assertLessEqual(len(controls), 80)
        before_ellipsis = controls.split("…", 1)[0]
        self.assertNotRegex(before_ellipsis, r"(?:\\u[0-9a-f]{0,3}|\\x[0-9a-f]?)$")
        agent_fragment = controls.split("  ")[1]
        self.assertRegex(agent_fragment, r"^(?:\\u[0-9a-f]{4})*…(?:\\u[0-9a-f]{4})*$")

    def test_seen_host_without_connection_count_is_labelled_as_reports(self):
        key = ("default", "r")
        records = [
            v2rec(1, "effect.observed", {
                "kind": "connect", "host": "api.example"}),
            v2rec(2, "run.final", {"matrix": {
                "network": {"status": "observed", "layers": ["egress"]}}})]
        row = weekly._data_report(
            [(key, "codex", "person", records)], {}, False)["runs"][0]
        self.assertEqual(row["hosts_seen"]["hosts"], [
            {"host": "api.example", "count": 1, "unit": "reports"}])
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": False, "runs": [row],
                       "not_listed": []}
        self.assertIn("api.example (1 report)", weekly.data_text(rep))

    def test_zero_summed_connections_fall_back_to_the_report_count(self):
        key = ("default", "r")
        records = [v2rec(1, "effect.observed", {
            "kind": "connect", "host": "api.example", "connections": 0}),
            v2rec(2, "effect.observed", {
                "kind": "connect", "host": "api.example", "connections": 0})]
        row = weekly._data_report(
            [(key, "codex", "person", records)], {}, False)["runs"][0]
        self.assertEqual(row["hosts_seen"]["hosts"], [
            {"host": "api.example", "count": 2, "unit": "reports"}])
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": False, "runs": [row],
                       "not_listed": []}
        page = weekly.data_text(rep)
        self.assertIn("api.example (2 reports)", page)
        self.assertNotIn("(0 connections)", page)

    def test_requested_content_keeps_open_names_and_counts_unread(self):
        key = ("default", "r")
        records = [
            v2rec(1, "ext", {"name": "workspace.effect",
                              "changes": [{"op": "modified"}]}),
            v2rec(2, "ext", {"name": "workspace.effect",
                              "changes": [{"op": "created"}]}),
            v2rec(3, "policy.decision", {
                "tool_use_id": "open", "decision_id": "d3",
                "tool": "Read", "decision": "allow"}),
            v2rec(4, "policy.decision", {
                "tool_use_id": "closed", "decision_id": "d4",
                "tool": "Read", "decision": "allow"})]
        opened = {(key, 1): {"paths": ["opened.py"]},
                  (key, 3): {"file_path": "opened.py"}}
        row = weekly._data_report(
            [(key, "codex", "person", records)], opened, True)["runs"][0]
        self.assertEqual(row["files_changed"]["changes"], [
            {"path": "opened.py", "op": "modified"}])
        self.assertEqual(row["files_changed"]["unread"], 1)
        self.assertEqual([x["path"] for x in row["paths_named"]["names"]],
                         ["opened.py"])
        self.assertEqual(row["paths_named"]["unread"], 1)
        rep = _rep(runs=[{"run_id": "r", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": True, "runs": [row],
                       "not_listed": []}
        page = weekly.data_text(rep)
        self.assertIn("opened.py", page)
        self.assertIn("1 not read: " + weekly.NO_ARGS, page)
        self.assertNotIn("pass --content", page)

    def test_workspace_unread_reason_names_the_hooks_change_list(self):
        key = ("default", "r")
        record = v2rec(1, "ext", {"name": "workspace.effect",
                                    "changes": [{"op": "modified"}]})
        row = weekly._data_report(
            [(key, "codex", "person", [record])], {}, True)["runs"][0]
        self.assertEqual(row["files_changed"]["why"],
                         "the hook's paths are not in the vault "
                         "(redacted, expired or missing)")

    def test_unread_call_reasons_are_scoped_to_their_run(self):
        first, second = ("default", "first"), ("default", "second")
        records = [v2rec(1, "policy.decision", {
            "tool_use_id": "read", "decision_id": "d", "tool": "Read",
            "decision": "allow"})]
        rows = weekly._data_report(
            [(first, "codex", "person", records),
             (second, "codex", "person", records)], {}, True,
            {first: "CONTENT NOT SHOWN for run first: mismatch"})["runs"]
        self.assertEqual(rows[0]["paths_named"]["why"],
                         "CONTENT NOT SHOWN for run first: mismatch")
        self.assertEqual(rows[1]["paths_named"]["why"], weekly.NO_ARGS)

    def test_held_results_are_built_once_for_all_names_in_a_run(self):
        key = ("default", "r")

        def held(seq, tool):
            event = {"type": "policy.decision", "run_seq": seq,
                     "data": {"tool_use_id": f"held-{seq}", "tool": tool,
                              "decision": "ask"}}
            return {"decision": {"event": event}, "seq": seq,
                    "approval": {"ran_by": f"retry-{seq}"}}

        calls = {1: held(1, "Read"), 2: held(2, "WebFetch")}
        opened = {(key, 1): {"file_path": "a.py"},
                  (key, 2): {"url": "https://api.example/a"}}
        results = {1: {"event": {"data": {"ok": True}}},
                   2: {"event": {"data": {"ok": True}}}}
        with mock.patch.object(weekly, "_calls", return_value=calls), \
                mock.patch.object(weekly, "_held_results",
                                  return_value=results) as held_results:
            weekly._data_report([(key, "codex", "person", [])],
                                opened, True)
        self.assertEqual(held_results.call_count, 1)

    def test_held_call_uses_the_retry_attempt_with_a_result(self):
        def decision(seq, attempt):
            return {"event": {"type": "policy.decision", "run_seq": seq,
                              "attempt": attempt,
                              "data": {"tool_use_id": "retry",
                                       "decision": "ask"}}}

        result = {"event": {"type": "tool.result", "data": {"ok": True}}}
        held = {"decision": decision(1, None), "seq": 1,
                "approval": {"ran_by": "retry"}}
        first = {"decision": decision(2, 1), "seq": 2,
                 "approval": {"retry_of": "held"}}
        second = {"decision": decision(3, 2), "seq": 3,
                  "approval": {"retry_of": "held"}, "result": result}
        calls = {1: held, 2: first, 3: second}
        self.assertEqual(weekly._call_outcome(held, calls), "ran")

    def test_data_content_reads_only_the_held_decision_not_its_retry(self):
        records = [
            v2rec(1, "policy.decision", {
                "tool_use_id": "held", "decision_id": "held-decision",
                "tool": "Read", "decision": "ask"}),
            v2rec(2, "approval.request", {
                "approval_id": "approval",
                "binding": {"tool_call_id": "held"}}, tool_call_id="held"),
            v2rec(3, "approval", {
                "approval_id": "approval", "tool_use_id": "held",
                "decision": "approve", "approver": "uid:1"}),
            v2rec(4, "policy.decision", {
                "tool_use_id": "retry", "decision_id": "retry-decision",
                "tool": "Read", "decision": "ask"}, attempt=1),
            v2rec(5, "approval.consumed", {
                "approval_id": "approval", "tool_use_id": "retry"},
                tool_call_id="retry", attempt=1,
                ext={"approval.decision": "retry-decision"}),
            v2rec(6, "tool.result", {
                "tool_use_id": "retry", "decision_id": "retry-decision",
                "ok": True}, attempt=1)]
        wanted = weekly._data_content_records(records)
        self.assertEqual([record["event"]["run_seq"] for record in wanted], [1])

    def test_data_page_reuses_notes_alerts_and_integrity_lines(self):
        rep = _rep(store_newer=2)
        rep["notes"] = ["the signer refused content"]
        rep["alerts"] = ["CONTENT NOT SHOWN for run r: mismatch"]
        rep["data"] = {"content_read": True, "runs": [],
                       "not_listed": []}
        page = weekly.data_text(rep)
        self.assertIn("Note: the signer refused content", page)
        self.assertIn("CONTENT NOT SHOWN for run r: mismatch", page)
        self.assertIn("2 records in the store newer", " ".join(page.split()))

    def test_main_data_content_disables_work_and_example_content(self):
        rep = _rep()
        rep["data"] = {"content_read": True, "runs": [],
                       "not_listed": []}
        content = mock.Mock()
        with mock.patch.object(weekly, "store_config",
                               return_value={"data_dir": "/data"}), \
                mock.patch.object(weekly.view, "content_allowed", return_value=True), \
                mock.patch.object(weekly.view, "store_content_source",
                                  return_value=content), \
                mock.patch.object(weekly, "build", return_value=rep) as build, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(weekly.main([
                "--data-dir", "/data", "--data", "--content", "--json"]),
                0)
        kwargs = build.call_args.kwargs
        self.assertIs(kwargs["content"], content)
        self.assertFalse(kwargs["work_content"])
        self.assertTrue(kwargs["data"])
        self.assertTrue(kwargs["data_content"])

    def test_main_marks_content_unread_when_the_requested_source_cannot_open(self):
        key = ("default", "private-run")
        records = [
            v2rec(1, "ext", {"name": "workspace.effect",
                              "changes": [{"op": "modified"}]}),
            v2rec(2, "policy.decision", {
                "tool_use_id": "read", "decision_id": "read-decision",
                "tool": "Read", "decision": "allow"}),
            v2rec(3, "policy.decision", {
                "tool_use_id": "fetch", "decision_id": "fetch-decision",
                "tool": "WebFetch", "decision": "allow"})]

        def built(*args, **kwargs):
            rep = _rep()
            rep["notes"] = list(kwargs["notes"])
            rep["data"] = weekly._data_report(
                [(key, "codex", "person", records)], {}, kwargs["data_content"],
                {key: kwargs["notes"][0]}, bool(kwargs["content"]) and kwargs["data_content"])
            return rep

        out, text_out = io.StringIO(), io.StringIO()
        with mock.patch.object(weekly, "store_config",
                               return_value={"data_dir": "/data"}), \
                mock.patch.object(weekly.view, "content_allowed", return_value=True), \
                mock.patch.object(weekly.view, "store_content_source",
                                  return_value=None), \
                mock.patch.object(weekly, "build", side_effect=built) as build, \
                contextlib.redirect_stdout(out):
            self.assertEqual(weekly.main([
                "--data-dir", "/data", "--data", "--content", "--json"]), 0)
        with mock.patch.object(weekly, "store_config",
                               return_value={"data_dir": "/data"}), \
                mock.patch.object(weekly.view, "content_allowed", return_value=True), \
                mock.patch.object(weekly.view, "store_content_source",
                                  return_value=None), \
                mock.patch.object(weekly, "build", side_effect=built), \
                contextlib.redirect_stdout(text_out):
            self.assertEqual(weekly.main([
                "--data-dir", "/data", "--data", "--content"]), 0)
        kwargs = build.call_args.kwargs
        self.assertIsNone(kwargs["content"])
        self.assertTrue(kwargs["data_content"])
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["data"]["content_read"])
        reason = payload["notes"][0]
        self.assertIn("their arguments could not be read", reason)
        [row] = payload["data"]["runs"]
        self.assertEqual(row["files_changed"]["unread"], 1)
        self.assertEqual(row["paths_named"]["unread"], 1)
        self.assertEqual(row["hosts_named"]["unread"], 1)
        self.assertEqual(row["files_changed"]["why"], reason)
        self.assertEqual(row["paths_named"]["why"], reason)
        self.assertEqual(row["hosts_named"]["why"], reason)
        page = text_out.getvalue()
        self.assertNotIn("pass --content", page)
        self.assertIn(reason, " ".join(page.split()))


class SecurityPage(unittest.TestCase):
    def security(self, rep, *, machine=None, policies=None, missing=0, answerers=None, unanswered=0,
                 observed=0):
        counted = not rep["runs"] or any(r["verdict"] == "verified" for r in rep["runs"])
        rep["security"] = {
            "counted": counted,
            "machine": machine or {"source": "tracekit doctor on this machine, now; not from the signed records",
                                   "read": False, "why": "RuntimeError", "verdict": None, "checks": []},
            "policies": (policies or []) if counted else None,
            "calls_without_policy_hash": missing if counted else None,
            "asks": {"total": rep["holds"]["total"] if counted else None,
                     "answerers": (answerers or {"person": {}, "self": {}, "agent": {}}) if counted else None,
                     "unanswered": unanswered if counted else None},
            "observed_effects": {"runs": observed if counted else None,
                                 "verified_runs": sum(r["verdict"] == "verified" for r in rep["runs"])}}
        return rep

    def test_security_page_has_every_signed_section_and_wraps_to_80_columns(self):
        runs = [{"verdict": "verified", "state": "final", "agent": "codex", "identity": "uid:501"},
                {"verdict": "failed", "state": None, "agent": "cursor", "detail": "signature failed " * 8}]
        rep = _rep(runs=runs, calls={"total": 8, "allow": 2, "ask": 3, "deny": 3},
                   holds={"total": 3}, gaps={"total": 2, "by_kind": {"hook_missing": 2},
                                                     "words": {"hook_missing": "a hook was missing"}},
                   outages={"windows": 1, "events": 2})
        rep["rules"] = [
            {"decision": "deny", "rule": "TK-D003", "why": True, "count": 2, "reason": "force push"},
            {"decision": "deny", "rule": "TK-F001", "why": False, "count": 1, "reason": "network"},
            {"decision": "deny", "rule": "TK-UNKNOWN", "why": None, "count": 1, "reason": ""}]
        machine = {"source": "tracekit doctor on this machine, now; not from the signed records", "read": True,
                   "why": None, "verdict": "OK with 1 warning of 3 checks", "checks": [
                       {"id": "D-HOOKS-PRESENT", "status": "ok", "detail": "Codex hooks are installed and on",
                        "fix": ""},
                       {"id": "D-LONG", "status": "warn", "detail": "a very long doctor detail " * 8,
                        "fix": "fix it"},
                       {"id": "D-OK", "status": "ok", "detail": "not listed", "fix": ""}]}
        answerers = {"person": {"alice": {"approved": 1, "rejected": 0}},
                     "self": {"uid:501 (attested)": {"approved": 0, "rejected": 1}},
                     "agent": {"review-model": {"approved": 1, "rejected": 0}}}
        self.security(rep, machine=machine, policies=[
            {"hash": "sha256:" + "a" * 64, "name": "coding policy", "calls": 5, "runs": 1,
             "readable": True},
            {"hash": "sha256:" + "b" * 64, "name": None, "calls": 2, "runs": 1, "readable": False}],
            missing=1, answerers=answerers, observed=1)
        page = weekly.security_text(rep, data_dir="/tmp/store")
        block = page[page.index("In short:"):page.index("This is an operator summary")]
        words = " ".join(block.split())
        for wanted in ("1 of 2 runs failed verification", "3 calls denied", "the run's own user",
                       "not a person's check", "sha256:aaaaaaaaaaaa…", "1 call with no policy hash recorded",
                       "TK-D003  2  force push", "also matched: TK-F001 1", "not placed: TK-UNKNOWN 1",
                       "hook_missing 2: a hook was missing", "Signer outages: 1, 2 events",
                       "an egress observer or kernel sensor reported in 1 of 1 runs"):
            self.assertIn(" ".join(wanted.split()), words)
        exempt = ("Source: ", "  tracekit export ", "  tracekit signer trust ", "  tracekit verify ")
        self.assertTrue(all(len(line) <= 80 or line.startswith(exempt) for line in page.splitlines()), page)
        self.assertIn("  tracekit export --v2 --data-dir /tmp/store --run <run id> -o run.tkb\n", page)
        self.assertIn("  tracekit signer trust --data-dir /tmp/store -o trust.json\n", page)
        self.assertIn("They check the key in trust.json against their own copy of it, then:\n"
                      "  tracekit verify run.tkb --trust trust.json", page)
        self.assertNotIn("not listed", page)

    def test_readable_policy_without_a_description_is_named_truthfully(self):
        rep = self.security(_rep(), policies=[
            {"hash": "sha256:a", "name": None, "calls": 1, "runs": 1, "readable": True},
            {"hash": "sha256:b", "name": None, "calls": 1, "runs": 1, "readable": False}])
        page = weekly.security_text(rep)
        self.assertIn("a policy with no description, sha256:a", page)
        self.assertIn("a policy this report can't read", page)

    def test_lead_sums_answerers_once_per_kind_in_order(self):
        rep = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "codex"}],
                   calls={"total": 7, "ask": 7}, holds={"total": 7})
        answerers = {"person": {"alice": {"approved": 1, "rejected": 0},
                                  "bob": {"approved": 0, "rejected": 2}},
                     "self": {"uid:1": {"approved": 1, "rejected": 0}},
                     "agent": {"reviewer-a": {"approved": 1, "rejected": 0},
                               "reviewer-b": {"approved": 1, "rejected": 0}}}
        page = weekly.security_text(self.security(rep, answerers=answerers, unanswered=1))
        lead = " ".join(page[page.index("In short:"):page.index("This machine")].split())
        phrases = ("3 by a person", "1 by the run's own user",
                   "2 by an agent approver (model output)", "1 unanswered")
        self.assertEqual([lead.count(phrase) for phrase in phrases], [1, 1, 1, 1])
        self.assertEqual([lead.index(phrase) for phrase in phrases], sorted(lead.index(phrase) for phrase in phrases))

    def test_security_footer_does_not_claim_the_page_prints_a_full_run_id(self):
        rep = self.security(_rep())
        security = weekly.security_text(rep, data_dir="/tmp/store")
        default = weekly._operator_lines(rep, data_dir="/tmp/store")
        self.assertIn("its full id is in `tracekit report --json`, runs[].run_id", security)
        self.assertNotIn("a full run id from above", security)
        self.assertIn("a full run id from above", default[0])

    def test_failed_only_security_page_does_not_present_verified_counts_as_zero(self):
        rep = _rep(runs=[{"verdict": "failed", "state": None, "agent": "codex", "detail": "bad signature"}],
                   calls={"total": 0, "deny": 0}, holds={"total": 0}, gaps={"total": 0})
        page = weekly.security_text(self.security(rep))
        lead = " ".join(page.split("\n\n", 2)[1].split())
        self.assertIn("no run verifies, so nothing here is counted", lead)
        self.assertNotIn("none recorded", page)
        self.assertNotIn("Asks: 0", page)
        self.assertNotIn("Denies by rule:\n  none", page)
        self.assertNotIn("Gaps by kind:\n  none", page)
        self.assertIn("Policy in force (from the decisions in this window):\n"
                      "  not counted: no run verifies", page)
        self.assertIn("Asks: not counted", page)
        self.assertIn("Denies by rule:\n  not counted: no run verifies", page)
        self.assertIn("Gaps by kind:\n  not counted: no run verifies", page)
        security = rep["security"]
        self.assertFalse(security["counted"])
        self.assertIsNone(security["policies"])
        self.assertIsNone(security["calls_without_policy_hash"])
        self.assertEqual(security["asks"], {"total": None, "answerers": None, "unanswered": None})
        self.assertEqual(security["observed_effects"], {"runs": None, "verified_runs": 0})
        self.assertEqual(weekly._security_answerers(security["asks"]), [])

    def test_copyable_commands_and_doctor_advice_are_whole_lines(self):
        machine = weekly.machine_security(data_dir="/tmp/store")
        rep = self.security(_rep(), machine=machine)
        page = weekly.security_text(rep, data_dir="/tmp/store")
        for command in ("  tracekit export --v2 --data-dir /tmp/store --run <run id> -o run.tkb",
                        "  tracekit signer trust --data-dir /tmp/store -o trust.json",
                        "  tracekit verify run.tkb --trust trust.json",
                        "  run `tracekit doctor` where the signer runs"):
            self.assertIn(command, page.splitlines())

    def test_security_notes_are_printed_after_denies(self):
        rep = _rep()
        rep["notes"] = ["1 denied call cites a policy this report can't read"]
        page = weekly.security_text(self.security(rep))
        self.assertGreater(page.index("Note: 1 denied call cites"), page.index("Denies by rule:"))

    def test_security_escapes_before_wrapping_control_characters(self):
        detail = ("failed\x00detail " * 10).strip()
        rep = _rep(runs=[{"verdict": "failed", "state": None, "agent": "bad\x00agent", "detail": detail}])
        page = weekly.security_text(self.security(rep), data_dir="/tmp/store")
        exempt = ("Source: ", "  tracekit export ", "  tracekit signer trust ", "  tracekit verify ")
        self.assertIn("bad\\u0000agent", page)
        self.assertTrue(all(len(line) <= 80 or line.startswith(exempt) for line in page.splitlines()), page)

    def test_security_wraps_space_free_prose_but_keeps_exempt_lines_whole(self):
        long = "x" * 150
        runs = [{"verdict": "verified", "state": "final", "agent": "codex"},
                {"verdict": "failed", "state": None, "agent": long + "\x00agent", "detail": long}]
        machine = {"source": "tracekit doctor on this machine, now; not from the signed records", "read": True,
                   "why": None, "verdict": "WARN", "checks": [
                       {"id": "D-LONG", "status": "warn", "detail": long, "fix": ""}]}
        rep = self.security(_rep(runs=runs), machine=machine, policies=[
            {"hash": "sha256:a", "name": long, "calls": 0, "runs": 1, "readable": True}])
        page = weekly.security_text(rep, data_dir="/tmp/store")
        exempt_lines = (
            "Source: /tmp/store",
            "  tracekit export --v2 --data-dir /tmp/store --run <run id> -o run.tkb",
            "  tracekit signer trust --data-dir /tmp/store -o trust.json",
            "  tracekit verify run.tkb --trust trust.json",
        )
        exempt = ("Source: ", "  tracekit export ", "  tracekit signer trust ", "  tracekit verify ")
        self.assertIn("\\u0000agent", page)
        self.assertTrue(all(len(line) <= 80 or line.startswith(exempt) for line in page.splitlines()), page)
        for line in exempt_lines:
            self.assertIn(line, page.splitlines())

    def test_policy_hashes_and_observed_runs_are_tallied_during_the_existing_record_walk(self):
        policy_calls, policy_runs = collections.Counter(), collections.defaultdict(set)
        observed = set()
        first = [v2rec(1, "policy.decision", {"tool_use_id": "a", "decision_id": "a1",
                                               "decision": "allow", "policy_hash": "sha256:a"}),
                 v2rec(2, "policy.decision", {"tool_use_id": "b", "decision_id": "b1",
                                               "decision": "deny", "policy_hash": "sha256:b"}),
                 v2rec(3, "effect.observed", {"kind": "net", "observer": "egress"})]
        second = [v2rec(1, "policy.decision", {"tool_use_id": "c", "decision_id": "c1",
                                                "decision": "allow", "policy_hash": "sha256:a"}, run="r2"),
                  v2rec(2, "policy.decision", {"tool_use_id": "d", "decision_id": "d1",
                                                "decision": "allow"}, run="r2")]
        weekly._security_tally(("default", "r1"), first, policy_calls, policy_runs, observed)
        weekly._security_tally(("default", "r2"), second, policy_calls, policy_runs, observed)
        self.assertEqual(policy_calls, {"sha256:a": 2, "sha256:b": 1, None: 1})
        self.assertEqual(policy_runs["sha256:a"], {("default", "r1"), ("default", "r2")})
        self.assertEqual(observed, {("default", "r1")})

    def test_policy_counts_fold_a_held_calls_retry_as_review_does(self):
        records = [
            v2rec(1, "policy.decision", {"tool_use_id": "held", "decision_id": "held-decision",
                                          "tool": "pay", "decision": "ask", "policy_hash": "sha256:a"}),
            v2rec(2, "approval.request", {"approval_id": "approval",
                                           "binding": {"tool_call_id": "held"}}, tool_call_id="held"),
            v2rec(3, "approval", {"approval_id": "approval", "tool_use_id": "held",
                                   "decision": "approve", "approver": "uid:1"}),
            v2rec(4, "policy.decision", {"tool_use_id": "held", "decision_id": "retry-decision",
                                          "tool": "pay", "decision": "ask", "policy_hash": "sha256:a"}, attempt=1),
            v2rec(5, "approval.consumed", {"approval_id": "approval", "tool_use_id": "held"},
                  tool_call_id="held", attempt=1, ext={"approval.decision": "retry-decision"}),
            v2rec(6, "tool.result", {"tool_use_id": "held", "decision_id": "retry-decision", "ok": True},
                  attempt=1),
            v2rec(7, "policy.decision", {"tool_use_id": "other", "decision_id": "other-decision",
                                          "tool": "Read", "decision": "allow", "policy_hash": "sha256:b"}),
        ]
        policy_calls, policy_runs = collections.Counter(), collections.defaultdict(set)
        weekly._security_tally(("default", "r1"), records, policy_calls, policy_runs, set())
        reviewed = view.review(records, types.SimpleNamespace(integrity="VERIFIED", assurance="dev"), "verified")
        self.assertEqual(sum(policy_calls.values()), sum(reviewed["decisions"].values()))
        self.assertEqual(policy_calls, {"sha256:a": 1, "sha256:b": 1})

    def test_empty_security_page_never_turns_unobserved_into_zero(self):
        page = weekly.security_text(self.security(_rep()))
        block = page[page.index("In short:"):page.index("This is an operator summary")]
        self.assertIn("No runs were recorded in this window", block)
        self.assertIn("Policy in force (from the decisions in this window):\n  none recorded", block)
        self.assertIn("egress observer or kernel sensor coverage was not observed", block)
        self.assertNotIn("0 of 0 runs", block)

    def test_security_uses_view_answerer_identity(self):
        records = [
            v2rec(1, "policy.decision", {"tool_use_id": "h", "decision_id": "held",
                                          "tool": "pay", "decision": "ask"}),
            v2rec(2, "approval.request", {"approval_id": "a", "binding": {"tool_call_id": "h"}},
                  tool_call_id="h"),
            v2rec(3, "approval", {"approval_id": "a", "tool_use_id": "h", "decision": "approve",
                                   "approver": "uid:raw",
                                   "approver_identity": {"scheme": "uid", "subject": "501", "attested": True},
                                   "self_approved": True}),
        ]
        waits = weekly._tally(("default", "r"), records, None, {}, collections.Counter())[1]
        self.assertEqual(waits[0]["approver"], "uid:501 (attested)")

        rep = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "codex"}],
                   calls={"total": 1, "ask": 1}, holds={"total": 1})
        page = weekly.security_text(self.security(
            rep, answerers={"person": {}, "self": {"uid:501 (attested)": {"approved": 1, "rejected": 0}},
                            "agent": {}}))
        self.assertIn("answered by uid:501 (attested), the run's own user:", page)

    def test_security_refuses_content_before_reading_the_store(self):
        with mock.patch.object(weekly, "build") as build, contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit) as raised:
            weekly.main(["--security", "--content"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--security reads no call content: drop --content", err.getvalue())
        build.assert_not_called()

    def test_lead_distinguishes_person_self_agent_and_unanswered_asks(self):
        run = {"verdict": "verified", "state": "final", "agent": "codex"}
        cases = (("person", "alice", "1 by a person"),
                 ("self", "uid:501", "1 by the run's own user"),
                 ("agent", "reviewer", "1 by an agent approver (model output)"))
        for kind, identity, expected in cases:
            with self.subTest(kind=kind):
                answerers = {name: {} for name in ("person", "self", "agent")}
                answerers[kind][identity] = {"approved": 1, "rejected": 0}
                rep = _rep(runs=[run], calls={"total": 1, "ask": 1}, holds={"total": 1})
                page = weekly.security_text(self.security(rep, answerers=answerers))
                lead = " ".join(page[page.index("In short:"):page.index("This machine")].split())
                self.assertIn(expected, lead)
                if kind != "person":
                    self.assertNotIn("1 by a person", lead)
        rep = _rep(runs=[run], calls={"total": 1, "ask": 1}, holds={"total": 1})
        page = weekly.security_text(self.security(rep, unanswered=1))
        lead = " ".join(page[page.index("In short:"):page.index("This machine")].split())
        self.assertIn("1 unanswered", lead)

    def test_doctor_is_only_collected_for_the_dev_store_and_exceptions_are_data(self):
        from tracekit import doctor
        with mock.patch.object(doctor, "collect") as collect:
            for config, data_dir in (("signer.yaml", None), (None, "/data")):
                machine = weekly.machine_security(config, data_dir)
                self.assertFalse(machine["read"])
                self.assertIn("run `tracekit doctor` where the signer runs", machine["why"])
            collect.assert_not_called()
        with mock.patch.object(doctor, "collect", side_effect=RuntimeError("private detail")):
            machine = weekly.machine_security()
        self.assertEqual(machine["why"], "RuntimeError")
        self.assertNotIn("private detail", str(machine))
        rows = [{"id": "D-HOOKS-PRESENT", "status": "ok", "detail": "Codex hooks on", "fix": ""}]
        with mock.patch.object(doctor, "collect", return_value=rows) as collect, \
                mock.patch.object(doctor, "verdict", return_value="OK"):
            machine = weekly.machine_security()
        collect.assert_called_once_with()
        self.assertEqual(machine, {"source": "tracekit doctor on this machine, now; not from the signed records",
                                   "read": True, "why": None, "verdict": "OK", "checks": rows})

    def test_share_security_data_pairs_and_json_share_are_refused_but_json_security_parses(self):
        for argv in (["--share", "--security"], ["--share", "--data"], ["--security", "--data"],
                     ["--json", "--share"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised, \
                    contextlib.redirect_stderr(io.StringIO()):
                weekly.main(argv)
            self.assertEqual(raised.exception.code, 2)
        rep = self.security(_rep())
        with mock.patch.object(weekly, "store_config", return_value={"data_dir": "/dev/null"}), \
                mock.patch.object(weekly, "build", return_value=rep), \
                mock.patch.object(weekly, "machine_security", return_value=rep["security"]["machine"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(weekly.main(["--json", "--security"]), 0)
        self.assertIn("security", json.loads(out.getvalue()))

    def test_module_usage_documents_json_security_and_json_share_exception(self):
        self.assertIn("[--data | --sample [N] | --security | --share]", weekly.__doc__)
        self.assertIn("--json --share is refused", weekly.__doc__)


def _write_store(data_dir, setup_fn, *, policy=None, approvals=None, authorize=None, grace_s=0,
                 dev_content=False, inspect_fn=None):
    """Create a real SignerService store (portable across Windows and POSIX without AF_UNIX) and checkpoint it."""
    eng = svc.load_policy(policy) if policy else None
    app = {"self_approval": "allow"} if approvals is None else approvals
    vault = svc.dev_content() if dev_content else {}
    allowed = {**vault.get("authorize", {}),
               **({"uid:501": sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ})}
                  if dev_content else {}),
               **(authorize or {})} or None
    with contextlib.closing(svc.SignerService(data_dir, policy=eng, grace_s=grace_s,
                                              approvals=app, authorize=allowed,
                                              **({"content": vault["content"]} if vault else {}))) as signer:
        ident = CallerIdentity("uid", "501", True)

        def rpc(method, fields):
            return signer.call(ident, method, {"request_id": os.urandom(8).hex(), **fields})

        setup_fn(signer, rpc)
        signer.sweep(time.monotonic() + 1)
        signer.checkpoint()
        if inspect_fn:
            return inspect_fn(signer, ident)


def _tamper_run_starts(data_dir, agents):
    """Change each named run registration without repairing its signed record."""
    path = os.path.join(data_dir, "store", "records.jsonl")
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    found = set()
    for i, line in enumerate(lines):
        record = json.loads(line)
        data = record["event"].get("data") or {}
        name = (data.get("agent") or {}).get("name")
        if record["event"]["type"] == "run.registered" and name in agents:
            data["agent"]["name"] = f"tampered-{name}"
            lines[i] = json.dumps(record, separators=(",", ":"))
            found.add(name)
    assert found == set(agents)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


class DataStore(unittest.TestCase):
    """The data page over recorded runs, using the same portable real-store helper as the security page."""

    def test_default_is_unchanged_and_data_without_content_reads_no_private_names(self):
        d = tmpdir(self)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            for seq, (call, tool, args) in enumerate((
                    ("read", "Read", {"file_path": "private/client.py"}),
                    ("fetch", "WebFetch", {"url": "https://user:pw@api.example/private?q=secret"}),
                    ("shell", "Bash", {"command": "cat hidden.txt && curl https://shell.example/private"}))):
                decided = rpc("decide", {**run, "stream": "hook", "client_seq": seq * 2,
                                           "tool_call_id": call, "tool": tool, "args": args,
                                           "args_source": "parsed"})
                rpc("complete", {**run, "stream": "hook", "client_seq": seq * 2 + 1,
                                  "tool_call_id": call, "status": "ok", "decision_id": decided["decision_id"],
                                  "args_digest": canon.event_hash({"tool": tool, "args": args})})
            rpc("observe_workspace", {**run, "stream": "hook", "client_seq": 6,
                                       "tool_call_id": "read", "scan": "git", "changes": [
                                           {"op": "modified", "path": "private/client.py", "size": 4}],
                                       "more": 3, "truncated": True})
            rpc("close_run", run)

        _write_store(d, setup)
        since, until = time.time() - 86400, time.time() + 60
        with mock.patch.object(weekly, "_data_coverage",
                               side_effect=AssertionError("default report collected data coverage")):
            default = weekly.build({"data_dir": d}, since, until)
        self.assertNotIn("data", default)
        rep = weekly.build({"data_dir": d}, since, until, data=True)
        without_data = dict(rep)
        data = without_data.pop("data")
        self.assertEqual(without_data, default)
        [row] = data["runs"]
        self.assertEqual(row["files_changed"], {"reported": True, "count": 1, "changes": None,
                                                  "unread": None, "why": None,
                                                  "more": 3, "truncated": True})
        self.assertEqual(row["paths_named"], {
            "calls": 1, "names": None, "unread": None, "why": None})
        self.assertEqual(row["hosts_named"], {
            "calls": 1, "names": None, "unread": None, "why": None})
        page = weekly.data_text(rep)
        block = page[page.index("Data touched and sent"):]
        words = " ".join(block.split())
        self.assertIn("1 change reported; names kept privately", words)
        self.assertIn("1 call named paths: names kept privately", words)
        self.assertNotIn("private/client.py", block)
        self.assertNotIn("api.example", block)
        self.assertNotIn("shell.example", block)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = weekly.main(["--data-dir", d, "--since", "24h", "--data", "--json"])
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertIn("data", payload)
        self.assertIsNone(payload["data"]["runs"][0]["paths_named"]["names"])
        reader = view.reader({"data_dir": d})
        self.addCleanup(reader.close)
        self.assertFalse(any(x["event"]["type"] == "content.accessed"
                             for x in reader.iter_range(0, sys.maxsize)))

    def test_content_opens_workspace_paths_and_tool_names_with_one_signed_read(self):
        d = tmpdir(self)
        identity = CallerIdentity("uid", str(os.getuid()), True)
        with contextlib.closing(svc.SignerService(d, grace_s=0, **svc.dev_content())) as signer:
            def rpc(method, fields):
                return signer.call(identity, method, {"request_id": os.urandom(8).hex(), **fields})

            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"file_path": "src/client.py"}
            decided = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "read",
                                       "tool": "Read", "args": args, "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "read", "status": "ok",
                              "decision_id": decided["decision_id"],
                              "args_digest": canon.event_hash({"tool": "Read", "args": args})})
            command = "printf command-text-must-stay-private"
            shell = rpc("decide", {
                **run, "stream": "hook", "client_seq": 2,
                "tool_call_id": "shell", "tool": "Bash",
                "args": {"command": command}, "args_source": "parsed"})
            rpc("complete", {
                **run, "stream": "hook", "client_seq": 3,
                "tool_call_id": "shell", "status": "ok",
                "decision_id": shell["decision_id"],
                "args_digest": canon.event_hash({
                    "tool": "Bash", "args": {"command": command}})})
            rpc("observe_workspace", {**run, "stream": "hook", "client_seq": 4, "tool_call_id": "read",
                                       "scan": "git", "changes": [
                                           {"op": "modified", "path": "src/client.py", "size": 4}]})
            rpc("close_run", run)
            signer.sweep(time.monotonic() + 1)
            signer.checkpoint()

            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(identity, "content_get", req))

            requested = []

            def content(run_id, records):
                requested.extend(
                    (record["event"]["type"],
                     (record["event"].get("data") or {}).get("tool"))
                    for record in records)
                return {seq: body for seq, body, opened in vault_content(client, records, "tracekit report") if opened}

            rep = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60,
                               content=content, data=True, data_content=True)
            [row] = rep["data"]["runs"]
            self.assertEqual(row["files_changed"]["changes"], [{"path": "src/client.py", "op": "modified"}])
            self.assertEqual(row["paths_named"]["names"], [
                {"path": "src/client.py", "tool": "Read",
                 "outcomes": ["ran"]}])
            self.assertNotIn(command, json.dumps(rep))
            self.assertEqual(requested, [
                ("ext", None), ("policy.decision", "Read")])
            accessed = [x for x in signer.log.storage.iter_range(0, sys.maxsize)
                        if x["event"]["type"] == "content.accessed"]
            self.assertEqual(len(accessed), 1)

    def test_data_content_never_reuses_private_arguments_in_examples(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: report data privacy test
tools: {WebFetch: http, write_file: fs}
deny:
  - {id: T-DENY, tool: WebFetch, pattern: denied, reason: denied fetch}
ask:
  - {id: T-HOLD, tool: WebFetch, pattern: held, reason: held fetch}
flag:
  - {id: T-WRITE, tool: write_file, pattern: '^', reason: write content}
""")
        secrets = {
            "denied": "DENIED_QUERY_VALUE",
            "held": "HELD_QUERY_VALUE",
            "write": "WRITE_CONTENT_VALUE",
        }

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            for seq, (call, tool, args) in enumerate((
                    ("denied", "WebFetch", {"url": f"https://denied.example/?q={secrets['denied']}"}),
                    ("held", "WebFetch", {"url": f"https://held.example/?k={secrets['held']}"}),
                    ("write", "write_file", {"file_path": "out.txt", "content": secrets["write"]}))):
                rpc("decide", {**run, "stream": "hook", "client_seq": seq,
                               "tool_call_id": call, "tool": tool, "args": args,
                               "args_source": "parsed"})
            rpc("close_run", run)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            since, until = time.time() - 86400, time.time() + 60
            return (weekly.build({"data_dir": d, "policy": policy}, since, until, content=content),
                    weekly.build({"data_dir": d, "policy": policy}, since, until,
                                 content=content, data=True, data_content=True))

        plain, rep = _write_store(d, setup, policy=policy, dev_content=True, inspect_fn=inspect)
        plain_examples = json.dumps({"rules": plain["rules"], "holds": plain["holds"]["examples"]})
        for secret in secrets.values():
            self.assertIn(secret, plain_examples)

        payload = json.dumps(rep)
        for secret in secrets.values():
            self.assertNotIn(secret, payload)

    def test_held_then_approved_fetch_counts_one_call_not_the_retry(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: held fetch count
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"url": "https://approved.example/data"}
            rpc("decide", {**run, "stream": "hook", "client_seq": 0,
                           "tool_call_id": "held", "tool": "WebFetch", "args": args,
                           "args_source": "parsed"})
            aid = rpc("approval_request", {**run, "tool_call_id": "held"})["approval_id"]
            rpc("approval_decide", {"approval_id": aid, "decision": "approve"})
            retry = rpc("decide", {**run, "stream": "hook", "client_seq": 1,
                                   "tool_call_id": "retry", "tool": "WebFetch", "args": args,
                                   "args_source": "parsed"})
            rpc("approval_request", {**run, "tool_call_id": "retry"})
            consumed = rpc("approval_consume", {
                **run, "tool_call_id": "retry", "tool": "WebFetch", "args_source": "raw",
                "args": json.dumps(args, separators=(",", ":")), "approval_id_hint": aid})
            self.assertTrue(consumed["ok"], consumed)
            rpc("complete", {**run, "stream": "hook", "client_seq": 2,
                             "tool_call_id": "retry", "status": "ok",
                             "decision_id": retry["decision_id"],
                             "args_digest": canon.event_hash({"tool": "WebFetch", "args": args})})
            rpc("close_run", run)

        _write_store(d, setup, policy=policy)
        rep = weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                           time.time() + 60, data=True)
        self.assertEqual(rep["data"]["runs"][0]["hosts_named"]["calls"], 1)

    def test_workspace_more_counts_are_summed_across_reports(self):
        d = tmpdir(self)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"file_path": "src/a.py"}
            decided = rpc("decide", {**run, "stream": "hook", "client_seq": 0,
                                     "tool_call_id": "read", "tool": "Read", "args": args,
                                     "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1,
                             "tool_call_id": "read", "status": "ok",
                             "decision_id": decided["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": args})})
            for seq, more in ((2, 2), (3, 3)):
                rpc("observe_workspace", {**run, "stream": "hook", "client_seq": seq,
                                          "tool_call_id": "read", "scan": "git", "changes": [],
                                          "more": more, "truncated": False})
            rpc("close_run", run)

        _write_store(d, setup)
        rep = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, data=True)
        self.assertEqual(rep["data"]["runs"][0]["files_changed"]["more"], 5)

    def test_open_run_reports_unknown_coverage_and_a_hold_still_waiting(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: open run coverage
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        observer = CallerIdentity("uid", "900", True)

        def setup(signer, rpc):
            signer.call(observer, "observe_effect", {
                "request_id": "observer-heartbeat", "instance": "observer-1", "effects": []})
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            rpc("decide", {**run, "stream": "hook", "client_seq": 0,
                           "tool_call_id": "held", "tool": "WebFetch",
                           "args": {"url": "https://waiting.example/?k=private"},
                           "args_source": "parsed"})
            rpc("approval_request", {**run, "tool_call_id": "held"})

        authorize = {"uid:501": sorted(svc.DEFAULT_GRANTS | {svc.CONTENT_READ}),
                     "uid:900": ["observe_effect"]}

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                time.time() + 60, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, authorize=authorize, dev_content=True,
                           grace_s=3600, inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("coverage is not known yet (no final record for this run in what was checked; "
                      "the run may still be open)", page)
        self.assertIn("waiting.example (asked, no answer recorded yet, "
                      "run not finalized in what was checked)", page)

    def test_open_run_name_outcomes_move_to_a_line_that_fits_80_columns(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: open run name wrapping
tools: {Read: fs, WebFetch: http}
ask:
  - {id: T-READ, tool: Read, pattern: '^', reason: read}
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        path = "abcdefghijklmnopqrst"
        host = "abcdefghijklmnop.com"

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            for seq, (call_id, tool, args) in enumerate((
                    ("read", "Read", {"file_path": path}),
                    ("fetch", "WebFetch", {"url": f"https://{host}/private"}))):
                rpc("decide", {**run, "stream": "hook", "client_seq": seq,
                               "tool_call_id": call_id, "tool": tool, "args": args,
                               "args_source": "parsed"})
                rpc("approval_request", {**run, "tool_call_id": call_id})

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                time.time() + 60, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        lines = weekly.data_text(rep).splitlines()
        outcome = "      (asked, no answer recorded yet, run not finalized in what was checked)"
        self.assertIn(f"    {path}", lines)
        self.assertIn(f"    {host}", lines)
        self.assertEqual(lines.count(outcome), 2)
        self.assertTrue(all(len(line) <= 80 for line in lines),
                        max(((len(line), line) for line in lines), default=None))

    def test_approval_after_until_is_used_before_calling_a_hold_unanswered(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: approval outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = []

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            rpc("decide", {**run, "stream": "hook", "client_seq": 0,
                           "tool_call_id": "held", "tool": "WebFetch",
                           "args": {"url": "https://answered.example/private"},
                           "args_source": "parsed"})
            aid = rpc("approval_request", {**run, "tool_call_id": "held"})["approval_id"]
            cutoff.append(time.time())
            rpc("approval_decide", {"approval_id": aid, "decision": "reject"})

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff[0], content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("answered.example (asked, rejected: never ran)", page)
        self.assertNotIn("no answer recorded yet", page)

    def test_approved_retry_after_until_is_named_as_outside_what_was_checked(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: approved retry outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = time.time() + 10

        def stamp(offset):
            return datetime.datetime.fromtimestamp(
                cutoff + offset, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        def at(offset, rpc, method, fields):
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(offset)):
                return rpc(method, fields)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"url": "https://approved.example/private"}
            at(-3, rpc, "decide", {**run, "stream": "hook", "client_seq": 0,
                                    "tool_call_id": "held", "tool": "WebFetch", "args": args,
                                    "args_source": "parsed"})
            aid = at(-2, rpc, "approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            at(1, rpc, "approval_decide", {"approval_id": aid, "decision": "approve"})
            retry = at(2, rpc, "decide", {**run, "stream": "hook", "client_seq": 1,
                                           "tool_call_id": "retry", "tool": "WebFetch", "args": args,
                                           "args_source": "parsed"})
            at(3, rpc, "approval_request", {**run, "tool_call_id": "retry"})
            consumed = at(4, rpc, "approval_consume", {
                **run, "tool_call_id": "retry", "tool": "WebFetch", "args_source": "raw",
                "args": json.dumps(args, separators=(",", ":")), "approval_id_hint": aid})
            self.assertTrue(consumed["ok"], consumed)
            at(5, rpc, "complete", {**run, "stream": "hook", "client_seq": 2,
                                     "tool_call_id": "retry", "status": "ok",
                                     "decision_id": retry["decision_id"],
                                     "args_digest": canon.event_hash({"tool": "WebFetch", "args": args})})
            at(6, rpc, "close_run", run)
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(7)):
                signer.sweep(time.monotonic() + 3601)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("approved.example (asked, approved; its retry is outside what was checked)", page)

    def test_same_id_approved_retry_after_until_is_named_as_outside(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: same-id retry outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = time.time() + 10

        def stamp(offset):
            return datetime.datetime.fromtimestamp(
                cutoff + offset, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        def at(offset, rpc, method, fields):
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(offset)):
                return rpc(method, fields)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"url": "https://same-id.example/private"}
            at(-3, rpc, "decide", {**run, "stream": "hook", "client_seq": 0,
                                    "tool_call_id": "held", "tool": "WebFetch", "args": args,
                                    "args_source": "parsed"})
            aid = at(-2, rpc, "approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            at(-1, rpc, "approval_decide", {"approval_id": aid, "decision": "approve"})
            retry = at(1, rpc, "decide", {**run, "stream": "hook", "client_seq": 1,
                                           "tool_call_id": "held", "tool": "WebFetch", "args": args,
                                           "args_source": "parsed"})
            consumed = at(2, rpc, "approval_consume", {
                **run, "tool_call_id": "held", "tool": "WebFetch", "args_source": "raw",
                "args": json.dumps(args, separators=(",", ":")), "approval_id_hint": aid})
            self.assertTrue(consumed["ok"], consumed)
            at(3, rpc, "complete", {**run, "stream": "hook", "client_seq": 2,
                                     "tool_call_id": "held", "status": "ok",
                                     "decision_id": retry["decision_id"],
                                     "args_digest": canon.event_hash({"tool": "WebFetch", "args": args})})
            at(4, rpc, "close_run", run)
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(5)):
                signer.sweep(time.monotonic() + 3601)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("same-id.example (asked, approved; its retry is outside what was checked)", page)

    def test_in_window_approval_with_retry_after_until_is_named_as_outside(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: retry outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = time.time() + 10

        def stamp(offset):
            return datetime.datetime.fromtimestamp(
                cutoff + offset, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        def at(offset, rpc, method, fields):
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(offset)):
                return rpc(method, fields)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            args = {"url": "https://in-window-approval.example/private"}
            at(-3, rpc, "decide", {**run, "stream": "hook", "client_seq": 0,
                                    "tool_call_id": "held", "tool": "WebFetch", "args": args,
                                    "args_source": "parsed"})
            aid = at(-2, rpc, "approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            at(-1, rpc, "approval_decide", {"approval_id": aid, "decision": "approve"})
            retry = at(1, rpc, "decide", {**run, "stream": "hook", "client_seq": 1,
                                           "tool_call_id": "retry", "tool": "WebFetch", "args": args,
                                           "args_source": "parsed"})
            at(2, rpc, "approval_request", {**run, "tool_call_id": "retry"})
            consumed = at(3, rpc, "approval_consume", {
                **run, "tool_call_id": "retry", "tool": "WebFetch", "args_source": "raw",
                "args": json.dumps(args, separators=(",", ":")), "approval_id_hint": aid})
            self.assertTrue(consumed["ok"], consumed)
            at(4, rpc, "complete", {**run, "stream": "hook", "client_seq": 2,
                                     "tool_call_id": "retry", "status": "ok",
                                     "decision_id": retry["decision_id"],
                                     "args_digest": canon.event_hash({"tool": "WebFetch", "args": args})})
            at(5, rpc, "close_run", run)
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(6)):
                signer.sweep(time.monotonic() + 3601)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("in-window-approval.example (asked, approved; its retry is outside what was checked)", page)

    def test_approved_hold_with_only_post_until_final_does_not_claim_a_retry(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: no retry outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = time.time() + 10

        def stamp(offset):
            return datetime.datetime.fromtimestamp(
                cutoff + offset, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        def at(offset, rpc, method, fields):
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(offset)):
                return rpc(method, fields)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            at(-3, rpc, "decide", {**run, "stream": "hook", "client_seq": 0,
                                    "tool_call_id": "held", "tool": "WebFetch",
                                    "args": {"url": "https://never-retried.example/private"},
                                    "args_source": "parsed"})
            aid = at(-2, rpc, "approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            at(-1, rpc, "approval_decide", {"approval_id": aid, "decision": "approve"})
            at(5, rpc, "close_run", run)
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(6)):
                signer.sweep(time.monotonic() + 3601)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("never-retried.example (asked, no result)", page)
        self.assertNotIn("never-retried.example (asked, approved; its retry is outside what was checked)", page)

    def test_approval_request_after_until_still_owns_its_decision(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: approval request outside report window
tools: {WebFetch: http}
ask:
  - {id: T-FETCH, tool: WebFetch, pattern: '^', reason: fetch}
""")
        cutoff = time.time() + 10

        def stamp(offset):
            return datetime.datetime.fromtimestamp(
                cutoff + offset, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        def at(offset, rpc, method, fields):
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(offset)):
                return rpc(method, fields)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            at(-1, rpc, "decide", {**run, "stream": "hook", "client_seq": 0,
                                    "tool_call_id": "held", "tool": "WebFetch",
                                    "args": {"url": "https://late-request.example/private"},
                                    "args_source": "parsed"})
            aid = at(1, rpc, "approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            at(30, rpc, "approval_decide", {"approval_id": aid, "decision": "approve"})
            at(59, rpc, "close_run", run)
            with mock.patch("tracekit.signer.pipeline.now_ts", return_value=stamp(60)):
                signer.sweep(time.monotonic() + 3601)

        def inspect(signer, ident):
            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(content_get=lambda req: signer.call(ident, "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in
                        vault_content(client, records, "tracekit report") if opened}

            return weekly.build({"data_dir": d, "policy": policy}, time.time() - 86400,
                                cutoff, content=content, data=True, data_content=True)

        rep = _write_store(d, setup, policy=policy, dev_content=True, grace_s=3600,
                           inspect_fn=inspect)
        page = " ".join(weekly.data_text(rep).split())
        self.assertIn("late-request.example (asked, no result)", page)
        self.assertNotIn("late-request.example (asked, approved; its retry is outside what was checked)", page)
        self.assertNotIn("unanswered: never ran", page)

    def test_final_without_matrix_says_coverage_was_not_recorded(self):
        key = ("default", "imported")
        row = weekly._data_report(
            [(key, "codex", "person", [v2rec(1, "run.final", {})])], {}, False)["runs"][0]
        rep = _rep(runs=[{"run_id": "imported", "verdict": "verified",
                          "state": "final", "agent": "codex"}])
        rep["data"] = {"content_read": False, "runs": [row], "not_listed": []}
        self.assertIn("coverage was not recorded when this run was finalized",
                      " ".join(weekly.data_text(rep).split()))

    def test_held_read_and_retry_add_only_one_content_access_record(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: report data retry test
tools: {Read: fs}
ask:
  - {id: T-READ, tool: Read, pattern: '^', reason: reading}
""")
        identity = CallerIdentity("uid", str(os.getuid()), True)
        with contextlib.closing(svc.SignerService(
                d, policy=svc.load_policy(policy), grace_s=0,
                approvals={"self_approval": "allow"},
                **svc.dev_content())) as signer:
            def rpc(method, fields):
                return signer.call(identity, method, {
                    "request_id": os.urandom(8).hex(), **fields})

            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"],
                   "run_token": registered["run_token"]}
            args = {"file_path": "src/client.py"}
            rpc("decide", {**run, "stream": "hook", "client_seq": 0,
                            "tool_call_id": "held", "tool": "Read",
                            "args": args, "args_source": "parsed"})
            aid = rpc("approval_request", {
                **run, "tool_call_id": "held"})["approval_id"]
            rpc("approval_decide", {"approval_id": aid,
                                     "decision": "approve"})
            retry = rpc("decide", {
                **run, "stream": "hook", "client_seq": 1,
                "tool_call_id": "retry", "tool": "Read",
                "args": args, "args_source": "parsed"})
            rpc("approval_request", {**run, "tool_call_id": "retry"})
            consumed = rpc("approval_consume", {
                **run, "tool_call_id": "retry", "tool": "Read",
                "args_source": "raw",
                "args": json.dumps(args, separators=(",", ":")),
                "approval_id_hint": aid})
            self.assertTrue(consumed["ok"], consumed)
            rpc("complete", {
                **run, "stream": "hook", "client_seq": 2,
                "tool_call_id": "retry", "status": "ok",
                "decision_id": retry["decision_id"],
                "args_digest": canon.event_hash({"tool": "Read",
                                                   "args": args})})
            rpc("close_run", run)
            signer.sweep(time.monotonic() + 1)
            signer.checkpoint()

            from tracekit.why.signed import vault_content
            client = types.SimpleNamespace(
                content_get=lambda req: signer.call(identity,
                                                    "content_get", req))

            def content(run_id, records):
                return {seq: body for seq, body, opened in vault_content(
                    client, records, "tracekit report", chunk=1) if opened}

            weekly.build({"data_dir": d}, time.time() - 86400,
                         time.time() + 60, content=content, data=True,
                         data_content=True)
            accessed = [x for x in signer.log.storage.iter_range(
                0, sys.maxsize) if x["event"]["type"] == "content.accessed"]
            self.assertEqual(len(accessed), 1)

    def test_no_runs_and_a_failed_run_have_no_data_rows(self):
        d = tmpdir(self)
        _write_store(d, lambda signer, rpc: None)
        empty = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, data=True)
        self.assertEqual(empty["data"], {"content_read": False, "runs": [], "not_listed": []})

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "tamper-me"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "read", "tool": "Read",
                           "args": {"file_path": "must-not-list"}, "args_source": "parsed"})
            rpc("close_run", run)

        d2 = tmpdir(self)
        _write_store(d2, setup)
        _tamper_run_starts(d2, {"tamper-me"})
        failed = weekly.build({"data_dir": d2}, time.time() - 86400, time.time() + 60, data=True)
        self.assertEqual(failed["data"]["runs"], [])
        self.assertEqual(failed["data"]["not_listed"], [failed["runs"][0]["run_id"]])
        self.assertNotIn("must-not-list", weekly.data_text(failed))


class SecurityStore(unittest.TestCase):
    """The security page over recorded runs, without a socket."""

    def test_security_json_and_text_use_the_default_reports_counts(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write("""description: report test
tools:
  ship: payment
deny:
  - {id: T-RM, tool: rm, pattern: '^', reason: deleting files}
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
  - id: T-AGENT
    tool: ship
    pattern: '^'
    reason: shipping
    approval:
      agent:
        mode: enforce
        allow:
          fields:
            target: {type: string}
""")
        person = CallerIdentity("uid", "990001", True)
        agent = CallerIdentity("token", "reviewer", True)

        def setup(signer, rpc):
            registered = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
            allowed = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "read",
                                     "tool": "Read", "args": {"file_path": "README.md"},
                                     "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "read", "status": "ok",
                             "decision_id": allowed["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "README.md"}})})
            rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "deny", "tool": "rm",
                           "args": {"path": "x"}, "args_source": "parsed"})
            for seq, (call, tool, args, who, decision) in enumerate((
                    ("ask-self", "pay", {"cents": 1}, None, "approve"),
                    ("ask-person", "pay", {"cents": 2}, person, "reject"),
                    ("ask-agent", "ship", {"target": "staging"}, agent, "approve")), 3):
                rpc("decide", {**run, "stream": "hook", "client_seq": seq, "tool_call_id": call, "tool": tool,
                               "args": args, "args_source": "parsed"})
                approval = rpc("approval_request", {**run, "tool_call_id": call})["approval_id"]
                fields = {"request_id": f"answer-{seq}", "approval_id": approval, "decision": decision}
                if who is None:
                    rpc("approval_decide", {"approval_id": approval, "decision": decision})
                else:
                    signer.call(who, "approval_decide", fields)
            rpc("decide", {**run, "stream": "hook", "client_seq": 6, "tool_call_id": "ask-open", "tool": "pay",
                           "args": {"cents": 5}, "args_source": "parsed"})
            rpc("approval_request", {**run, "tool_call_id": "ask-open"})
            rpc("close_run", run)

        _write_store(d, setup, policy=policy,
                     approvals={"self_approval": "allow", "approvers": ["uid:990001"],
                                "persons": {"uid:990001": "alice"}, "agents": ["token:reviewer"],
                                "person_wait_s": 0},
                     authorize={"token:reviewer": sorted(svc.AGENT_METHODS)})
        default = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60)
        self.assertNotIn("security", default)
        rep = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, security=True)
        verified = sum(run["verdict"] == "verified" for run in rep["runs"])
        self.assertEqual((rep["calls"]["total"], rep["calls"]["deny"], rep["holds"]["total"]), (6, 1, 4))
        self.assertEqual([(p["name"], p["calls"], p["runs"]) for p in rep["security"]["policies"]],
                         [("report test", 6, 1)])
        asks = rep["security"]["asks"]
        self.assertEqual(asks["unanswered"], 1)
        self.assertEqual(asks["answerers"], {
            "person": {"uid:990001 (attested)": {"approved": 0, "rejected": 1}},
            "self": {"uid:501 (attested)": {"approved": 1, "rejected": 0}},
            "agent": {"token:reviewer (attested)": {"approved": 1, "rejected": 0}},
        })

        for json_flag in ([], ["--json"]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = weekly.main(["--data-dir", d, "--since", "24h", "--security", *json_flag])
            self.assertEqual(code, 0, err.getvalue())
            if json_flag:
                got = json.loads(out.getvalue())
                self.assertEqual(got["security"]["machine"]["read"], False)
                self.assertEqual(got["security"]["policies"][0]["calls"], got["calls"]["total"])
            else:
                block = out.getvalue()[out.getvalue().index("In short:"):
                                       out.getvalue().index("This is an operator summary")]
                self.assertIn(f"Runs that verify: {verified} of {len(rep['runs'])}", " ".join(block.split()))
                self.assertIn("1 call denied", " ".join(block.split()))
                self.assertIn("1 by the run's own user", " ".join(block.split()))
                self.assertIn("1 by a person", " ".join(block.split()))
                self.assertIn("1 by an agent approver", " ".join(block.split()))
                self.assertIn("1 unanswered", " ".join(block.split()))

    def test_security_does_not_count_when_every_stored_run_fails(self):
        d = tmpdir(self)

        def setup(signer, rpc):
            for agent in ("codex", "claude-code"):
                registered = rpc("register_run", {"agent": {"name": agent}})
                rpc("close_run", {"run_id": registered["run_id"], "run_token": registered["run_token"]})

        _write_store(d, setup)
        _tamper_run_starts(d, {"codex", "claude-code"})
        rep = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, security=True)
        self.assertTrue(rep["runs"])
        self.assertTrue(all(run["verdict"] != "verified" for run in rep["runs"]))
        security = rep["security"]
        self.assertFalse(security["counted"])
        self.assertIsNone(security["policies"])
        self.assertIsNone(security["asks"]["total"])
        self.assertIsNone(security["observed_effects"]["runs"])

    def test_partly_verified_security_text_scopes_each_counted_section(self):
        d = tmpdir(self)
        policy = os.path.join(d, "policy.yaml")
        with open(policy, "w", encoding="utf-8") as f:
            f.write(POLICY)

        def setup(signer, rpc):
            for agent, tool, args in (("tamper-me", "rm", {"path": "x"}),
                                      ("codex", "Read", {"file_path": "README.md"})):
                registered = rpc("register_run", {"agent": {"name": agent}})
                run = {"run_id": registered["run_id"], "run_token": registered["run_token"]}
                rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": f"call-{agent}",
                               "tool": tool, "args": args, "args_source": "parsed"})
                rpc("close_run", run)

        _write_store(d, setup, policy=policy)
        all_page = weekly.security_text(
            weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, security=True))
        _tamper_run_starts(d, {"tamper-me"})
        rep = weekly.build({"data_dir": d}, time.time() - 86400, time.time() + 60, security=True)
        page = weekly.security_text(rep)
        joined = " ".join(page.split())
        self.assertIn("1 of 2 runs verify; in the 1 run that verifies: 0 calls denied", joined)
        for heading in ("Policy in force (in the 1 run that verifies; from the decisions in this window):",
                        "Asks in the 1 run that verifies: 0",
                        "Denies by rule in the 1 run that verifies:",
                        "Gaps by kind in the 1 run that verifies:"):
            self.assertIn(heading, joined)
        self.assertTrue(all(len(line) <= 80 for line in page.splitlines()), page)
        for heading in ("Policy in force (in the", "Asks in the", "Denies by rule in the", "Gaps by kind in the"):
            self.assertNotIn(heading, all_page)


class OpeningSentences(unittest.TestCase):
    """Issue #1207: `tracekit report` and `tracekit report --share` open with plain sentences built from counts."""

    def test_quiet_week_store_opens_with_plain_sentences(self):
        d = tmpdir(self)
        _write_store(d, lambda signer, rpc: None)
        expected = "No runs were recorded over 7 days. The store checks out."
        for share_flag in ([], ["--share"]):
            with self.subTest(share=bool(share_flag)):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["report", "--data-dir", d, "--since", "7d", *share_flag])
                self.assertEqual(code, 0, err.getvalue())
                lines = out.getvalue().splitlines()
                self.assertIn(expected, lines)
                if share_flag:
                    self.assertEqual(lines[1], expected)
                    self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{out.getvalue()}```\n"), [])

    def test_store_with_holds_opens_with_plain_sentences_and_keeps_counts(self):
        d = tmpdir(self)
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write(POLICY)
        person = CallerIdentity("uid", "990001", True)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "claude-code"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            d_a1 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "a1",
                                  "tool": "Read", "args": {"file_path": "README.md"}, "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "a1", "status": "ok",
                             "decision_id": d_a1["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "README.md"}})})
            rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "d1",
                           "tool": "rm", "args": {"path": "x"}, "args_source": "parsed"})
            h1 = None
            for i, (tcid, decision) in enumerate((("h1", "approve"), ("h2", "reject"), ("h3", None)), 3):
                dec = rpc("decide", {**run, "stream": "hook", "client_seq": i, "tool_call_id": tcid,
                                     "tool": "pay", "args": {"cents": i}, "args_source": "parsed"})
                aid = rpc("approval_request", {**run, "tool_call_id": tcid})["approval_id"]
                if decision:
                    signer.call(person, "approval_decide", {"request_id": f"p-{i}", "approval_id": aid,
                                                            "decision": decision})
                if tcid == "h1":
                    h1 = dec["decision_id"], aid
            res = rpc("approval_consume", {**run, "tool_call_id": "h1", "tool": "pay", "args_source": "raw",
                                           "args": json.dumps({"cents": 3}, separators=(",", ":")),
                                           "approval_id_hint": h1[1]})
            self.assertTrue(res["ok"], res)
            rpc("complete", {**run, "stream": "hook", "client_seq": 6, "tool_call_id": "h1", "status": "ok",
                             "decision_id": h1[0],
                             "args_digest": canon.event_hash({"tool": "pay", "args": {"cents": 3}})})
            rpc("close_run", run)

        _write_store(d, setup, policy=pol_path,
                     approvals={"approvers": ["uid:990001"], "persons": {"uid:990001": "alice"}})
        expected = ("claude-code ran 1 run and 5 calls over 7 days. It was asked 3 times, and you answered 2; "
                    "1 ran and 2 did not run. Tracekit denied 1 call. The record of every run checks out.")
        for extra in ([], ["--share"]):
            with self.subTest(share=bool(extra)):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["report", "--data-dir", d, "--since", "7d", *extra])
                self.assertEqual(code, 0, err.getvalue())
                text = out.getvalue()
                self.assertIn(expected, text.splitlines())
                self.assertIn("Tool calls: 5   allow 1, flag 0, ask 3, deny 1", text)
                if extra:
                    self.assertEqual(text.splitlines()[1], expected)
                    self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{text}```\n"), [])

    def test_self_agent_and_expired_holds_on_one_store(self):
        """Self-answered and agent-approved holds do not count as 'you answered'; a person's approval that later
        expires does count, identically in text() and share()."""
        d = tmpdir(self)
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write("""description: mixed approvers
tools:
  ship: payment
  pay: payment
ask:
  - id: T-AGENT
    tool: ship
    pattern: '^'
    reason: shipping
    approval:
      agent:
        mode: enforce
        allow:
          fields:
            target: {type: string}
  - id: T-PAY
    tool: pay
    pattern: '^'
    reason: paying
""")
        person = CallerIdentity("uid", "990001", True)
        agent = CallerIdentity("token", "reviewer", True)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "claude-code"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            # (a) self-answered hold, consumed
            d0 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "h-self",
                                "tool": "pay", "args": {"cents": 1}, "args_source": "parsed"})
            aid0 = rpc("approval_request", {**run, "tool_call_id": "h-self"})["approval_id"]
            rpc("approval_decide", {"approval_id": aid0, "decision": "approve"})
            self.assertTrue(rpc("approval_consume", {**run, "tool_call_id": "h-self", "tool": "pay",
                                                     "args_source": "raw", "args": '{"cents":1}',
                                                     "approval_id_hint": aid0})["ok"])
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "h-self", "status": "ok",
                             "decision_id": d0["decision_id"],
                             "args_digest": canon.event_hash({"tool": "pay", "args": {"cents": 1}})})
            # (b) agent-approved hold, consumed
            d1 = rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "h-agent",
                                "tool": "ship", "args": {"target": "staging"}, "args_source": "parsed"})
            aid1 = rpc("approval_request", {**run, "tool_call_id": "h-agent"})["approval_id"]
            signer.call(agent, "approval_decide", {"request_id": "ag-1", "approval_id": aid1, "decision": "approve"})
            self.assertTrue(rpc("approval_consume", {**run, "tool_call_id": "h-agent", "tool": "ship",
                                                     "args_source": "raw", "args": '{"target":"staging"}',
                                                     "approval_id_hint": aid1})["ok"])
            rpc("complete", {**run, "stream": "hook", "client_seq": 3, "tool_call_id": "h-agent", "status": "ok",
                             "decision_id": d1["decision_id"],
                             "args_digest": canon.event_hash({"tool": "ship", "args": {"target": "staging"}})})
            # (c) person-approved hold left unused until it expires
            rpc("decide", {**run, "stream": "hook", "client_seq": 4, "tool_call_id": "h-exp",
                           "tool": "pay", "args": {"cents": 2}, "args_source": "parsed"})
            aid2 = rpc("approval_request", {**run, "tool_call_id": "h-exp"})["approval_id"]
            signer.call(person, "approval_decide", {"request_id": "per-1", "approval_id": aid2, "decision": "approve"})
            rpc("close_run", run)

        _write_store(d, setup, policy=pol_path,
                     approvals={"self_approval": "allow", "approvers": ["uid:990001"],
                                "persons": {"uid:990001": "alice"}, "agents": ["token:reviewer"], "person_wait_s": 0},
                     authorize={"token:reviewer": sorted(svc.AGENT_METHODS)})
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        o = rep["holds"]["oversight"]
        self.assertEqual((o["approved"], o["rejected"], o["self_answered"], o["agent_answered"], o["by_agent"]),
                         (1, 0, {"approved": 1, "rejected": 0}, {"approved": 1, "rejected": 0}, 1))
        self.assertEqual(rep["holds"]["outcomes"], {"approved · ran": 2, "expired": 1})
        expected = ("claude-code ran 1 run and 3 calls over 7 days. It was asked 3 times, and you answered 1; "
                    "the run's own user approved 1 and an agent approver approved 1; 2 ran and 1 did not run. "
                    "Tracekit denied no other calls. The record of every run checks out.")
        self.assertIn(expected, weekly.text(rep).splitlines())
        shared = weekly.share(rep)
        self.assertEqual(shared.splitlines()[1], expected)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{shared}\n```\n"), [])

    def test_store_with_gaps_mentions_gaps_in_opening_sentences(self):
        d = tmpdir(self)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            d_c1 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "c1",
                                  "tool": "Read", "args": {"file_path": "a.py"}, "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "c1", "status": "ok",
                             "decision_id": d_c1["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "a.py"}})})
            rpc("tailer_lost", {**run, "reason": "rotated", "offset": 1})
            rpc("close_run", run)

        _write_store(d, setup)
        expected = ("codex ran 1 run and 1 call over 7 days. No calls needed approval. "
                    "Tracekit stopped no calls. The record of every run checks out, with 1 gap noted "
                    "(something may be missing).")
        for extra in ([], ["--share"]):
            with self.subTest(share=bool(extra)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    code = cli.main(["report", "--data-dir", d, "--since", "7d", *extra])
                self.assertEqual(code, 0)
                self.assertIn(expected, out.getvalue().splitlines())
                if extra:
                    self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{out.getvalue()}```\n"), [])

    def test_share_uses_only_share_counts_and_redacts_custom_agent_and_sensitive_data(self):
        d = tmpdir(self)
        mark = "SENSITIVE_MARK"
        custom_agent = f"acme-internal-bot /srv/{mark}/run https://secret.example"
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write(POLICY.replace("LEAKMARK", mark))

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": custom_agent}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            rpc("observe", {**run, "stream": "hook", "client_seq": 0,
                            "value": f"{mark}-prompt /etc/passwd", "source": "user", "trust": "trusted"})
            rpc("decide", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "c1",
                           "tool": "rm", "args": {"path": f"/srv/{mark}/db"}, "args_source": "parsed"})
            rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "c2",
                           "tool": "pay", "args": {"cents": 5, "note": f"{mark}-memo"}, "args_source": "parsed"})
            aid = rpc("approval_request", {**run, "tool_call_id": "c2"})["approval_id"]
            rpc("approval_decide", {"approval_id": aid, "decision": "approve"})
            rpc("close_run", run)

        _write_store(d, setup, policy=pol_path)
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        o = rep["holds"]["oversight"]
        stripped = {**rep, "holds": {"total": rep["holds"]["total"], "outcomes": rep["holds"]["outcomes"],
                                     "retries": rep["holds"]["retries"],
                                     "oversight": {"approved": o["approved"], "rejected": o["rejected"],
                                                   "self_answered": o["self_answered"],
                                                   "agent_answered": o["agent_answered"], "by_agent": o["by_agent"]}}}
        shared = weekly.share(rep)
        self.assertEqual(shared, weekly.share(stripped))
        self.assertEqual(shared.splitlines()[1],
                         "Another agent ran 1 run and 2 calls over 7 days. It was asked 1 time, "
                         "and you answered none; the run's own user approved 1; it did not run. "
                         "Tracekit denied 1 call. The record of every run checks out.")
        for forbidden in (mark, "acme", "secret.example", "/srv/", "/etc/passwd", "uid:", "paying money"):
            self.assertNotIn(forbidden, shared)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{shared}\n```\n"), [])

    def test_variants_agents_windows_holds_and_verification_states(self):
        # 1. Single unknown/custom agent (>1 run) vs multiple agents (including `other` first), non-7d window
        rep_other2 = _rep(days=2, runs=[{"verdict": "verified", "state": "final"}] * 2,
                          by_agent={"custom-bot": 2}, calls={"total": 3, "allow": 3})
        self.assertIn("Other agents ran 2 runs and 3 calls over 2 days. No calls needed approval. "
                      "Tracekit stopped no calls. The record of every run checks out.", weekly.share(rep_other2))
        rep_q1 = _rep(days=1, runs=[{"verdict": "verified", "state": "final"}],
                      by_agent={"?": 1}, calls={"total": 1, "allow": 1})
        self.assertIn("Another agent ran 1 run and 1 call over 1 day. No calls needed approval. "
                      "Tracekit stopped no calls. The record of every run checks out.", weekly.text(rep_q1))

        # `other` ordered first alongside another agent must capitalize the opening word
        rep_other_first = _rep(days=7, runs=[{"verdict": "verified", "state": "final"}] * 4,
                               by_agent={"custom-bot": 3, "claude-code": 1}, calls={"total": 5, "allow": 5})
        shared_of = weekly.share(rep_other_first)
        self.assertEqual(shared_of.splitlines()[1],
                         "Other agents and claude-code ran 4 runs and 5 calls over 7 days. No calls needed approval. "
                         "Tracekit stopped no calls. The record of every run checks out.")
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{shared_of}\n```\n"), [])

        rep_another_first = _rep(days=7, runs=[{"verdict": "verified", "state": "final"}] * 2,
                                 by_agent={"custom-bot": 1, "tracekit-why": 1}, calls={"total": 2, "allow": 2})
        shared_af = weekly.share(rep_another_first)
        self.assertEqual(shared_af.splitlines()[1],
                         "Another agent and tracekit-why ran 2 runs and 2 calls over 7 days. No calls needed approval. "
                         "Tracekit stopped no calls. The record of every run checks out.")
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{shared_af}\n```\n"), [])

        rep_other_4 = _rep(days=7, runs=[{"verdict": "verified", "state": "final"}] * 8,
                           by_agent={"custom-bot": 4, "claude-code": 2, "codex": 1, "cursor": 1},
                           calls={"total": 8, "allow": 8})
        shared_o4 = weekly.share(rep_other_4)
        self.assertEqual(shared_o4.splitlines()[1],
                         "Other agents, claude-code and 2 others ran 8 runs and 8 calls over 7 days. "
                         "No calls needed approval. Tracekit stopped no calls. The record of every run checks out.")
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{shared_o4}\n```\n"), [])

        rep_4 = _rep(days=7, runs=[{"verdict": "verified", "state": "final"}] * 5,
                     by_agent={"claude-code": 2, "codex": 1, "cursor": 1, "gemini-cli": 1},
                     calls={"total": 10, "allow": 10})
        self.assertIn("claude-code, codex and 2 others ran 5 runs and 10 calls over 7 days. No calls needed approval. "
                      "Tracekit stopped no calls. The record of every run checks out.", weekly.text(rep_4))

        rep_2_3 = _rep(days=7, runs=[{"verdict": "verified", "state": "final"}] * 3,
                       by_agent={"claude-code": 1, "codex": 1, "custom-x": 1},
                       calls={"total": 6, "allow": 4, "ask": 2},
                       holds={"total": 2, "outcomes": {"expired": 2}})
        self.assertIn("claude-code, codex and another agent ran 3 runs and 6 calls over 7 days. "
                      "They were asked 2 times, and you answered none; none ran. Tracekit denied no other calls. "
                      "The record of every run checks out.", weekly.share(rep_2_3))

        # 2. Only oversight approved + rejected (neither self_answered nor agent_answered) count as 'you answered'
        rep_holds = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"claude-code": 1},
                         calls={"total": 20, "allow": 8, "ask": 11, "deny": 1},
                         holds={"total": 11, "outcomes": {"expired": 5, "approved · ran": 6},
                                "oversight": {"total": 11, "span_s": 100, "per_day": None, "approved": 2, "rejected": 1,
                                              "self_answered": {"approved": 1, "rejected": 0},
                                              "agent_answered": {"approved": 2, "rejected": 0}, "by_agent": 2,
                                              "unanswered": 5, "median_s": 5, "p90_s": 8, "fast_approvals": 0}})
        expected_holds = ("claude-code ran 1 run and 20 calls over 7 days. It was asked 11 times, and you answered 3; "
                          "the run's own user approved 1 and an agent approver approved 2; 6 ran and 5 did not run. "
                          "Tracekit denied 1 call. The record of every run checks out.")
        self.assertIn(expected_holds, weekly.text(rep_holds))
        self.assertIn(expected_holds, weekly.share(rep_holds))

        rep_no_human = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"claude-code": 1},
                            calls={"total": 3, "allow": 1, "ask": 2},
                            holds={"total": 2, "outcomes": {"approved · ran": 2},
                                   "oversight": {"total": 2, "span_s": 10, "per_day": None, "approved": 0, "rejected": 0,
                                                 "self_answered": {"approved": 1, "rejected": 0},
                                                 "agent_answered": {"approved": 1, "rejected": 0}, "by_agent": 1,
                                                 "unanswered": 0, "median_s": None, "p90_s": None, "fast_approvals": 0}})
        expected_nh = ("claude-code ran 1 run and 3 calls over 7 days. It was asked 2 times, and you answered none; "
                       "the run's own user approved 1 and an agent approver approved 1; both ran. "
                       "Tracekit stopped no calls. The record of every run checks out.")
        self.assertIn(expected_nh, weekly.text(rep_no_human))
        self.assertIn(expected_nh, weekly.share(rep_no_human))

        # 3. Verification failures, error ('not checked'), and pending runs lead the opening upfront
        rep_store_fail = _rep(store_verdict="failed", runs=[{"verdict": "failed", "state": None, "agent": "codex",
                                                            "tenant": "default", "run_id": "r1", "detail": "edited"}])
        self.assertIn("The store failed verification against its checkpoint; 1 of 1 run failed verification. "
                      "No verified runs over 7 days.", weekly.text(rep_store_fail))
        self.assertIn("The store failed verification against its checkpoint; 1 of 1 run did not check out. "
                      "No verified runs over 7 days.", weekly.share(rep_store_fail))
        for out in (weekly.text(rep_store_fail), weekly.share(rep_store_fail)):
            self.assertNotIn("checks out", out)

        rep_pending = _rep(runs=[{"verdict": "pending", "state": None, "agent": "codex",
                                  "tenant": "default", "run_id": "r1", "detail": "no checkpoint covers it yet"}])
        self.assertIn("1 of 1 run is pending checkpoint. No verified runs over 7 days.", weekly.text(rep_pending))
        self.assertIn("1 of 1 run did not check out. No verified runs over 7 days.", weekly.share(rep_pending))

        rep_error = _rep(runs=[{"verdict": "error", "state": None, "agent": "codex",
                                "tenant": "default", "run_id": "r1", "detail": "not checked: OSError: boom"}])
        self.assertIn("1 of 1 run was not checked. No verified runs over 7 days.", weekly.text(rep_error))
        self.assertIn("1 of 1 run did not check out. No verified runs over 7 days.", weekly.share(rep_error))

        rep_mixed = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "claude-code", "tenant": "default", "run_id": "r1", "detail": "dev"},
                               {"verdict": "failed", "state": None, "agent": "codex", "tenant": "default", "run_id": "r2", "detail": "bad"},
                               {"verdict": "error", "state": None, "agent": "aider", "tenant": "default", "run_id": "r3", "detail": "not checked: OSError: x"},
                               {"verdict": "pending", "state": None, "agent": "cursor", "tenant": "default", "run_id": "r4", "detail": "pending"}],
                         by_agent={"claude-code": 1}, calls={"total": 2, "allow": 2},
                         gaps={"total": 2, "by_kind": {"tailer_lost": 2}, "words": {"tailer_lost": "lost"}})
        self.assertIn("3 of 4 runs did not check out (1 failed verification, 1 not checked, 1 pending checkpoint). "
                      "The one that checks out: claude-code ran 1 run and 2 calls over 7 days. No calls needed approval. "
                      "Tracekit stopped no calls. 2 gaps noted (something may be missing).", weekly.text(rep_mixed))
        self.assertIn("3 of 4 runs did not check out. The one that checks out: claude-code ran 1 run and 2 calls "
                      "over 7 days. No calls needed approval. Tracekit stopped no calls. 2 gaps noted "
                      "(something may be missing).", weekly.share(rep_mixed))

    def test_held_calls_without_running_are_stated_and_not_described_as_stopped_no_calls(self):
        """Held calls that expired, were rejected or ended unconsumed never read like 'stopped no calls'."""
        d = tmpdir(self)
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write(POLICY)
        person = CallerIdentity("uid", "990001", True)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            for i, dec in enumerate(("reject", None, None)):
                rpc("decide", {**run, "stream": "hook", "client_seq": i, "tool_call_id": f"h{i}",
                               "tool": "pay", "args": {"cents": i + 1}, "args_source": "parsed"})
                aid = rpc("approval_request", {**run, "tool_call_id": f"h{i}"})["approval_id"]
                if dec:
                    signer.call(person, "approval_decide", {"request_id": f"p-{i}", "approval_id": aid, "decision": dec})
            rpc("close_run", run)

        _write_store(d, setup, policy=pol_path,
                     approvals={"approvers": ["uid:990001"], "persons": {"uid:990001": "alice"}})
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        expected = ("codex ran 1 run and 3 calls over 7 days. It was asked 3 times, and you answered 1; none ran. "
                    "Tracekit denied no other calls. The record of every run checks out.")
        for out in (weekly.text(rep), weekly.share(rep)):
            self.assertIn(expected, out.splitlines())
            self.assertNotIn("stopped no calls", out)
            self.assertNotIn("denied no calls", out)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(rep)}\n```\n"), [])

        # Separate ran_anyway from normal ran, handle app's word as ran, and cover every view outcome label
        for outcomes, part, stopped_tail in (
            ({view.OUTCOMES["approval.abandoned"]: 1}, "and you answered none; it did not run.", "Tracekit denied no other calls."),
            ({view.ANSWERS["reject"]: 1, view.OUTCOMES["approval.expired"]: 1, view.OUTCOMES["approval.revoked"]: 1,
              view.OUTCOMES["approval.refused"]: 1}, "and you answered none; none ran.", "Tracekit denied no other calls."),
            ({view.OUTCOMES["approval.consumed"]: 2, f"{view.ANSWERS['reject']} · ran anyway": 1},
             "and you answered none; 2 ran and 1 ran anyway after it was rejected.", "Tracekit stopped no calls."),
            ({f"{view.ANSWERS['reject']} · ran anyway": 1, view.OUTCOMES["approval.expired"]: 2},
             "and you answered none; 1 ran anyway after it was rejected and 2 did not run.", "Tracekit denied no other calls."),
            ({view.OPEN: 2}, "and you answered none; 2 still waiting.", "Tracekit denied no other calls."),
            ({view.OUTCOMES["approval.consumed"]: 3}, "and you answered none; all 3 ran.", "Tracekit stopped no calls."),
        ):
            n = sum(outcomes.values())
            r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"codex": 1},
                     calls={"total": n, "ask": n},
                     holds={"total": n, "outcomes": outcomes})
            want = (f"codex ran 1 run and {n} call{'s' * (n != 1)} over 7 days. "
                    f"It was asked {n} time{'s' * (n != 1)}, {part} "
                    f"{stopped_tail} The record of every run checks out.")
            self.assertIn(want, weekly.text(r))
            sh = weekly.share(r)
            self.assertEqual(sh.splitlines()[1], want)
            self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh}\n```\n"), [])

        # Every single outcome constant in view + app's word + * ran anyway is explicitly categorized and passes _opening/share
        all_view_labels = {*view.OUTCOMES.values(), *view.ANSWERS.values(), view.OPEN, "not answered"}
        self.assertTrue(all_view_labels <= set(weekly._HOLD_KINDS), all_view_labels - set(weekly._HOLD_KINDS))
        anyway_bases = all_view_labels - {view.OPEN, view.OUTCOMES["approval.consumed"], view.ANSWERS["approve"]}
        self.assertTrue(anyway_bases <= set(weekly._ANYWAY_WHY), anyway_bases - set(weekly._ANYWAY_WHY))

        ran_labels = {view.OUTCOMES["approval.consumed"],
                      *(f"allowed by you in {a} (the app's word)" for a in (*view.APPS.values(), "the app"))}
        wait_labels = {view.OPEN, view.ANSWERS["approve"]}
        not_run_labels = all_view_labels - ran_labels - wait_labels
        for label in sorted(ran_labels):
            with self.subTest(ran_label=label):
                r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"codex": 1},
                         calls={"total": 1, "ask": 1}, holds={"total": 1, "outcomes": {label: 1}})
                line = weekly._opening(r, r["by_agent"])
                self.assertIn("; it ran. Tracekit stopped no calls.", line)
                self.assertNotIn("did not run", line)
                self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(r)}\n```\n"), [])
        for label in sorted(wait_labels):
            with self.subTest(wait_label=label):
                r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"codex": 1},
                         calls={"total": 1, "ask": 1}, holds={"total": 1, "outcomes": {label: 1}})
                line = weekly._opening(r, r["by_agent"])
                self.assertIn("; still waiting. Tracekit denied no other calls.", line)
                self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(r)}\n```\n"), [])
        for label in sorted(not_run_labels):
            with self.subTest(not_run_label=label):
                r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"codex": 1},
                         calls={"total": 1, "ask": 1}, holds={"total": 1, "outcomes": {label: 1}})
                line = weekly._opening(r, r["by_agent"])
                self.assertIn("; it did not run. Tracekit denied no other calls.", line)
                self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(r)}\n```\n"), [])
        for base in sorted(anyway_bases):
            with self.subTest(anyway_base=base):
                label = f"{base} · ran anyway"
                r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"codex": 1},
                         calls={"total": 1, "ask": 1}, holds={"total": 1, "outcomes": {label: 1}})
                line = weekly._opening(r, r["by_agent"])
                self.assertIn(f"; it ran anyway {weekly._ANYWAY_WHY[base][0]}. Tracekit stopped no calls.", line)
                self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(r)}\n```\n"), [])

    def test_agent_and_self_answers_are_named_and_only_claim_ran_when_outcomes_ran(self):
        """Agent approver (approved vs rejected) and self-answered counts appear explicitly without falsely claiming holds ran."""
        d = tmpdir(self)
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write("""description: agent approve and reject
tools:
  ship: payment
ask:
  - id: T-AGENT
    tool: ship
    pattern: '^'
    reason: shipping
    approval:
      agent:
        mode: enforce
        allow:
          fields:
            target: {type: string}
""")
        agent = CallerIdentity("token", "reviewer", True)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "claude-code"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            d0 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "a0",
                                "tool": "ship", "args": {"target": "staging"}, "args_source": "parsed"})
            aid0 = rpc("approval_request", {**run, "tool_call_id": "a0"})["approval_id"]
            signer.call(agent, "approval_decide", {"request_id": "ag-0", "approval_id": aid0, "decision": "approve"})
            self.assertTrue(rpc("approval_consume", {**run, "tool_call_id": "a0", "tool": "ship",
                                                     "args_source": "raw", "args": '{"target":"staging"}',
                                                     "approval_id_hint": aid0})["ok"])
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "a0", "status": "ok",
                             "decision_id": d0["decision_id"],
                             "args_digest": canon.event_hash({"tool": "ship", "args": {"target": "staging"}})})
            rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "a1",
                           "tool": "ship", "args": {"target": "prod"}, "args_source": "parsed"})
            aid1 = rpc("approval_request", {**run, "tool_call_id": "a1"})["approval_id"]
            signer.call(agent, "approval_decide", {"request_id": "ag-1", "approval_id": aid1, "decision": "reject"})
            rpc("close_run", run)

        _write_store(d, setup, policy=pol_path,
                     approvals={"self_approval": "allow", "approvers": ["uid:990001"],
                                "persons": {"uid:990001": "alice"}, "agents": ["token:reviewer"], "person_wait_s": 0},
                     authorize={"token:reviewer": sorted(svc.AGENT_METHODS)})
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        self.assertEqual(rep["holds"]["oversight"]["agent_answered"], {"approved": 1, "rejected": 1})
        self.assertEqual(rep["holds"]["oversight"]["by_agent"], 2)
        want_real = ("claude-code ran 1 run and 2 calls over 7 days. It was asked 2 times, and you answered none; "
                     "an agent approver approved 1 and rejected 1; 1 ran and 1 did not run. "
                     "Tracekit denied no other calls. The record of every run checks out.")
        text_real = weekly.text(rep)
        self.assertIn(want_real, text_real.splitlines())
        self.assertIn("  answered by an agent approver (model output, not a person's check): approved 1, rejected 1",
                      text_real.splitlines())
        share_real = weekly.share(rep)
        self.assertEqual(share_real.splitlines()[1], want_real)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{share_real}\n```\n"), [])

        cases = (
            ({"expired": 2}, {"approved": 0, "rejected": 0, "self_answered": {"approved": 0, "rejected": 0},
                              "agent_answered": {"approved": 2, "rejected": 0}, "by_agent": 2},
             "and you answered none; an agent approver approved 2; none ran.", "Tracekit denied no other calls."),
            ({"approved · ran": 2}, {"approved": 0, "rejected": 0, "self_answered": {"approved": 0, "rejected": 0},
                                     "agent_answered": {"approved": 2, "rejected": 0}, "by_agent": 2},
             "and you answered none; an agent approver approved 2; both ran.", "Tracekit stopped no calls."),
            ({"rejected": 2}, {"approved": 0, "rejected": 0, "self_answered": {"approved": 0, "rejected": 0},
                               "agent_answered": {"approved": 0, "rejected": 2}, "by_agent": 2},
             "and you answered none; an agent approver rejected 2; none ran.", "Tracekit denied no other calls."),
            ({"approved · ran": 1, "rejected": 1}, {"approved": 0, "rejected": 0, "self_answered": {"approved": 1, "rejected": 1},
                                                    "agent_answered": {"approved": 0, "rejected": 0}, "by_agent": 0},
             "and you answered none; the run's own user approved 1 and rejected 1; 1 ran and 1 did not run.", "Tracekit denied no other calls."),
            ({"approved · ran": 1, "rejected": 2}, {"approved": 0, "rejected": 0, "self_answered": {"approved": 1, "rejected": 0},
                                                    "agent_answered": {"approved": 1, "rejected": 1}, "by_agent": 2},
             "and you answered none; the run's own user approved 1 and an agent approver approved 1 and rejected 1; "
             "1 ran and 2 did not run.", "Tracekit denied no other calls."),
        )
        for outcomes, ov, clause, stopped_tail in cases:
            total = sum(outcomes.values())
            r = _rep(runs=[{"verdict": "verified", "state": "final"}], by_agent={"claude-code": 1},
                     calls={"total": total, "ask": total},
                     holds={"total": total, "outcomes": outcomes, "oversight": ov})
            want = f"claude-code ran 1 run and {total} calls over 7 days. It was asked {total} times, {clause} {stopped_tail} The record of every run checks out."
            self.assertIn(want, weekly.text(r))
            sh = weekly.share(r)
            self.assertEqual(sh.splitlines()[1], want)
            self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh}\n```\n"), [])

    def test_records_newer_than_checkpoint_lead_the_opening(self):
        """When uncheckpointed records exist (`store['newer'] > 0`), lead with that count upfront and avoid calm 'checks out' claims."""
        d = tmpdir(self)
        note_path = os.path.join(d, "store", "checkpoint.note")

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "aider"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            d0 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "y1",
                                "tool": "Read", "args": {"file_path": "a.py"}, "args_source": "parsed"})
            signer.checkpoint()
            with open(note_path, "rb") as f:
                self._old_note = f.read()
            self._cut = time.time() - 0.001
            time.sleep(0.02)
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "y1", "status": "ok",
                             "decision_id": d0["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "a.py"}})})
            rpc("close_run", run)

        self._old_note = None
        _write_store(d, setup)
        with open(note_path, "wb") as f:
            f.write(self._old_note)
        rep_since = weekly.build({"data_dir": d}, self._cut + 0.005, time.time() + 60)
        self.assertGreater(rep_since["store"]["newer"], 1)
        self.assertEqual(rep_since["runs"], [])
        want_quiet_newer = (f"{rep_since['store']['newer']} records are newer than the last checkpoint and not counted yet. "
                            "No runs were recorded over 1 minute.")
        for out in (weekly.text(rep_since), weekly.share(rep_since)):
            self.assertIn(want_quiet_newer, out)
            self.assertNotIn("checks out", out)
        # Re-check 7-day window where checkpoint-covered run DOES appear alongside uncheckpointed trailing records
        rep_with_run = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        want_t = (f"{rep_with_run['store']['newer']} records are newer than the last checkpoint and not counted yet. "
                  "aider ran 1 run and 1 call over 7 days. No calls needed approval. Tracekit stopped no calls. "
                  "1 run is still going.")
        want_s = (f"{rep_with_run['store']['newer']} records are newer than the last checkpoint and not counted yet. "
                  "Another agent ran 1 run and 1 call over 7 days. No calls needed approval. Tracekit stopped no calls. "
                  "1 run is still going.")
        self.assertIn(want_t, weekly.text(rep_with_run).splitlines())
        sh_run = weekly.share(rep_with_run)
        self.assertEqual(sh_run.splitlines()[1], want_s)
        self.assertNotIn("checks out", sh_run)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh_run}\n```\n"), [])

        # Singular 1 record newer
        rep1 = _rep(store_newer=1, runs=[{"verdict": "verified", "state": "final", "agent": "codex"}],
                    by_agent={"codex": 1}, calls={"total": 1, "allow": 1})
        want1 = "1 record is newer than the last checkpoint and not counted yet. codex ran 1 run and 1 call over 7 days. No calls needed approval. Tracekit stopped no calls."
        self.assertIn(want1, weekly.text(rep1))
        self.assertEqual(weekly.share(rep1).splitlines()[1], want1)
        self.assertNotIn("checks out", weekly.share(rep1))
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(rep1)}\n```\n"), [])

    def test_outages_failed_lead_the_opening(self):
        """Signer outage windows that failed integrity check are led upfront in text() and share()."""
        from tracekit import spool
        from tracekit.core import now_ts
        d = tmpdir(self)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "claude-code"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            k0 = bytes.fromhex(reg["spool_key"])
            k2 = spool.step(spool.step(k0))
            line0 = {"i": 0, "ts": now_ts(), "event": "pre", "tool_call_id": "s0",
                     "tool": "Bash", "args": {"command": "ls"}, "decision": "allowed"}
            line0["mac"] = spool.mac(k0, line0)
            seal = {"n": 2, "dropped": 0, "mac": spool.seal(k2, 2, 0), "last": True}
            rpc("spool", {**run, "stream": "outage", "client_seq": 2, "spooled_under": reg["run_id"],
                          "lines": [line0], "seal": seal})
            rpc("close_run", run)

        _write_store(d, setup)
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        self.assertEqual(rep["outages"], {"windows": 1, "events": 1, "failed": 1})
        t_out = weekly.text(rep)
        s_out = weekly.share(rep)
        for out in (t_out, s_out):
            self.assertIn("1 signer outage account failed its integrity check. claude-code ran 1 run and ", out)
            self.assertNotIn("The record of every run checks out", out)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{s_out}\n```\n"), [])

        rep_pl = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "codex"}],
                      by_agent={"codex": 1}, calls={"total": 2, "allow": 2},
                      outages={"windows": 2, "events": 5, "failed": 2})
        want_pl = "2 signer outage accounts failed their integrity check. codex ran 1 run and 2 calls over 7 days. No calls needed approval. Tracekit stopped no calls."
        self.assertIn(want_pl, weekly.text(rep_pl))
        sh_pl = weekly.share(rep_pl)
        self.assertEqual(sh_pl.splitlines()[1], want_pl)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh_pl}\n```\n"), [])

    def test_unverified_and_failed_runs_lead_the_opening_upfront(self):
        """Unverified or failed runs appear in sentence 1 before summarizing runs that checked out."""
        d = tmpdir(self)

        def setup(signer, rpc):
            for agent in ("claude-code", "codex"):
                reg = rpc("register_run", {"agent": {"name": agent}})
                run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
                d0 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "c1",
                                    "tool": "Read", "args": {"file_path": "a.py"}, "args_source": "parsed"})
                rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "c1", "status": "ok",
                                 "decision_id": d0["decision_id"],
                                 "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "a.py"}})})
                rpc("close_run", run)

        _write_store(d, setup)
        rec_path = os.path.join(d, "store", "records.jsonl")
        with open(rec_path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        # tamper only claude-code's run (re-hashing breaks checkpoint inclusion for its run_id)
        for i, line in enumerate(lines):
            rec = json.loads(line)
            if rec["event"].get("data", {}).get("agent", {}).get("name") == "claude-code":
                rec["event"]["data"]["agent"]["name"] = "tampered-agent"
                lines[i] = json.dumps(rec, separators=(",", ":"))
                break
        with open(rec_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        t_line = next(line for line in weekly.text(rep).splitlines() if "did not check out" in line or "failed verification" in line)
        s_line = weekly.share(rep).splitlines()[1]
        self.assertTrue(t_line.startswith(("The store failed verification", "1 of 2 runs failed verification")), t_line)
        self.assertIn("The one that checks out: codex ran 1 run and 1 call over 7 days.", t_line)
        self.assertTrue(s_line.startswith(("The store failed verification", "1 of 2 runs did not check out")), s_line)
        self.assertIn("The one that checks out: codex ran 1 run and 1 call over 7 days.", s_line)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(rep)}\n```\n"), [])

        # Two verified runs + one failed, plus verified custom agent ('another agent' stays lowercase after ': ')
        rep2 = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "custom-bot"},
                          {"verdict": "failed", "state": None, "agent": "codex"}],
                    by_agent={"custom-bot": 1}, calls={"total": 2, "allow": 2})
        self.assertIn("1 of 2 runs failed verification. The one that checks out: custom-bot ran 1 run and 2 calls over 7 days.",
                      weekly.text(rep2))
        s2 = weekly.share(rep2)
        self.assertEqual(s2.splitlines()[1],
                         "1 of 2 runs did not check out. The one that checks out: another agent ran 1 run and 2 calls "
                         "over 7 days. No calls needed approval. Tracekit stopped no calls.")
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{s2}\n```\n"), [])

        rep3 = _rep(runs=[{"verdict": "verified", "state": "final", "agent": "claude-code"},
                          {"verdict": "verified", "state": "final", "agent": "codex"},
                          {"verdict": "failed", "state": None, "agent": "cursor"}],
                    by_agent={"claude-code": 1, "codex": 1}, calls={"total": 4, "allow": 4})
        self.assertIn("1 of 3 runs failed verification. The 2 that check out: claude-code and codex ran 2 runs and 4 calls over 7 days.",
                      weekly.text(rep3))
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{weekly.share(rep3)}\n```\n"), [])

    def test_in_progress_verified_runs_state_not_final_are_mentioned(self):
        """Verified runs whose state is not final (open/closing), including runs with holds, say still going."""
        d = tmpdir(self)
        pol_path = os.path.join(d, "policy.yaml")
        with open(pol_path, "w", encoding="utf-8") as f:
            f.write(POLICY)

        def setup(signer, rpc):
            reg = rpc("register_run", {"agent": {"name": "codex"}})
            run = {"run_id": reg["run_id"], "run_token": reg["run_token"]}
            d0 = rpc("decide", {**run, "stream": "hook", "client_seq": 0, "tool_call_id": "c1",
                                "tool": "Read", "args": {"file_path": "a.py"}, "args_source": "parsed"})
            rpc("complete", {**run, "stream": "hook", "client_seq": 1, "tool_call_id": "c1", "status": "ok",
                             "decision_id": d0["decision_id"],
                             "args_digest": canon.event_hash({"tool": "Read", "args": {"file_path": "a.py"}})})
            rpc("decide", {**run, "stream": "hook", "client_seq": 2, "tool_call_id": "h1",
                           "tool": "pay", "args": {"cents": 5}, "args_source": "parsed"})
            rpc("approval_request", {**run, "tool_call_id": "h1"})

        _write_store(d, setup, policy=pol_path, grace_s=3600)
        rep = weekly.build({"data_dir": d}, time.time() - 7 * 86400, time.time() + 60)
        want = ("codex ran 1 run and 2 calls over 7 days. It was asked 1 time, and you answered none; still waiting. "
                "Tracekit denied no other calls. The record of every run checks out. 1 run is still going.")
        self.assertIn(want, weekly.text(rep).splitlines())
        sh = weekly.share(rep)
        self.assertEqual(sh.splitlines()[1], want)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh}\n```\n"), [])

        rep_pl = _rep(runs=[{"verdict": "verified", "state": "open", "agent": "claude-code"},
                            {"verdict": "verified", "state": "closing", "agent": "codex"}],
                      by_agent={"claude-code": 1, "codex": 1}, calls={"total": 3, "allow": 3})
        want_pl = ("claude-code and codex ran 2 runs and 3 calls over 7 days. No calls needed approval. "
                   "Tracekit stopped no calls. The record of every run checks out. 2 runs are still going.")
        self.assertIn(want_pl, weekly.text(rep_pl))
        sh_pl = weekly.share(rep_pl)
        self.assertEqual(sh_pl.splitlines()[1], want_pl)
        self.assertEqual(report_problems(f"# Tracekit field report\n\n## Counts\n\n```text\n{sh_pl}\n```\n"), [])


if __name__ == "__main__":
    unittest.main()
