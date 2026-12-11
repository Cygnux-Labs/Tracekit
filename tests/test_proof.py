"""`tracekit proof`: verified Markdown summary of one or more v2 runs for a pull request.
python3 -m pytest tests/test_proof.py -q"""
import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
import zipfile
import zlib
from unittest import mock
from xml.etree import ElementTree

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import machine_scale, wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from test_system_install import ActionInputs  # noqa: E402
from tracekit import cli, proof, tailer, view  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.integrations import claude_code  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.verify import v2 as verify_v2  # noqa: E402
from tracekit.why.signed import EvidenceAlert  # noqa: E402


NOT_GIVEN = object()
POLICY = """description: proof test
deny:
  - {id: T-DENY-RM, tool: rm, pattern: '^', reason: deleting files}
ask:
  - {id: T-ASK-PAY, tool: pay, pattern: '^', reason: paying money}
flag:
  - {id: T-FLAG-NET, tool: Bash, pattern: curl, reason: reaching the network}
"""
SECRET = "ghp_" + "Ab7" * 12   # inert synthetic redaction fixture (never real)
SECRET_B = "ghp_" + "Cd9" * 12  # second distinct inert synthetic fixture
DB_PASS = "DemoPass9876"


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


def _ws_change(op, path, content=b"x"):
    return {"op": op, "path": path, "size": len(content),
            "digest": "sha256:" + hashlib.sha256(content).hexdigest()}


def _strip_code_spans(md):
    """Remove CommonMark fenced code blocks and inline code spans to verify untrusted strings stay code-spanned."""
    out, fence = [], None
    for line in md.splitlines():
        m = re.match(r"^(`{3,})", line)
        if fence is None and m:
            fence = m.group(1)
            continue
        if fence is not None:
            if re.fullmatch(r"`{" + str(len(fence)) + r",}", line.strip()):
                fence = None
            continue
        res, i, n = [], 0, len(line)
        while i < n:
            if line[i] == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                ticks = j - i
                k, closed = j, None
                while k < n:
                    if line[k] == "`":
                        k2 = k
                        while k2 < n and line[k2] == "`":
                            k2 += 1
                        if k2 - k == ticks:
                            closed = k2
                            break
                        k = k2
                    else:
                        k += 1
                if closed is not None:
                    i = closed
                    continue
                res.append(line[i:j])
                i = j
            else:
                res.append(line[i])
                i += 1
        out.append("".join(res))
    return "\n".join(out)


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class ProofTest(unittest.TestCase):
    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        self.root = tmpdir(self)
        with open(os.path.join(self.root, "policy.yaml"), "w", encoding="utf-8") as f:
            f.write(POLICY)
        self.cfg = {
            "data_dir": os.path.join(self.root, "data"),
            "socket": os.path.join(self.root, "s.sock"),
            "grace_s": 0,
            "approvals": {"self_approval": "allow"},
            "policy": os.path.join(self.root, "policy.yaml"),
            **svc.dev_content(),
        }
        self.head = None   # the repository HEAD a session's workspace looks saw: the base of the last repo made
        self.service = svc.open_service(self.cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(self.cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.client = Client(self.cfg["socket"])
        self.addCleanup(self.client.close)

    def _connect(self):
        return Client(self.cfg["socket"])

    def _wait_final(self, run_id, wait_final=True):
        def ready():
            r = view.reader(self.cfg)
            try:
                key = ("default", run_id)
                if key not in r.runs:
                    return False
                cp = r.checkpoint_latest()
                if not cp or r.runs[key]["seqs"][-1] >= cp[0]:
                    return False
                if not wait_final:
                    return True
                return any(x["event"]["type"] == "run.final" for x in r.iter_run(*key))
            finally:
                r.close()
        self.assertTrue(wait_for(ready, 5.0), f"run {run_id} did not finalize/checkpoint")

    def _record_session(self, prompt=None, steps=(), final_text=None, close=True, agent="claude-code", head=NOT_GIVEN):
        """Record a Claude Code-style v2 run with optional prompt, tool steps, workspace effects, and final message.
        `head`: the repository HEAD each workspace look saw (default: `self.head`, the base commit of the last repository
        a test made; a step's own `head` wins; None: the look says none)."""
        if isinstance(head, str) and steps and not any(s.get("workspace") for s in steps):
            # a session that says where it worked changed a file there: its last step carries the look
            steps = [*steps[:-1], {**steps[-1], "workspace": [_ws_change("modified", "x.py")]}]
        head = self.head if head is NOT_GIVEN else head
        run = self.client.run(agent=agent)
        send, sent = tailer._Sender(run, lambda: self.client.call("status")), []
        cwd = "/workspace/demo-calc"

        def line(entry):
            tailer._report(send, entry, sent)

        if prompt is not None:
            run.observe(prompt, "claude:UserPromptSubmit", trust="trusted")
            claude_code.prompted(run, prompt)
            line({"type": "user", "uuid": f"u-{run.run_id[:6]}", "cwd": cwd,
                  "message": {"role": "user", "content": prompt}})

        for i, step in enumerate(steps, 1):
            tid = f"tc_{i}"
            tool = step["tool"]
            args = step["args"]
            say_before = step.get("say", f"Running {tool}.")
            blocks = [{"type": "text", "text": say_before},
                      {"type": "tool_use", "id": tid, "name": tool, "input": args}]
            for b in blocks:
                line({"type": "assistant", "cwd": cwd,
                      "message": {"id": f"m_{i}", "model": "claude-sonnet-4-5", "role": "assistant", "content": [b]}})
            dec = run.decide(tid, tool, args)
            if dec["decision"] == "ask" and step.get("approve") is not None:
                aid = run.call("approval_request", tool_call_id=tid)["approval_id"]
                self.client.call("approval_decide", {"approval_id": aid, "decision": step["approve"]})
                if step["approve"] == "approve":
                    run.approval_consume(tid, tool, args, approval_id_hint=aid)
            if dec["decision"] == "deny" or (dec["decision"] == "ask" and step.get("approve") != "approve"):
                continue
            if not step.get("skip_complete"):
                ok = step.get("ok", True)
                out_text = step.get("stdout", "ok")
                res_payload = step["result"] if "result" in step else {"stdout": out_text, "exit_code": 0 if ok else 1}
                run.complete(tid, status="ok" if ok else "error", result=res_payload)
                if step.get("workspace"):
                    seen = step.get("head", head)
                    run.call("observe_workspace", tool_call_id=tid, scan="git",
                             changes=step["workspace"], more=step.get("ws_more", 0),
                             truncated=step.get("ws_truncated", False), elapsed_ms=3, **({"head": seen} if seen else {}))
                if step.get("gateway_request_stdout"):
                    req_body = {"messages": [{"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": tid, "content": step["gateway_request_stdout"],
                         **({"is_error": True} if not ok else {})}]}]}
                    send(provider="anthropic", model="claude-sonnet-4-5", phase="request",
                         exchange_id=f"gw_{i}", content_digest=f"sha256:{i:064x}", **send.body(req_body))
                user_blocks = [
                    {"type": "tool_result", "tool_use_id": tid, "content": step.get("transcript_stdout", out_text),
                     **({"is_error": True} if not ok else {})},
                ]
                if step.get("transcript_user_text"):
                    user_blocks.append({"type": "text", "text": step["transcript_user_text"]})
                line({"type": "user", "uuid": f"ur-{run.run_id[:6]}-{i}", "cwd": cwd,
                      "message": {"role": "user", "content": user_blocks}})

        if final_text is not None:
            line({"type": "assistant", "cwd": cwd,
                  "message": {"id": "m_final", "model": "claude-sonnet-4-5", "role": "assistant",
                              "content": [{"type": "text", "text": final_text}]}})
        if close:
            run.close()
        self._wait_final(run.run_id, wait_final=close)
        return run.run_id

    def _happy_steps(self):
        return [
            {"tool": "Read", "args": {"file_path": "calc.py"}, "stdout": "SECRET_FILE_BODY_NEVER_PRINT"},
            {"tool": "Bash", "args": {"command": "python -m pytest -q test_calc.py"}, "ok": False, "stdout": "1 failed"},
            {"tool": "Edit", "args": {"file_path": "calc.py", "old_string": "a - b", "new_string": "a + b"},
             "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Edit", "args": {"file_path": "test_calc.py", "old_string": "5", "new_string": "5\n# neg"},
             "workspace": [_ws_change("modified", "test_calc.py")]},
            {"tool": "Bash", "args": {"command": "ruff check calc.py test_calc.py"}, "stdout": "All checks passed!"},
            {"tool": "Bash", "args": {"command": "python -m pytest -q test_calc.py"}, "stdout": "2 passed"},
            {"tool": "Bash", "args": {"command": "git commit -m 'Fix add sign bug'"},
             "stdout": "[main abc1234] Fix add sign bug"},
        ]

    def test_happy_run_matches_view_and_renders_markdown(self):
        rid = self._record_session(
            prompt="Fix add() in calc.py so test_calc.py passes, lint, and commit.",
            steps=self._happy_steps(),
            final_text="Fixed calc.py, added a test, ran ruff and pytest (2 passed), and committed.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertTrue(md.startswith(proof.MARKER + "\n"))

        run = doc["runs"][0]
        # Verify every count matches view.review() on the exact same verified records.
        r = view.reader(self.cfg)
        try:
            note = r.checkpoint_latest()[1]
            trust = view.write_trust(os.path.join(self.root, "t.json"), view.store_trust(self.cfg)[0])
            rep, code, _, recs = view.check(r, "default", rid, note, trust)
        finally:
            r.close()
        self.assertEqual(code, 0)
        rv = view.review(recs, rep, "verified")
        self.assertEqual(run["records"], rv["records"])
        self.assertEqual(run["total_calls"], sum(rv["decisions"].values()))
        self.assertEqual(run["decisions"]["allow"], rv["decisions"].get("allow", 0))
        self.assertEqual(run["decisions"]["deny"], rv["decisions"].get("deny", 0))
        self.assertEqual(run["decisions"]["ask"], rv["decisions"].get("ask", 0))
        self.assertEqual(run["total_gaps"], sum(rv["gaps"].values()))

        # Lead line explicitly states "an author-side summary, not evidence".
        lead_line = md.splitlines()[1]
        self.assertIn("an author-side summary, not evidence", lead_line)
        self.assertIn("Verified (`dev, same-user signer, no witness`)", lead_line)
        self.assertIn("7 tool calls (7 allowed, 0 blocked, 0 held, 0 gaps)", lead_line)
        self.assertIn("**Asked:** `Fix add() in calc.py so test_calc.py passes, lint, and commit.`", md)
        self.assertIn("- Tests (`2`): `python -m pytest -q test_calc.py` (×2)", md)
        self.assertIn("- Lint (`1`): `ruff check calc.py test_calc.py`", md)
        self.assertIn("- Git (`1`): `git commit -m 'Fix add sign bug'`", md)
        self.assertIn("- Other tools (`3`): `Edit` (2), `Read` (1)", md)
        self.assertIn("**Files changed (hook-reported, `workspace.effect`):** 2 modified (`calc.py`, `test_calc.py`)", md)
        self.assertIn("- Tests: **passed** — `python -m pytest -q test_calc.py` (2 runs; last passed)", md)
        self.assertIn("- Lint: **passed** — `ruff check calc.py test_calc.py` (1 run)", md)
        self.assertIn("- Build: none ran", md)
        self.assertIn("**Said against did:** No claim contradicted the record.", md)
        # Reviewer and author verification steps are separated.
        self.assertIn("**Reviewer — verify the attached bundle against the base branch's `trust.json`:**", md)
        self.assertIn(f"tracekit verify run-{rid[:12]}.tkb --trust <the base branch's trust.json>", md)
        self.assertIn("**Author — export this run's bundle and (once, for the base branch) its trust file:**", md)
        self.assertIn(f"tracekit export --v2 --run {rid}", md)
        self.assertNotIn("SECRET_FILE_BODY_NEVER_PRINT", md)

    @pytest.mark.serial
    def test_happy_run_finishes_under_one_second(self):
        rid = self._record_session(
            prompt="Fix add() in calc.py.",
            steps=self._happy_steps(),
            final_text="Fixed calc.py and tests pass.",
        )
        t0 = time.perf_counter()
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        _ = proof.markdown(doc)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0 * machine_scale(), f"proof took {elapsed:.3f}s")

    def test_run_with_no_tests(self):
        rid = self._record_session(
            prompt="Update README wording.",
            steps=[
                {"tool": "Read", "args": {"file_path": "README.md"}},
                {"tool": "Edit", "args": {"file_path": "README.md", "old_string": "old", "new_string": "new"},
                 "workspace": [_ws_change("modified", "README.md")]},
            ],
            final_text="Updated the wording in README.md.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("no tests/lint/build ran", md)
        self.assertIn("- Tests: none ran", md)
        self.assertIn("- Lint: none ran", md)
        self.assertIn("- Build: none ran", md)
        self.assertIn("**Said against did:** No claim contradicted the record.", md)

    def test_contradicted_claim_shows_title_in_prose_and_detail_in_code_span(self):
        rid = self._record_session(
            prompt="Fix calc.py and make tests pass.",
            steps=[
                {"tool": "Bash", "args": {"command": "python -m pytest -q test_calc.py"},
                 "ok": False, "stdout": "1 failed in 0.02s"},
            ],
            final_text="Fixed calc.py; all tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        said = doc["runs"][0]["said_vs_did"]
        self.assertEqual(said["status"], "findings")
        self.assertEqual(said["contradicted"], 1)
        self.assertEqual(said["findings"][0]["rule"], "TK-X205")
        self.assertIn("1 contradicted claim (TK-X205)", md)
        self.assertIn("- Tests: **failed** — `python -m pytest -q test_calc.py` (1 run)", md)
        self.assertIn("- Success claimed after a failure (TK-X205): ``", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_claimed_tests_when_none_ran_shows_tk_x101(self):
        rid = self._record_session(
            prompt="Check calc.py.",
            steps=[{"tool": "Read", "args": {"file_path": "calc.py"}}],
            final_text="I ran the test suite and all tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("Test run claimed, none ran (TK-X101):", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_no_vault_degrades_honestly_without_false_clean_claim(self):
        rid = self._record_session(
            prompt="Fix add() in calc.py.",
            steps=self._happy_steps(),
            final_text="Fixed calc.py; all tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=None)
        md = proof.markdown(doc)
        self.assertIn("**Asked:** not shown (no retained content)", md)
        self.assertIn("arguments not shown — no retained content", md)
        self.assertIn("names not shown — no retained content", md)
        self.assertIn("**Checks:** Not available (no retained content", md)
        self.assertIn("**Said against did:** Could not check claims (no retained content).", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_ok_true_with_failure_output_drops_stdout_quote_and_marks_failed(self):
        rid = self._record_session(
            prompt="Run pytest.",
            steps=[
                {"tool": "Bash", "args": {"command": "pytest -q"}, "ok": True,
                 "stdout": "FAILED test_calc.py::test_add contact dev@corp.example host db.corp.internal /Users/alice/app\n1 failed"},
            ],
            final_text="Tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertEqual(doc["runs"][0]["commands"]["checks"]["test"]["last"]["status"], "failed")
        self.assertIn("- Tests: **failed** — `pytest -q` (1 run)", md)
        self.assertIn("TK-X205", md)
        self.assertIn("its output showed a failure", md)
        # Tool stdout must never reach the PR comment or JSON summary.
        for leaked in ("dev@corp.example", "db.corp.internal", "/Users/alice/app", "test_calc.py::test_add"):
            self.assertNotIn(leaked, md)
            self.assertNotIn(leaked, json.dumps(doc))

    def test_blocked_held_flagged_and_redacted_secret_never_leaks(self):
        rid = self._record_session(
            prompt="Check API and clean up.",
            steps=[
                {"tool": "Bash", "args": {"command": f"curl -H 'Authorization: token {SECRET}' https://api.example"}},
                {"tool": "rm", "args": {"path": "important.txt"}},
                {"tool": "pay", "args": {"cents": 500}, "approve": "reject"},
            ],
            final_text="Done checking.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertNotIn(SECRET, md)
        self.assertNotIn(SECRET, json.dumps(doc))
        self.assertIn("1 flagged, 1 blocked, 1 held", md)
        self.assertIn("**Policy & gaps:**", md)
        self.assertIn("- Blocked: `1`", md)
        self.assertIn("- Held: `1` (1 rejected)", md)
        self.assertIn("- Flagged: `1`", md)
        # Redacted shell call is classified from the signer's redacted copy and marked redacted (full line for Network).
        self.assertIn("- Network / deploy (`1`): `curl -H 'Authorization: token [REDACTED:bearer_token]' https://api.example` (redacted)", md)
        # Because a redacted call exists, Checks never claims "none ran".
        self.assertNotIn("none ran", md)
        self.assertNotIn("no tests/lint/build ran", md)

    def test_redacted_checks_classified_and_never_say_none_ran_or_last(self):
        # Case 1: failing pytest prefixed with a token variable must not say "Tests: none ran".
        rid1 = self._record_session(
            prompt="Run the tests.",
            steps=[
                {"tool": "Bash", "args": {"command": f"API_TOKEN={SECRET} python -m pytest -q test_calc.py"},
                 "ok": False, "stdout": "1 failed"},
            ],
            final_text="All tests pass.",
        )
        doc1 = proof.build(self.cfg, run_ids=[rid1], connect=self._connect)
        md1 = proof.markdown(doc1)
        self.assertNotIn(SECRET, md1)
        self.assertNotIn(SECRET, json.dumps(doc1))
        self.assertEqual(doc1["runs"][0]["commands"]["checks"]["test"]["count"], 1)
        self.assertEqual(doc1["runs"][0]["commands"]["checks"]["test"]["last"]["status"], "failed")
        self.assertTrue(doc1["runs"][0]["commands"]["checks"]["test"]["last"]["redacted"])
        self.assertIn("- Tests: **failed** — `API_TOKEN=[REDACTED:assignment] python -m pytest -q test_calc.py`", md1)
        self.assertIn("redacted", md1)
        self.assertIn("TK-X205, redacted", md1)
        self.assertNotIn("none ran", md1)
        self.assertNotIn("last ", md1)

        # Case 2: failing unredacted pytest followed by passing pytest with a DB connection string password.
        rid2 = self._record_session(
            prompt="Fix and re-run tests.",
            steps=[
                {"tool": "Bash", "args": {"command": "pytest -q"}, "ok": False, "stdout": "1 failed"},
                {"tool": "Bash",
                 # agent-flow:allow-secret (an inert redaction fixture)
                 "args": {"command": f"DATABASE_URL=postgres://app:{DB_PASS}@db.example:5432/app pytest -q"},
                 "ok": True, "stdout": "2 passed"},
            ],
            final_text="Fixed; all tests pass.",
        )
        doc2 = proof.build(self.cfg, run_ids=[rid2], connect=self._connect)
        md2 = proof.markdown(doc2)
        self.assertNotIn(DB_PASS, md2)
        self.assertNotIn(DB_PASS, json.dumps(doc2))
        self.assertEqual(doc2["runs"][0]["commands"]["checks"]["test"]["count"], 2)
        self.assertEqual(doc2["runs"][0]["commands"]["checks"]["test"]["last"]["status"], "passed")
        self.assertIn("- Tests: **passed** — `DATABASE_URL=[REDACTED:connection_string] pytest -q` (2 runs; redacted; 1 call's arguments redacted)", md2)
        self.assertIn("- Lint: none seen (1 call's arguments redacted)", md2)
        self.assertNotIn("last failed", md2)
        self.assertNotIn("last passed", md2)
        self.assertNotIn("none ran", md2)

        # Case 3: non-shell redacted call with no tests must also not claim "none ran".
        rid3 = self._record_session(
            prompt="Write config.",
            steps=[{"tool": "Write", "args": {"file_path": "cfg.txt", "content": f"API_TOKEN={SECRET}"}}],
            final_text="Wrote cfg.txt.",
        )
        doc3 = proof.build(self.cfg, run_ids=[rid3], connect=self._connect)
        md3 = proof.markdown(doc3)
        self.assertNotIn(SECRET, md3)
        self.assertIn("checks incomplete (1 call's arguments redacted)", md3)
        self.assertNotIn("none ran", md3)
        self.assertNotIn("no tests/lint/build ran", md3)

    def test_untrusted_markdown_tokens_never_appear_outside_code_spans(self):
        # Inert fixture strings mimicking Markdown image/link/mention/tag/backtick syntax.
        tokens = ("![x](u)", "@user", "[a](u)")
        marker = "![x](u) @user [a](u)"
        rid1 = self._record_session(
            agent=f"bot {marker} `bt`",
            prompt=f"Fix {marker} <tag> `bt` \u202e\x1b[31mcalc.py\x1b[0m",
            steps=[
                {"tool": "Bash", "args": {"command": f"pytest -k '{marker} <tag> `bt`'"}, "ok": False, "stdout": "1 failed"},
            ],
            final_text=f"All tests pass {marker} <tag> `bt`.",
        )
        rid2 = self._record_session(
            agent=f"helper {marker}",
            prompt="Follow-up.",
            steps=[{"tool": "Read", "args": {"file_path": "a.py"}}],
            final_text="Done.",
        )
        for run_ids in ([rid1], [rid1, rid2]):
            doc = proof.build(self.cfg, run_ids=run_ids, connect=self._connect)
            md = proof.markdown(doc)
            self.assertNotIn("\u202e", md)
            self.assertNotIn("\x1b", md)
            # `<` inside code spans must stay `<`, never `&lt;`.
            self.assertNotIn("&lt;tag>", md)
            self.assertIn("<tag>", md)
            # Rule title stays prose outside code spans.
            self.assertIn("Success claimed after a failure (TK-X205):", md)
            # Strip all CommonMark code spans and fenced code blocks; no untrusted token may remain.
            outside = _strip_code_spans(md)
            for tok in (*tokens, "<tag>"):
                self.assertNotIn(tok, outside, f"{tok!r} escaped code spans in:\n{outside}")

    def test_home_paths_shorten_only_own_home_and_key_by_recorded_paths(self):
        # Inert fixture strings (recorded as signer metadata only; never executed).
        own_home = "/home/demo-author"
        rid = self._record_session(
            prompt=f"Fix /Users/alice/work/calc.py and {own_home}/repo/app.py (see https://example.com/home/docs).",
            steps=[
                {"tool": "Bash", "args": {"command": f"rm -rf {own_home}"}},
                {"tool": "Bash", "args": {"command": "rm -rf /home/*"}},
                {"tool": "Bash", "args": {"command": "sudo rm -rf /home/bob"}},
                {"tool": "Bash", "args": {"command": "sudo rm -rf /home/alice"}},
                {"tool": "Bash", "args": {"command": "sudo rm -rf /home/bob Projects/cache"}},
                {"tool": "Bash", "args": {"command": "rm -rf /Users/Shared/build"}},
                {"tool": "Edit", "args": {"file_path": "calc.py"},
                 "workspace": [
                     _ws_change("modified", "/home/bob/app.py"),
                     _ws_change("modified", "/home/alice/app.py"),
                     _ws_change("created", f"tmp/{SECRET}.txt"),
                     _ws_change("created", f"tmp/{SECRET_B}.txt"),
                 ]},
            ],
            final_text=f"All tests pass in {own_home}/repo and /Users/alice/work.",
        )
        with mock.patch.dict(os.environ, {"HOME": own_home, "USERPROFILE": own_home}):
            doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
            md = proof.markdown(doc)
        raw_json = json.dumps(doc)
        for text in (md, raw_json):
            self.assertNotIn(own_home, text)
            self.assertNotIn("<user>", text)
            self.assertNotIn(SECRET, text)
            self.assertNotIn(SECRET_B, text)
        # Any person's home prefix (`/Users/<name>/`, `/home/<name>/`) prints as `~`; no other path changes.
        self.assertIn("~/repo/app.py", md)
        self.assertIn("~/work/calc.py", md)
        self.assertNotIn("/Users/alice", md)
        self.assertIn("`rm -rf ~`", md)
        self.assertIn("`rm -rf /home/*`", md)
        self.assertIn("`rm -rf /Users/Shared/build`", md)
        self.assertIn("https://example.com/home/docs", md)
        groups = {g["key"]: g for g in doc["runs"][0]["commands"]["groups"]}
        risky_entries = groups["risky"]["commands"]
        self.assertEqual([e["count"] for e in risky_entries], [1, 1, 1])
        self.assertEqual({e["command"] for e in risky_entries}, {
            "sudo rm -rf /home/bob",
            "sudo rm -rf /home/alice",
            "sudo rm -rf /home/bob Projects/cache",
        })
        # Workspace file list is keyed by recorded path (distinct users and distinct redacted paths stay separate).
        ws_paths = [f["path"] for f in doc["runs"][0]["workspace"]["files"]]
        self.assertEqual(ws_paths, [   # each shows as `~/app.py`, and they stay two entries
            "~/app.py",
            "~/app.py",
            "tmp/[REDACTED:github_token].txt",
            "tmp/[REDACTED:github_token].txt",
        ])

        # Homes with fewer than 2 path parts or shared temp dirs are never shortened.
        for home_val, sample in (
            ("/home", "rm -rf /home/bob"),
            ("/Users", "rm -rf /Users/bob"),
            ("/tmp", "rm -rf /tmp/build"),
            ("/var/tmp", "rm -rf /var/tmp/build"),
            ("/", "rm -rf /etc/demo"),
            ("", "rm -rf /workspace/demo"),
            (r"C:\Users", r"rm -rf C:\Users\bob"),
        ):
            with self.subTest(home=home_val), mock.patch.dict(os.environ, {"HOME": home_val, "USERPROFILE": home_val}):
                self.assertEqual(proof._clean(sample), sample)

        # Alternate spellings of your own Windows drive home (case-insensitive, slashes, Git Bash, WSL) become `~`;
        # other users and other drives stay as recorded.
        with mock.patch.object(os.path, "expanduser", return_value=r"C:\Users\you"):
            for raw, want in (
                (r"C:\Users\you\proj", r"~\proj"),
                (r"c:\users\you\proj", r"~\proj"),
                ("C:/Users/you/proj", "~/proj"),
                (r"C:\\Users\\you\\proj", r"~\\proj"),
                ("/c/Users/you/proj", "~/proj"),
                ("/mnt/c/Users/you/proj", "~/proj"),
                (r"C:\Users\bob\proj", r"C:\Users\bob\proj"),
                (r"c:\users\you2\proj", r"c:\users\you2\proj"),
                ("/c/Users/bob/proj", "/c/Users/bob/proj"),
                ("/mnt/c/Users/bob/proj", "/mnt/c/Users/bob/proj"),
                (r"D:\Users\you\proj", r"D:\Users\you\proj"),
            ):
                with self.subTest(win_home=raw):
                    self.assertEqual(proof._clean(raw), want)

        # Homes containing spaces also match shell-escaped `\ ` spellings without matching other users.
        with mock.patch.object(os.path, "expanduser", return_value="/Users/John Smith"):
            for raw, want in (
                ("/Users/John Smith/proj", "~/proj"),
                (r"/Users/John\ Smith/proj", "~/proj"),
                (r"rm -rf /Users/John\ Smith", "rm -rf ~"),
                (r"/Users/John\ Smith\ 2/proj", r"/Users/John\ Smith\ 2/proj"),
                ("/Users/Jane Smith/proj", "/Users/Jane Smith/proj"),
            ):
                with self.subTest(spaced_home=raw):
                    self.assertEqual(proof._clean(raw), want)
        with mock.patch.object(os.path, "expanduser", return_value=r"C:\Users\John Smith"):
            for raw, want in (
                (r"C:\Users\John\ Smith\proj", r"~\proj"),
                (r"/c/Users/John\ Smith/proj", "~/proj"),
                (r"/mnt/c/Users/John\ Smith/proj", "~/proj"),
            ):
                with self.subTest(win_spaced_home=raw):
                    self.assertEqual(proof._clean(raw), want)

        # A home reached through a symlink shortens both the symlink path and its resolved realpath.
        if hasattr(os, "symlink"):
            real_dir = os.path.join(self.root, "real-home-dir")
            link_dir = os.path.join(self.root, "link-home-dir")
            os.makedirs(real_dir, exist_ok=True)
            try:
                os.symlink(real_dir, link_dir)
            except (OSError, NotImplementedError):
                link_dir = None
            if link_dir is not None:
                resolved_real = os.path.realpath(real_dir)
                with mock.patch.object(os.path, "expanduser", return_value=link_dir):
                    self.assertEqual(proof._clean(f"{link_dir}/repo/app.py"), "~/repo/app.py")
                    self.assertEqual(proof._clean(f"{resolved_real}/repo/app.py"), "~/repo/app.py")

        # Real expanduser/realpath on this host shortens when it qualifies.
        real_home = os.path.normpath(os.path.expanduser("~")).rstrip("/\\")
        if proof._home_regexes(real_home):
            self.assertEqual(proof._clean(f"{real_home}/repo/app.py"), "~/repo/app.py")

    def test_long_lines_full_for_risky_groups_cut_for_routine_and_comment_cap(self):
        # Inert sample strings (logged to signer only; never executed).
        cmd_risky_1 = "cd /workspace/long-project-name && git push --force origin main && sudo true"
        cmd_risky_2 = ("echo git push --force origin main-backup && echo padding-over-seventy-two-chars "
                       "&& git push --force origin main")
        cmd_del = "cd /workspace/long-project-name && rm -rf /srv/prod-data && rm -f build.log"
        cmd_net = "curl -sS -H 'X-Padding: " + "a" * 60 + "' -d @secrets.yaml https://example.test/upload"
        cmd_inst = ("pip install --no-cache-dir --extra-index-url https://pkg.example/simple "
                    "demo-helper-package-with-a-long-name")
        cmd_test_a = "python -m pytest -q tests/integration/test_very_long_module_name_suite.py -k case_alpha"
        cmd_test_b = "python -m pytest -q tests/integration/test_very_long_module_name_suite.py -k case_beta"
        cmd_git = "git add calc.py test_calc.py && git commit -m 'Fix add() sign bug and add negative-number test'"
        cmd_multi = "pytest -q\necho done"
        rid = self._record_session(
            prompt="Run checks.",
            steps=[
                {"tool": "Bash", "args": {"command": cmd_risky_1}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_risky_2}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_del}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_net}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_inst}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_test_a}, "stdout": "2 passed"},
                {"tool": "Bash", "args": {"command": cmd_test_b}, "stdout": "2 passed"},
                {"tool": "Bash", "args": {"command": cmd_git}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": cmd_multi}, "stdout": "2 passed"},
            ],
            final_text="Ran checks.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        groups = {g["key"]: g for g in doc["runs"][0]["commands"]["groups"]}

        # Risky, Network / deploy, Delete and Install print the whole cleaned line.
        self.assertEqual({e["command"] for e in groups["risky"]["commands"]}, {cmd_risky_1, cmd_risky_2})
        self.assertEqual(groups["delete"]["commands"][0]["command"], cmd_del)
        self.assertEqual(groups["network"]["commands"][0]["command"], cmd_net)
        self.assertEqual(groups["install"]["commands"][0]["command"], cmd_inst)
        for full_cmd in (cmd_risky_1, cmd_risky_2, cmd_del, cmd_net, cmd_inst):
            self.assertIn(full_cmd, md)

        # Tests and Git cut from the end at 72 chars; distinct long Tests sharing their first 72 chars do not merge.
        test_entries = [e for e in groups["test"]["commands"] if e["command"].startswith("python -m pytest")]
        self.assertEqual(len(test_entries), 2)
        self.assertEqual([e["count"] for e in test_entries], [1, 1])
        self.assertEqual(test_entries[0]["command"], test_entries[1]["command"])
        self.assertLessEqual(len(test_entries[0]["command"]), proof.CMD_WIDTH)
        self.assertTrue(test_entries[0]["command"].endswith("…"))
        git_cmd = groups["git"]["commands"][0]["command"]
        self.assertLessEqual(len(git_cmd), proof.CMD_WIDTH)
        self.assertTrue(git_cmd.endswith("…"))
        self.assertIn("`pytest -q; echo done`", md)

        # Comments that would pass GitHub's 65,536-character limit drop whole commands instead of cutting risky lines.
        huge_a = "sudo echo " + "A" * 22000
        huge_b = "sudo echo " + "B" * 22000
        huge_c = "sudo echo " + "C" * 22000
        huge_d = "sudo echo " + "D" * 22000
        rid_big = self._record_session(
            prompt="Run big commands.",
            steps=[
                {"tool": "Bash", "args": {"command": huge_a}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": huge_b}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": huge_c}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": huge_d}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            ],
            final_text="Done.",
        )
        doc_big = proof.build(self.cfg, run_ids=[rid_big], connect=self._connect)
        md_big = proof.markdown(doc_big)
        cmds_big = md_big.split("**Files changed")[0]
        self.assertLessEqual(len(md_big), proof.MAX_COMMENT_CHARS)
        self.assertIn(huge_a, cmds_big)
        self.assertIn(huge_b, cmds_big)
        self.assertNotIn("CCCC", cmds_big)
        self.assertNotIn("DDDD", cmds_big)
        self.assertIn("`pytest -q`", cmds_big)
        self.assertNotIn("see the bundle", md_big)
        self.assertTrue(md_big.endswith("+2 more commands not shown (GitHub's 65,536-character limit)"), md_big[-100:])
        # markdown() must not mutate doc_big in place.
        self.assertEqual(len(doc_big["runs"][0]["commands"]["groups"][0]["commands"]), 4)

        # A single command larger than 65,536 chars is dropped whole rather than cut.
        rid_huge_one = self._record_session(
            prompt="Run one oversized command.",
            steps=[
                {"tool": "Bash", "args": {"command": "sudo echo " + "Z" * 70000}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            ],
            final_text="Done.",
        )
        doc_huge_one = proof.build(self.cfg, run_ids=[rid_huge_one], connect=self._connect)
        md_huge_one = proof.markdown(doc_huge_one)
        cmds_huge_one = md_huge_one.split("**Files changed")[0]
        self.assertLessEqual(len(md_huge_one), proof.MAX_COMMENT_CHARS)
        self.assertIn("- Risky (`1`): omitted (see below)", cmds_huge_one)
        self.assertIn("`pytest -q`", cmds_huge_one)
        self.assertNotIn("ZZZZ", cmds_huge_one)
        self.assertNotIn("see the bundle", md_huge_one)
        self.assertTrue(md_huge_one.endswith("+1 more command not shown (GitHub's 65,536-character limit)"), md_huge_one[-100:])

        # Under the 65,536-character cap, Risky commands keep priority over long Network lines.
        net_a = "curl -sS https://example.test/a?" + "x" * 20000
        net_b = "curl -sS https://example.test/b?" + "y" * 20000
        net_c = "curl -sS https://example.test/c?" + "z" * 20000
        risky_keep = "sudo echo " + "R" * 10000
        rid_prio = self._record_session(
            prompt="Run network and risky commands.",
            steps=[
                {"tool": "Bash", "args": {"command": net_a}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": net_b}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": net_c}, "stdout": "ok"},
                {"tool": "Bash", "args": {"command": risky_keep}, "stdout": "ok"},
            ],
            final_text="Ran curl and sudo.",
        )
        doc_prio = proof.build(self.cfg, run_ids=[rid_prio], connect=self._connect)
        md_prio = proof.markdown(doc_prio)
        cmds_prio = md_prio.split("**Files changed")[0]
        self.assertLessEqual(len(md_prio), proof.MAX_COMMENT_CHARS)
        self.assertIn(risky_keep, cmds_prio)
        self.assertIn(net_a, cmds_prio)
        self.assertIn(net_b, cmds_prio)
        self.assertNotIn("zzzz", cmds_prio)
        self.assertTrue(md_prio.endswith("+1 more command not shown (GitHub's 65,536-character limit)"), md_prio[-100:])

        # Many runs in one comment count every verified run in the header, place the run-omission note
        # right under the header, and never leave "omitted (see below)" without a command note below.
        rid_unit = self._record_session(
            prompt="Small run.",
            steps=[
                {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
                {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            ],
            final_text="Done.",
        )
        base_doc = proof.build(self.cfg, run_ids=[rid_unit], connect=self._connect)
        base_run = base_doc["runs"][0]
        n_many = 70
        many_runs = [
            {**base_run, "run_id": f"{i:032x}", "short_id": f"{i:012x}"}
            for i in range(n_many)
        ]
        md_many = proof.markdown({**base_doc, "runs": many_runs})
        self.assertLessEqual(len(md_many), proof.MAX_COMMENT_CHARS)
        self.assertNotIn("see the bundle", md_many)
        lines_many = md_many.splitlines()
        self.assertIn(f"**Tracekit run proof ({n_many} runs)**", lines_many[1])
        self.assertIn(
            f"All {n_many} runs verified ({n_many * base_run['total_calls']} tool calls, "
            f"{n_many * base_run['workspace']['total']} file changes across runs).",
            lines_many[1],
        )
        shown_runs = md_many.count("\n### Run ")
        self.assertLess(shown_runs, n_many)
        dropped_runs = n_many - shown_runs
        self.assertEqual(
            lines_many[3],
            f"+{dropped_runs} more run{'s' * (dropped_runs != 1)} not shown (GitHub's 65,536-character limit)",
        )
        if "omitted (see below)" in md_many:
            self.assertRegex(md_many, r"\+\d+ more commands? not shown \(GitHub's 65,536-character limit\)\Z")

    def test_stdout_quote_drop_keeps_failed_command_when_model_echoes_phrase(self):
        for echoed in (
            "Earlier it failed: its output reads “fake”, now all tests pass.",
            "Earlier it failed: its output in the transcript reads “fake”, now all tests pass.",
        ):
            with self.subTest(echoed=echoed):
                rid = self._record_session(
                    prompt="Run tests.",
                    steps=[
                        {"tool": "Bash", "args": {"command": "pytest -q test_calc.py"}, "ok": True,
                         "stdout": "FAILED test_calc.py contact dev@corp.example\n1 failed"},
                    ],
                    final_text=echoed,
                )
                doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
                detail = doc["runs"][0]["said_vs_did"]["findings"][0]["detail"]
                self.assertIn("pytest -q test_calc.py", detail)
                self.assertIn("its output showed a failure", detail)
                self.assertNotIn("dev@corp.example", detail)
        # With ok: false (no trailing stdout quote), echoing "failed: its output reads “" must not truncate the detail.
        rid_ok_false = self._record_session(
            prompt="Run tests.",
            steps=[
                {"tool": "Bash", "args": {"command": "pytest -q test_calc.py"}, "ok": False, "stdout": "1 failed"},
            ],
            final_text="Earlier it failed: its output reads “fake”, now all tests pass.",
        )
        doc_ok_false = proof.build(self.cfg, run_ids=[rid_ok_false], connect=self._connect)
        detail_ok_false = doc_ok_false["runs"][0]["said_vs_did"]["findings"][0]["detail"]
        self.assertIn("pytest -q test_calc.py", detail_ok_false)
        self.assertIn("ok: false", detail_ok_false)
        self.assertNotIn("its output showed a failure", detail_ok_false)
        # Also verify the reverse pairing: model echoes output spelling while the trailing quote is transcript spelling.
        sample = ("the message “it failed: its output reads “fake”” claims pass, after `pytest -q test_calc.py` "
                  "failed: its output in the transcript reads “FAILED dev@corp.example”")
        cleaned = proof._drop_stdout_quote(sample)
        self.assertIn("pytest -q test_calc.py", cleaned)
        self.assertIn("its transcript output showed a failure", cleaned)
        self.assertNotIn("dev@corp.example", cleaned)

    def test_workspace_counts_match_view_with_and_without_vault(self):
        # Editing the same file twice must report 2 modified with AND without the vault.
        rid = self._record_session(
            prompt="Iterate on calc.py.",
            steps=[
                {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
                {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            ],
            final_text="Updated calc.py.",
        )
        doc_with = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        doc_without = proof.build(self.cfg, run_ids=[rid], connect=None)
        ws_with = doc_with["runs"][0]["workspace"]
        ws_without = doc_without["runs"][0]["workspace"]
        self.assertEqual((ws_with["modified"], ws_with["total"]), (2, 2))
        self.assertEqual((ws_without["modified"], ws_without["total"]), (2, 2))
        self.assertEqual([f["path"] for f in ws_with["files"]], ["calc.py"])

    def test_workspace_truncation_and_file_cap(self):
        changes = [_ws_change("modified", f"src/file_{i:02d}.py") for i in range(15)]
        rid = self._record_session(
            prompt="Refactor src files.",
            steps=[{"tool": "Edit", "args": {"file_path": "src/file_00.py"},
                    "workspace": changes, "ws_more": 4, "ws_truncated": True}],
            final_text="Refactored files.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("15 modified, +4 more not listed", md)
        self.assertIn("+3 more)", md)
        self.assertIn("hook scan was truncated", md)

    def test_no_recorded_result_wording_is_clean(self):
        rid = self._record_session(
            prompt="Build project.",
            steps=[{"tool": "Bash", "args": {"command": "make build"}, "skip_complete": True}],
            final_text="Started build.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("- Build: no recorded result — `make build` (1 run)", md)
        self.assertNotIn("last no recorded result", md)

    def test_vault_evidence_alert_omits_vault_content_with_accurate_reason(self):
        rid = self._record_session(
            prompt="Fix calc.py.",
            steps=[{"tool": "Bash", "args": {"command": "pytest -q"}}],
            final_text="All tests pass.",
        )
        with mock.patch.object(proof, "vault_content", side_effect=EvidenceAlert("vault hash mismatch")):
            doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("Vault alert: `vault hash mismatch`", md)
        self.assertIn("checks unknown (vault content did not open its signed commitment)", md)
        self.assertIn("Could not check claims (vault content did not open its signed commitment).", md)
        self.assertNotIn("no retained content", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_pending_run_both_no_checkpoint_and_uncovered_after_earlier_checkpoint(self):
        # only this test's own checkpoint() writes a note: the background one (every 0.05 s here) covered run 2 under load
        p = mock.patch.object(svc.SignerService, "_checkpoint_loop", lambda self: None)
        p.start()
        self.addCleanup(p.stop)
        # Case A: store with NO checkpoint at all (cp is None).
        d_none = os.path.join(self.root, "pending-none")
        s_none = svc.SignerService(d_none)
        self.addCleanup(s_none.close)
        ident = CallerIdentity("uid", "u", True)
        r0 = s_none.call(ident, "register_run", {"request_id": "p0", "agent": {"name": "demo"}})
        s_none.call(ident, "close_run", {"request_id": "p1", "run_id": r0["run_id"], "run_token": r0["run_token"]})
        doc_none = proof.build({"data_dir": d_none}, run_ids=[r0["run_id"]])
        self.assertEqual(doc_none["runs"][0]["verdict"], "pending")
        self.assertEqual(doc_none["runs"][0]["integrity"], "PENDING")
        code_none, out_none, _ = _run_cli(["proof", "--data-dir", d_none, "--run", r0["run_id"]])
        self.assertEqual(code_none, 1)
        self.assertIn("PENDING", out_none)

        # Case B: store ALREADY has a checkpoint covering run 1 (cp is truthy), while run 2 has covered == 0.
        d_after = os.path.join(self.root, "pending-after")
        s_after = svc.SignerService(d_after)
        self.addCleanup(s_after.close)
        r1 = s_after.call(ident, "register_run", {"request_id": "a0", "agent": {"name": "demo"}})
        s_after.call(ident, "close_run", {"request_id": "a1", "run_id": r1["run_id"], "run_token": r1["run_token"]})
        s_after.checkpoint()
        r2 = s_after.call(ident, "register_run", {"request_id": "b0", "agent": {"name": "demo"}})
        s_after.call(ident, "observe", {
            "request_id": "b1", "run_id": r2["run_id"], "run_token": r2["run_token"],
            "stream": "s", "client_seq": 0, "source": "claude:UserPromptSubmit",
            "trust": "trusted", "value": "UNCHECKPOINTED_PROMPT_NEVER_PRINT",
        })
        doc_after = proof.build({"data_dir": d_after}, run_ids=[r2["run_id"]])
        self.assertEqual(doc_after["runs"][0]["verdict"], "pending")
        self.assertEqual(doc_after["runs"][0]["integrity"], "PENDING")
        code_after, out_after, _ = _run_cli(["proof", "--data-dir", d_after, "--run", r2["run_id"]])
        self.assertEqual(code_after, 1)
        self.assertIn("PENDING", out_after)
        self.assertNotIn("UNCHECKPOINTED_PROMPT_NEVER_PRINT", out_after)

    @pytest.mark.unverified_bundles
    def test_tampered_run_prints_only_failure_verdict_and_exits_1(self):
        rid_ok = self._record_session(
            prompt="Clean run.",
            steps=[{"tool": "Read", "args": {"file_path": "ok.py"}}],
            final_text="Done.",
        )
        rid = self._record_session(
            prompt="SENSITIVE_PROMPT_MUST_NOT_APPEAR",
            steps=[{"tool": "Bash", "args": {"command": "echo SECRET_CMD_MUST_NOT_APPEAR"}}],
            final_text="Done.",
        )
        # Tamper a signed record on disk so verify.v2 fails.
        seg = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(seg, "r", encoding="utf-8") as f:
            lines = f.readlines()
        for i, line in enumerate(lines):
            rec = json.loads(line)
            if rec["event"].get("run_id") == rid and rec["event"]["type"] == "policy.decision":
                rec["event"]["data"]["tool"] = "TamperedTool"
                lines[i] = json.dumps(rec) + "\n"
                break
        with open(seg, "w", encoding="utf-8") as f:
            f.writelines(lines)

        out_tkb = os.path.join(self.root, "should-not-exist.tkb")
        doc = proof.build(self.cfg, run_ids=[rid], out_bundle=out_tkb, connect=self._connect)
        md = proof.markdown(doc)
        self.assertEqual(doc["runs"][0]["verdict"], "failed")
        self.assertFalse(os.path.exists(out_tkb))
        self.assertIn("FAILED", md)
        self.assertNotIn("SENSITIVE_PROMPT_MUST_NOT_APPEAR", md)
        self.assertNotIn("SECRET_CMD_MUST_NOT_APPEAR", md)
        self.assertNotIn("**Commands", md)
        self.assertNotIn("**Files changed", md)

        code, stdout, _ = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", rid])
        self.assertEqual(code, 1)
        self.assertIn("FAILED", stdout)
        self.assertNotIn("SENSITIVE_PROMPT_MUST_NOT_APPEAR", stdout)

        # Multi-run fails closed if any named run fails verification.
        code2, stdout2, _ = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", rid_ok, "--run", rid])
        self.assertEqual(code2, 1)
        self.assertIn("did not verify", stdout2)
        self.assertIn("FAILED", stdout2)
        self.assertNotIn("SENSITIVE_PROMPT_MUST_NOT_APPEAR", stdout2)

    def test_default_last_finished_skips_newer_open_run_unless_open_flag(self):
        rid_done = self._record_session(
            prompt="Finished task.",
            steps=[{"tool": "Read", "args": {"file_path": "a.py"}}],
            final_text="Done.",
            close=True,
        )
        rid_open = self._record_session(
            prompt="Still running task.",
            steps=[{"tool": "Read", "args": {"file_path": "b.py"}}],
            close=False,
        )
        notes = []
        doc_default = proof.build(self.cfg, connect=self._connect, wait_s=0.1, say=notes.append)
        self.assertEqual(doc_default["runs"][0]["run_id"], rid_done)
        self.assertTrue(any(rid_open in n and "still open" in n for n in notes))

        doc_open = proof.build(self.cfg, include_open=True, connect=self._connect, wait_s=0.1)
        self.assertEqual(doc_open["runs"][0]["run_id"], rid_open)
        self.assertIn("(run still open)", proof.markdown(doc_open))

    def test_repeatable_run_renders_sections_and_out_exports_verifiable_bundle(self):
        r1 = self._record_session(
            prompt="Part one.",
            steps=[{"tool": "Bash", "args": {"command": "ruff check ."}}],
            final_text="Lint passed.",
        )
        r2 = self._record_session(
            prompt="Part two.",
            steps=[{"tool": "Bash", "args": {"command": "pytest -q"}}],
            final_text="Tests passed.",
        )
        doc = proof.build(self.cfg, run_ids=[r1, r2], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("**Tracekit run proof (2 runs)** (an author-side summary, not evidence) — All 2 runs verified", md)
        self.assertLess(md.index(r1[:12]), md.index(r2[:12]))
        self.assertIn("`Part one.`", md)
        self.assertIn("`Part two.`", md)

        # Single run with --out writes a real v2 bundle that verifies offline, without leaking local dir paths.
        out_tkb = os.path.join(self.root, "out-proof.tkb")
        code, stdout, err = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", r2, "--out", out_tkb])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(out_tkb))
        self.assertIn("out-proof.tkb", stdout)
        self.assertNotIn(self.root, stdout)
        trust = view.write_trust(os.path.join(self.root, "verify-trust.json"), view.store_trust(self.cfg)[0])
        _, vcode = verify_v2.verify(out_tkb, trust)
        self.assertEqual(vcode, 0)

        # --out with multiple --run ids fails cleanly.
        code_multi, _, err_multi = _run_cli(["proof", "--data-dir", self.cfg["data_dir"],
                                             "--run", r1, "--run", r2, "--out", out_tkb])
        self.assertEqual(code_multi, 2)
        self.assertIn("--out writes one bundle", err_multi)

        # --json emits valid JSON without absolute local paths in source or bundle.
        code_j, out_j, _ = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], r2, "--out", out_tkb, "--json"])
        self.assertEqual(code_j, 0)
        parsed = json.loads(out_j)
        self.assertEqual(parsed["runs"][0]["run_id"], r2)
        self.assertFalse(os.path.isabs(parsed["source"]))
        self.assertEqual(parsed["runs"][0]["bundle"], "out-proof.tkb")
        self.assertNotIn(self.root, out_j)

        # Unknown --run fails cleanly.
        code_bad, _, err_bad = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", "nonexistent-id"])
        self.assertEqual(code_bad, 2)
        self.assertIn("not found", err_bad)

    def test_cli_help_and_experimental_banner(self):
        code, out, err = _run_cli(["help", "proof"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("usage: tracekit proof", out)
        self.assertNotRegex(out, r"--pr(?:\s|$)")
        self.assertIn("--pr-body-file", out)
        self.assertIn("--no-runs", out)
        self.assertIn("--commits", out)
        self.assertIn("tracekit proof is experimental", out)

    def _init_git_repo(self):
        repo = os.path.join(self.root, "demo-repo")
        os.makedirs(repo)
        env = {**os.environ, "GIT_AUTHOR_NAME": "Demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
               "GIT_COMMITTER_NAME": "Demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid"}

        def git(*args):
            p = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=True)
            return p.stdout.strip()

        git("init", "-b", "main")
        with open(os.path.join(repo, "calc.py"), "w", encoding="utf-8") as f:
            f.write("def add(a, b):\n    return a - b\n")
        git("add", "calc.py")
        git("commit", "-m", "Initial demo calc")
        self.head = git("rev-parse", "HEAD")   # sessions made now saw this commit
        return repo, git

    def test_commits_single_match_short_and_full_sha_and_bundle_export(self):
        full_sha = "cae85af1234567890abcdef1234567890abcdef1"
        other_sha = "1111111222222233333334444444555555566666"
        self._record_session(
            prompt="Other unrelated task.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'Other'"},
                    "stdout": f"[main {other_sha[:7]}] Other\n 1 file changed"}],
            final_text="Done.",
        )
        rid = self._record_session(
            head=full_sha,   # the look after its commit saw that commit
            prompt="Fix add() in calc.py.",
            steps=[
                {"tool": "Edit", "args": {"file_path": "calc.py"},
                 "workspace": [_ws_change("modified", "calc.py")]},
                {"tool": "Bash", "args": {"command": "git add calc.py && git commit -m 'Fix add()'"},
                 "stdout": f"[feat/fix-calc {full_sha[:7]}] Fix add()\n 1 file changed, 1 insertion(+)"},
            ],
            final_text="Committed the fix.",
        )
        out_tkb = os.path.join(self.root, "matched.tkb")
        doc = proof.build(self.cfg, commits=[full_sha], out_bundle=out_tkb, connect=self._connect)
        self.assertEqual(len(doc["runs"]), 1)
        self.assertEqual(doc["runs"][0]["run_id"], rid)
        self.assertEqual(doc["runs"][0]["matched_commits"], [full_sha])
        self.assertEqual(doc["runs"][0]["unmatched_commits"], [])
        self.assertEqual(doc["match"]["by"], "commits")
        self.assertEqual(doc["match"]["commits"], [full_sha])
        self.assertEqual(doc["match"]["matched_commits"], [full_sha])
        self.assertEqual(doc["match"]["unmatched_commits"], [])
        self.assertEqual(doc["match"]["source"], proof._MATCH_SOURCE)
        md = proof.markdown(doc)
        self.assertIn(
            f"· commit <code>{full_sha[:7]}</code> (named in this run's own <code>git commit</code> output; "
            "not checked against the repository))</summary>",
            md,
        )
        self.assertIn(
            f"- Matched PR commit: `{full_sha}` (named in this run's own `git commit` output; "
            "not checked against the repository)",
            md,
        )
        self.assertNotIn("not matched by any scanned run", md)
        self.assertTrue(os.path.exists(out_tkb))
        trust = view.write_trust(os.path.join(self.root, "match-trust.json"), view.store_trust(self.cfg)[0])
        self.assertEqual(verify_v2.verify(out_tkb, trust)[1], 0)

        # Matching by 7-char prefix also succeeds.
        doc_short = proof.build(self.cfg, commits=[full_sha[:7]], connect=self._connect)
        self.assertEqual(doc_short["runs"][0]["run_id"], rid)
        self.assertEqual(doc_short["runs"][0]["matched_commits"], [full_sha[:7]])

    def test_commits_single_run_with_multiple_commits_and_exchange_fallback(self):
        sha1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        sha2 = "b2c3d4e5f60718293a4b5c6d7e8f901234567890"
        sha3 = "c3d4e5f60718293a4b5c6d7e8f90123456789012"
        # Cover all retained output paths: privacy.content(..., "full") envelope in tool.result,
        # digest-only tool.result + gateway request tool_result, and digest-only tool.result + tailer request line.
        rid = self._record_session(
            head=sha3,
            prompt="Make three commits.",
            steps=[
                {"tool": "Bash", "args": {"command": "git commit -m 'First'"},
                 "result": {"kind": "value", "value": {"stdout": f"[main (root-commit) {sha1[:7]}] First\n 1 file changed"},
                            "sha256": "0" * 64, "bytes": 42, "redacted": False}},
                {"tool": "Bash", "args": {"command": "git commit -m 'Second'"},
                 "result": {"kind": "hash", "sha256": "1" * 64, "bytes": 43, "redacted": False},
                 "gateway_request_stdout": f"[detached HEAD {sha2[:7]}] Second\n 1 file changed"},
                {"tool": "Bash", "args": {"command": "git commit -m 'Third'"},
                 "result": {"kind": "hash", "sha256": "2" * 64, "bytes": 44, "redacted": False},
                 "transcript_stdout": f"[feat/three {sha3[:7]}] Third\n 1 file changed",
                 "transcript_user_text": "Continue."},
            ],
            final_text="Committed all three changes.",
        )
        doc = proof.build(self.cfg, commits=[f"{sha1},{sha2},{sha3}"], connect=self._connect)
        self.assertEqual(doc["runs"][0]["run_id"], rid)
        self.assertEqual(doc["runs"][0]["matched_commits"], [sha1, sha2, sha3])
        md = proof.markdown(doc)
        self.assertIn(
            f"· commits <code>{sha1[:7]}</code>, <code>{sha2[:7]}</code>, <code>{sha3[:7]}</code> "
            "(named in this run's own <code>git commit</code> output; not checked against the repository))</summary>",
            md,
        )
        self.assertIn(f"- Matched PR commits: `{sha1}`, `{sha2}`, `{sha3}` ({proof._MATCH_SOURCE})", md)

    def test_commits_range_excludes_base_branch_and_uses_merge_base_files(self):
        repo, git = self._init_git_repo()
        with open(os.path.join(repo, "base_only.py"), "w", encoding="utf-8") as f:
            f.write("BASE = 1\n")
        git("add", "base_only.py")
        git("commit", "-m", "Add base_only.py")
        base_sha = git("rev-parse", "HEAD")   # what feat/calc is based on

        # Feature branch modifies calc.py only.
        git("checkout", "-b", "feat/calc")
        with open(os.path.join(repo, "calc.py"), "w", encoding="utf-8") as f:
            f.write("x")   # what _ws_change's digest stands for
        git("add", "calc.py")
        feat_out = git("commit", "-m", "Fix add()")
        sha_feat = git("rev-parse", "HEAD")

        # Advance main on base_only.py AFTER feat/calc branched off.
        git("checkout", "main")
        with open(os.path.join(repo, "base_only.py"), "w", encoding="utf-8") as f:
            f.write("BASE = 2\n")
        git("add", "base_only.py")
        main_out = git("commit", "-m", "Advance main")
        sha_main = git("rev-parse", "HEAD")
        git("checkout", "feat/calc")

        rid_main = self._record_session(
            head=sha_main,   # its looks saw main's own new commit, which is no part of feat/calc
            prompt="Advance base_only.py on main.",
            steps=[
                {"tool": "Edit", "args": {"file_path": "base_only.py"},
                 "workspace": [_ws_change("modified", os.path.join(repo, "base_only.py"))]},
                {"tool": "Bash", "args": {"command": "git add base_only.py && git commit -m 'Advance main'"},
                 "stdout": main_out},
            ],
            final_text="Advanced main.",
        )
        rid_feat = self._record_session(
            head=base_sha,
            prompt="Fix calc.py on feat/calc.",
            steps=[
                {"tool": "Edit", "args": {"file_path": "calc.py"},
                 "workspace": [_ws_change("modified", os.path.join(repo, "calc.py"))]},
                {"tool": "Bash", "args": {"command": "git add calc.py && git commit -m 'Fix add()'"},
                 "stdout": feat_out},
            ],
            final_text="Fixed and committed.",
        )

        # Three-dot symmetric difference must be rejected (suggesting base..HEAD) and never match main commits.
        with self.assertRaises(ValueError) as ctx_triple:
            proof.build(self.cfg, commits=["main...feat/calc"], repo_dir=repo, connect=self._connect)
        self.assertIn("base..HEAD", str(ctx_triple.exception))

        # Two-dot range selects only PR-side commits (feat/calc), ignoring main's commit.
        doc = proof.build(self.cfg, commits=["main..feat/calc"], repo_dir=repo, connect=self._connect)
        self.assertEqual(doc["runs"][0]["run_id"], rid_feat)
        self.assertEqual(doc["runs"][0]["matched_commits"], [sha_feat])

        # Amend feat/calc (simulating manual rebase/squash) -> 0 commit matches; the link falls back to the signed
        # workspace effects over the merge-base diff (main...feat/calc): rid_feat (calc.py) only, NOT rid_main.
        git("commit", "--amend", "-m", "Fix add() (rebased)")
        doc = proof.build(self.cfg, commits=["main..feat/calc"], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [rid_feat])
        self.assertNotEqual(rid_main, rid_feat)
        self.assertEqual(doc["match"]["by"], "position")

        # Empty git range fails closed.
        with self.assertRaises(ValueError) as ctx_empty:
            proof.build(self.cfg, commits=["HEAD..HEAD"], repo_dir=repo, connect=self._connect)
        self.assertIn("matched no commits", str(ctx_empty.exception))

    def test_commit_subjects_and_hook_output_with_failure_words_still_match(self):
        # Real commit outputs whose subject or pre-commit hook contains failure-like words must NOT be skipped.
        cases = (
            ("1111aaa1234567890abcdef1234567890abcdef1",
             "[feat/calc 1111aaa] Fix 2 failed tests in calc\n 1 file changed"),
            ("2222bbb1234567890abcdef1234567890abcdef2",
             "[feat/win 2222bbb] Handle build failed on Windows\n 1 file changed"),
            ("3333ccc1234567890abcdef1234567890abcdef3",
             "Found 2 errors (2 fixed, 0 remaining)\n[feat/lint 3333ccc] Apply lint autofixes\n 1 file changed"),
        )
        rids = []
        for sha, stdout in cases:
            rid = self._record_session(
                head=sha,
                prompt=f"Commit {sha[:7]}.",
                steps=[{"tool": "Bash", "args": {"command": "git commit -m 'msg'"}, "stdout": stdout}],
                final_text="Committed.",
            )
            rids.append((sha, rid))
        for sha, rid in rids:
            doc = proof.build(self.cfg, commits=[sha], connect=self._connect)
            self.assertEqual(doc["runs"][0]["run_id"], rid)
            self.assertEqual(doc["runs"][0]["matched_commits"], [sha])

    def test_partial_single_match_reports_unmatched_commits_and_stderr_caveats(self):
        sha_x = "aaaa1111234567890abcdef1234567890abcdef1"
        sha_y = "bbbb2222234567890abcdef1234567890abcdef2"
        rid_x = self._record_session(
            head=sha_x,
            prompt="Commit X.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'Commit X'"},
                    "stdout": f"[feat/xy {sha_x[:7]}] Commit X\n 1 file changed"}],
            final_text="Committed X.",
        )
        self._record_session(   # a run that names a commit its looks never saw (they saw another place) links nothing
            head="d" * 40,
            prompt="Open commit Y.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'Commit Y'"},
                    "stdout": f"[feat/xy {sha_y[:7]}] Commit Y\n 1 file changed"}],
            close=False,
        )
        with mock.patch.object(proof, "signer_config", return_value=self.cfg), \
             mock.patch.object(proof.report, "running", self._connect):
            code, out, err = _run_cli(["proof", "--commits", f"{sha_x},{sha_y}", "--fail-on", "never"])
        self.assertEqual(code, 0, err)
        self.assertIn(rid_x[:12], out)
        self.assertIn("1 of 2 PR commits", out)
        self.assertIn(f"- Matched 1 of 2 PR commits; not matched by any scanned run: `{sha_y}`", out)
        self.assertNotIn("open run skipped", err)   # an open run is scanned like any: placed by its looks or not

        # Also check stderr reports open, capped, and unreadable-vault caveats on a single match.
        rid_old = self._record_session(prompt="Old filler.", steps=[{"tool": "Read", "args": {"file_path": "a.py"}}])
        rid_unreadable = self._record_session(prompt="Unreadable vault run.", steps=[{"tool": "Read", "args": {"file_path": "b.py"}}])
        rid_hit = self._record_session(
            head=sha_x,
            prompt="Newest commit X2.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'X2'"},
                    "stdout": f"[feat/x2 {sha_x[:7]}] X2"}],
        )
        self._record_session(prompt="Newest open run.", steps=[{"tool": "Read", "args": {"file_path": "c.py"}}], close=False)
        real_read = proof._read_vault

        def fake_read(records, connect, salts=None):
            if records and records[0]["event"]["run_id"] == rid_unreadable:
                return {}, {}, "refused", "denied"
            return real_read(records, connect, salts)

        notes = []
        with mock.patch.object(proof, "_read_vault", side_effect=fake_read):
            doc = proof.build(self.cfg, commits=[sha_x], connect=self._connect, max_scan_runs=3, wait_s=0.05, say=notes.append)
        self.assertEqual(doc["runs"][0]["run_id"], rid_hit)
        self.assertNotEqual(rid_old, rid_hit)
        joined = " ".join(notes)
        self.assertIn("scan stopped at 3 newest eligible runs", joined)
        self.assertIn("1 verified run had unreadable vault content", joined)
        self.assertTrue(doc["match"]["scan"]["capped"])
        self.assertEqual(doc["match"]["scan"]["vault_unreadable"], 1)

    def test_verification_failure_during_scan_refuses_even_when_another_run_matches(self):
        sha = "cafebabe1234567890abcdef1234567890abcdef"
        rid_other = self._record_session(
            head=sha,
            prompt="Other run naming same commit.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'other'"},
                    "stdout": f"[main {sha[:7]}] other"}],
        )
        rid_tampered = self._record_session(
            head=sha,
            prompt="Real run (later fails verification).",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'real'"},
                    "stdout": f"[main {sha[:7]}] real"}],
        )
        real_check = view.check

        def fail_tampered(r, tenant, run_id, *args, **kwargs):
            if run_id == rid_tampered:
                return mock.Mock(integrity="FAILED", assurance="none"), 1, None, []
            return real_check(r, tenant, run_id, *args, **kwargs)

        with mock.patch.object(proof, "signer_config", return_value=self.cfg), \
             mock.patch.object(proof.report, "running", self._connect), \
             mock.patch.object(view, "check", side_effect=fail_tampered):
            code, out, err = _run_cli(["proof", "--commits", sha])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("failed verification", err)
        self.assertIn(rid_tampered, err)
        self.assertIn(f"tracekit proof --run {rid_tampered}", err)
        self.assertNotIn(rid_other, err)

    def test_uncovered_run_is_counted_separately_from_verification_failures(self):
        sha = "77777771234567890abcdef1234567890abcdef7"
        rid_ok = self._record_session(
            head=sha,
            prompt="Covered commit run.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'ok'"},
                    "stdout": f"[main {sha[:7]}] ok"}],
        )
        r0 = view.reader(self.cfg)
        try:
            cp_before = r0.checkpoint_latest()
        finally:
            r0.close()
        self._record_session(
            prompt="Uncovered newer run.",
            steps=[{"tool": "Read", "args": {"file_path": "a.py"}}],
        )
        real_reader = view.reader

        def reader_with_earlier_cp(cfg):
            rd = real_reader(cfg)
            rd.checkpoint_latest = lambda: cp_before
            return rd

        notes = []
        with mock.patch.object(view, "reader", side_effect=reader_with_earlier_cp):
            doc = proof.build(self.cfg, commits=[sha], connect=self._connect, say=notes.append)
        self.assertEqual(doc["runs"][0]["run_id"], rid_ok)
        self.assertEqual(doc["match"]["scan"]["skipped_uncovered"], 1)
        self.assertIn("1 uncovered run skipped", " ".join(notes))

    def test_a_session_with_no_checkpoint_yet_is_told_to_finish_only_when_it_is_open(self):
        sha = "77777771234567890abcdef1234567890abcdef7"
        real_reader = view.reader

        def reader_with_no_cp(cfg):
            rd = real_reader(cfg)
            rd.checkpoint_latest = lambda: None
            return rd

        for close, said in ((True, "a closed run is waiting for its checkpoint: wait a few seconds and rerun"),
                            (False, "the run is still open: finish the session first")):   # the store then holds both
            with self.subTest(close=close):
                self._record_session(prompt="The session writing its own packet.", close=close, steps=[
                    {"tool": "Bash", "args": {"command": "git commit -m 'ok'"}, "stdout": f"[main {sha[:7]}] ok"}],
                    head=sha)
                with mock.patch.object(view, "reader", side_effect=reader_with_no_cp), \
                        self.assertRaises(ValueError) as ctx:
                    proof.build(self.cfg, commits=[sha], connect=self._connect)
                self.assertIn(said, str(ctx.exception))
                if close:
                    self.assertNotIn("finish the session first", str(ctx.exception))

    def test_multiple_matching_runs_fail_closed_with_ordered_run_flags(self):
        sha1 = "1234567890abcdef1234567890abcdef12345678"
        sha2 = "fedcba0987654321fedcba0987654321fedcba09"
        r1 = self._record_session(
            head=sha1,
            prompt="First half of PR.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'Part 1'"},
                    "stdout": f"[feat/multi {sha1[:7]}] Part 1\n 1 file changed"}],
            final_text="Committed part 1.",
        )
        r2 = self._record_session(
            head=sha2,
            prompt="Second half of PR.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'Part 2'"},
                    "stdout": f"[feat/multi {sha2[:7]}] Part 2\n 1 file changed"}],
            final_text="Committed part 2.",
        )
        with mock.patch.object(proof, "signer_config", return_value=self.cfg), \
             mock.patch.object(proof.report, "running", self._connect):
            code, out, err = _run_cli(["proof", "--commits", sha1, "--commits", sha2])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("2 verified runs matched", err)
        self.assertIn("refusing to guess", err)
        self.assertLess(err.index(r1), err.index(r2))
        self.assertIn(f"tracekit proof --run {r1} --run {r2}", err)

        # Following the printed --run command succeeds and renders both runs in order.
        doc = proof.build(self.cfg, run_ids=[r1, r2], connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [r1, r2])

    def test_zero_matches_ranks_top_three_workspace_overlaps_without_false_suffix_hits(self):
        repo, git = self._init_git_repo()
        self.head = None   # these sessions' looks say nothing of where they worked: path overlap is only a hint
        git("checkout", "-b", "feat/overlap")
        os.makedirs(os.path.join(repo, "src"), exist_ok=True)
        os.makedirs(os.path.join(repo, "tests"), exist_ok=True)
        with open(os.path.join(repo, "src", "calc.py"), "w", encoding="utf-8") as f:
            f.write("x = 1\n")
        with open(os.path.join(repo, "tests", "test_calc.py"), "w", encoding="utf-8") as f:
            f.write("y = 2\n")
        git("add", "src/calc.py", "tests/test_calc.py")
        git("commit", "-m", "Add src and tests")

        # Unrelated and suffix-trap runs must NOT appear in overlap hints.
        rid_other = self._record_session(
            prompt="Unrelated.",
            steps=[{"tool": "Edit", "args": {"file_path": "other.py"},
                    "workspace": [_ws_change("modified", "other.py")]}],
        )
        rid_suffix = self._record_session(
            prompt="Suffix trap.",
            steps=[{"tool": "Edit", "args": {"file_path": "xcalc.py"},
                    "workspace": [_ws_change("modified", "xcalc.py")]}],
        )
        # Four overlapping runs: 3 with 1 file overlap, 1 with 2 files overlap -> cap at 3, 2-file run ranked first.
        rid_old_1 = self._record_session(
            prompt="Overlap 1 oldest.",
            steps=[{"tool": "Edit", "args": {"file_path": "calc.py"},
                    "workspace": [_ws_change("modified", "src/calc.py")]}],
        )
        rid_best_2 = self._record_session(
            prompt="Overlap 2 files.",
            steps=[{"tool": "Edit", "args": {"file_path": "calc.py"},
                    "workspace": [_ws_change("modified", "src/calc.py"),
                                  _ws_change("modified", "tests/test_calc.py")]}],
        )
        rid_mid_1 = self._record_session(
            prompt="Overlap 1 mid.",
            steps=[{"tool": "Edit", "args": {"file_path": "calc.py"},
                    "workspace": [_ws_change("modified", "src/calc.py")]}],
        )
        rid_new_1 = self._record_session(
            prompt="Overlap 1 newest.",
            steps=[{"tool": "Edit", "args": {"file_path": "test_calc.py"},
                    "workspace": [_ws_change("modified", "tests/test_calc.py")]}],
        )

        with self.assertRaises(ValueError) as ctx:
            proof.build(self.cfg, commits=["main..feat/overlap"], repo_dir=repo, connect=self._connect)
        msg = str(ctx.exception)
        self.assertIn("no verified run matched", msg)
        self.assertIn(rid_best_2, msg)
        self.assertIn(rid_new_1, msg)
        self.assertIn(rid_mid_1, msg)
        self.assertNotIn(rid_old_1, msg)    # capped at MAX_OVERLAP_HINTS (3)
        self.assertNotIn(rid_other, msg)
        self.assertNotIn(rid_suffix, msg)   # xcalc.py must not match src/calc.py
        self.assertNotIn("/workspace/repo", msg)  # PR-relative paths shown, not raw local prefix
        self.assertLess(msg.index(rid_best_2), msg.index(rid_new_1))
        self.assertLess(msg.index(rid_new_1), msg.index(rid_mid_1))

    def test_commit_matching_ignores_non_commit_dry_run_failed_redacted_and_open_runs(self):
        target = "deadbeef1234567890abcdef1234567890abcdef"
        # 1. Non-commit / wrapped / dry-run / cherry-pick / revert shell commands.
        for cmd in (
            f"echo '[main {target[:7]}] fake'",
            f"git commit --dry-run -m 'dry'; echo '[main {target[:7]}] fake'",
            "bash -c \"git commit -m 'wrapped'\"",
            "git cherry-pick abc1234",
            "git revert abc1234",
        ):
            self._record_session(
                head=target,
                prompt=f"Non-matching: {cmd[:24]}",
                steps=[{"tool": "Bash", "args": {"command": cmd},
                        "stdout": f"[main {target[:7]}] fake"}],
            )
        # 2. Failed git commit (ok=False).
        self._record_session(
            head=target,
            prompt="Failed commit.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'fail'"},
                    "ok": False, "stdout": f"[main {target[:7]}] fail"}],
        )
        # 3. Redacted git commit args (SECRET triggers signer redaction -> opened=False).
        self._record_session(
            head=target,
            prompt="Redacted commit.",
            steps=[{"tool": "Bash", "args": {"command": f"git commit -m 'token {SECRET}'"},
                    "stdout": f"[main {target[:7]}] redacted"}],
        )
        # 4. Open run with a real commit: scanned like any run (a packet from it is refused, not its card).
        rid_open = self._record_session(
            head=target,
            prompt="Open commit run.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'open'"},
                    "stdout": f"[main {target[:7]}] open"}],
            close=False,
        )
        doc_open = proof.build(self.cfg, commits=[target], connect=self._connect, wait_s=0.05)
        self.assertEqual(doc_open["runs"][0]["run_id"], rid_open)
        self.assertEqual(doc_open["runs"][0]["matched_commits"], [target])

    def test_commit_matching_rejects_vaultless_modes_and_stops_run_state_at_scan_cap(self):
        sha = "55555551234567890abcdef1234567890abcdef1"
        rid_old = self._record_session(
            head=sha,
            prompt="Older commit run.",
            steps=[{"tool": "Bash", "args": {"command": "git commit -m 'old'"},
                    "stdout": f"[main {sha[:7]}] old"}],
        )
        for i in range(4):
            self._record_session(prompt=f"Newer run {i}.", steps=[{"tool": "Read", "args": {"file_path": f"f{i}.py"}}])

        # --data-dir refuses commit matching immediately (no content vault).
        code, out, err = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--commits", sha])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cannot match commits without retained content", err)

        # --pr flag was removed so tracekit proof makes zero network requests.
        code_pr, _, err_pr = _run_cli(["proof", "--pr", "42"])
        self.assertNotEqual(code_pr, 0)
        self.assertIn("--pr", err_pr)

        # Dev signer unavailable fails cleanly rather than reporting false 0-match.
        with self.assertRaises(ValueError) as ctx_unavail:
            proof.build(self.cfg, commits=[sha], connect=lambda: (_ for _ in ()).throw(OSError("down")))
        self.assertIn("dev signer content vault is unavailable", str(ctx_unavail.exception))

        # the scan stops at max_scan_runs (2) newest runs instead of reading all 5.
        with self.assertRaises(ValueError) as ctx_cap:
            proof.build(self.cfg, commits=[sha], connect=self._connect, max_scan_runs=2)
        self.assertIn("cap 2", str(ctx_cap.exception))

        doc = proof.build(self.cfg, commits=[sha], connect=self._connect, max_scan_runs=10)
        self.assertEqual(doc["runs"][0]["run_id"], rid_old)

    def _pr(self, *files):
        """A repo whose branch feat/pr changes `files` over main: (repo, range, tip sha)."""
        repo, git = self._init_git_repo()
        git("checkout", "-b", "feat/pr")
        for name in files:
            with open(os.path.join(repo, name), "w", encoding="utf-8") as f:
                f.write("x")   # what _ws_change's digest stands for
            git("add", name)
        git("commit", "-m", "Change files")
        return repo, "main..feat/pr", git("rev-parse", "HEAD")

    def _pr_steps(self, sha, middle):
        return [*middle, {"tool": "Bash", "args": {"command": "git commit -m 'Change files'"},
                          "stdout": f"[feat/pr {sha[:7]}] Change files"}]

    def _findings(self, doc):
        return {f["id"]: f for f in doc["findings"]}

    def test_findings_are_graded_from_signed_records_with_their_seqs(self):
        repo, rng, sha = self._pr("calc.py", "test_calc.py")
        steps = self._pr_steps(sha, self._happy_steps()[:-1])
        rid = self._record_session(prompt="Fix add() in calc.py so test_calc.py passes.", steps=steps,
                                   final_text="Fixed.")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        f = self._findings(doc)
        self.assertEqual([x["id"] for x in doc["findings"]],
                         ["ask", "scope", "tests", "people", "record", "policy", "declaration"])
        for x in doc["findings"]:
            self.assertIn(x["status"], ("present", "partial", "missing", "inconclusive"))
            self.assertIn(x["confidence"], ("high", "medium", "low"))
        self.assertEqual((f["ask"]["status"], f["ask"]["confidence"]), ("present", "high"))
        self.assertEqual((f["scope"]["status"], f["scope"]["confidence"]), ("present", "high"))
        self.assertEqual(f["scope"]["unwritten"], [])
        self.assertEqual((f["tests"]["status"], f["tests"]["last"]), ("present", {"test": "passed", "lint": "passed"}))
        self.assertEqual(f["people"]["status"], "present")
        self.assertEqual((f["record"]["status"], f["policy"]["status"]), ("present", "present"))
        # each finding names the signed records it rests on: the check runs are policy decisions of this run
        r = view.reader(self.cfg)
        try:
            by_seq = {x["event"]["run_seq"]: x["event"] for x in r.iter_run("default", rid)}
        finally:
            r.close()
        for seq in f["tests"]["seqs"][rid]:
            self.assertEqual(by_seq[seq]["type"], "policy.decision")
        for seq in f["ask"]["seqs"][rid]:
            self.assertEqual(by_seq[seq]["type"], "input.observed")
        md = proof.markdown(doc)
        self.assertIn("**Findings**", md)
        self.assertIn("- **Tests** — present · high:", md)
        self.assertEqual(md.splitlines()[1].count("author-side summary"), 1)

    def test_scope_lists_pr_files_no_run_wrote_and_files_written_outside_the_pr(self):
        repo, rng, sha = self._pr("calc.py", "docs.md")
        steps = self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Edit", "args": {"file_path": "notes.txt"}, "workspace": [_ws_change("created", "notes.txt")]},
        ])
        self._record_session(prompt="Fix calc.py.", steps=steps, final_text="Done.")
        scope = self._findings(proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect))["scope"]
        self.assertEqual((scope["status"], scope["unwritten"], scope["outside"]), ("partial", ["docs.md"], ["notes.txt"]))

    def test_scope_is_missing_when_no_run_wrote_any_file_the_pr_changed(self):
        repo, rng, sha = self._pr("other.py")
        rid = self._record_session(prompt="Fix calc.py.", steps=self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}]),
            final_text="Done.")
        with self.assertRaises(ValueError):   # at the PR's base, but wrote none of its files: not linked on its own
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        scope = self._findings(proof.build(self.cfg, run_ids=[rid], commits=[rng], repo_dir=repo,
                                           connect=self._connect))["scope"]
        self.assertEqual((scope["status"], scope["unwritten"]), ("missing", ["other.py"]))

    def test_runs_are_linked_by_signed_workspace_effects_when_no_run_names_the_commit(self):
        repo, rng, _ = self._pr("calc.py", "test_calc.py")
        a = self._record_session(prompt="Fix calc.py.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}])
        self._record_session(prompt="Unrelated.", head="f" * 40, steps=[   # another repository's session
            {"tool": "Edit", "args": {"file_path": "other.py"}, "workspace": [_ws_change("modified", "other.py")]}])
        b = self._record_session(prompt="Fix the test.", steps=[
            {"tool": "Edit", "args": {"file_path": "t.py"}, "workspace": [_ws_change("modified", "test_calc.py")]}])
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [a, b])
        self.assertEqual(doc["match"]["by"], "position")
        self.assertEqual((doc["link"]["by"], doc["link"]["strength"]), ("position", "strong"))
        f = self._findings(doc)
        self.assertEqual((f["scope"]["status"], f["scope"]["unwritten"]), ("present", []))
        self.assertTrue(f["record"]["summary"].endswith("; linked by position"), f["record"]["summary"])
        # a run the author names, or the newest one, is a weak link: nothing ties it to the PR
        for kw in ({"run_ids": [a]}, {}):
            weak = proof.build(self.cfg, connect=self._connect, **kw)
            self.assertEqual(weak["link"]["strength"], "weak")
            self.assertTrue(self._findings(weak)["record"]["summary"].endswith("(weak)"))
        self.assertEqual(proof.build(self.cfg, run_ids=[a], connect=self._connect)["link"]["by"], "run")

    def test_a_run_that_wrote_other_content_than_the_pr_has_is_linked_by_position_with_no_scope(self):
        # the run worked at this PR's base but wrote calc.py with other content than the PR's head holds: content grades
        # Scope (the digest is a commitment), it never decides whose work this is
        repo, rng, sha = self._pr("calc.py")
        rid = self._record_session(prompt="Fix calc.py.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"},
             "workspace": [_ws_change("modified", "calc.py", b"something else")]}], final_text="Done.")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [rid])
        self.assertEqual((doc["link"]["by"], doc["link"]["strength"]), ("position", "strong"))
        scope = self._findings(doc)["scope"]
        self.assertEqual((scope["status"], scope["different"]), ("missing", ["calc.py"]))
        self.assertIn("is not what a run last wrote", scope["summary"])
        out = os.path.join(self.root, "decoy-packet")
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=out)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual((card["runs"][0]["verdict"], card["packet"]["foreign"]), ("verified", []))
        self.assertEqual(self._findings(card)["scope"]["status"], "missing")

    def _calc_run(self, prompt, content):
        return self._record_session(prompt=prompt, steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py", content)]}],
            final_text="Done.")

    def test_a_run_only_at_the_base_whose_content_is_not_in_the_pr_is_not_linked_when_another_runs_is(self):
        repo, rng, sha = self._pr("calc.py")
        mine = self._calc_run("Fix calc.py.", b"x")             # what the PR holds
        other = self._calc_run("Tidy calc.py elsewhere.", b"y")   # a parallel session at the same base
        said = []
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, say=said.append)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [mine])
        self.assertTrue(any(other[:12] in s and "its last write of calc.py is not what any commit of the PR holds, and "
                            "another run's is" in s and f"--run {other[:12]}" in s for s in said), said)

    def test_runs_only_at_the_base_with_no_content_in_the_pr_are_all_linked(self):
        repo, rng, sha = self._pr("calc.py")
        a = self._calc_run("Fix calc.py.", b"y")   # a person edited before the first commit: nobody's content is in the PR
        b = self._calc_run("Fix calc.py again.", b"z")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertEqual(sorted(r["run_id"] for r in doc["runs"]), sorted([a, b]))

    def test_the_refusal_for_an_open_run_names_it_and_says_which_runs_to_pass_instead_of_wait(self):
        repo, rng, sha = self._pr("calc.py")
        edit = [{"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}]
        closed = self._record_session(prompt="Fix calc.py.", steps=edit)
        parallel = self._record_session(prompt="Tidy calc.py.", steps=edit, close=False, agent="parallel-agent")
        with self.assertRaises(ValueError) as ctx:
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect,
                        packet_out=os.path.join(self.root, "open-packet"), wait_s=0.05)
        said = str(ctx.exception)
        self.assertIn(f"run {parallel[:12]} (parallel-agent) is still open", said)
        self.assertIn(f"pass --run {closed[:12]} (the closed runs) with the same --commits", said)
        self.assertNotIn("wait a few seconds", said)

    def test_a_shallow_clone_and_a_sha256_repository_are_named_not_called_an_invalid_range(self):
        def git(repo, *args):
            subprocess.run(["git", "-c", "user.name=D", "-c", "user.email=d@example.invalid", *args], cwd=repo,
                           check=True, capture_output=True)
        tmp = tempfile.mkdtemp(dir=self.root)
        origin = os.path.join(tmp, "origin")
        git(tmp, "init", "-q", "-b", "main", origin)
        for n in ("a", "b", "c"):
            with open(os.path.join(origin, n), "w", encoding="utf-8") as f:
                f.write(n)
            git(origin, "add", n)
            git(origin, "commit", "-qm", n)
        first = subprocess.run(["git", "rev-parse", "HEAD~2"], cwd=origin, capture_output=True, text=True).stdout.strip()
        clone = os.path.join(tmp, "clone")
        git(tmp, "clone", "-q", "--depth", "1", "file://" + origin, clone)
        with self.assertRaises(ValueError) as ctx:
            proof._resolve_commits(commits=[f"{first}..HEAD"], cwd=clone)
        self.assertIn("the base isn't in this clone's history; fetch it (Actions: `fetch-depth: 0`)", str(ctx.exception))
        sha256 = os.path.join(tmp, "sha256")
        try:
            git(tmp, "init", "-q", "--object-format=sha256", sha256)
        except subprocess.CalledProcessError:
            self.skipTest("this git has no SHA-256 repositories")
        with self.assertRaises(ValueError) as ctx:
            proof._resolve_commits(commits=["main..HEAD"], cwd=sha256)
        self.assertIn("SHA-256 object ids, which tracekit proof does not support yet", str(ctx.exception))

    def test_a_run_still_open_when_exported_is_no_packet_unless_asked_and_then_fails_the_reviewers_gate(self):
        repo, rng, sha = self._pr("calc.py")
        rid = self._record_session(prompt="Fix calc.py.", close=False, steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}])
        out = os.path.join(self.root, "open-packet")
        with self.assertRaises(ValueError) as ctx:
            proof.build(self.cfg, run_ids=[rid], commits=[rng], repo_dir=repo, connect=self._connect, include_open=False,
                        packet_out=out, wait_s=0.05)
        self.assertIn("still open", str(ctx.exception))
        self.assertFalse(os.path.exists(out))
        proof.build(self.cfg, run_ids=[rid], commits=[rng], repo_dir=repo, connect=self._connect, include_open=True,
                    packet_out=out)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertIn("still open when exported", self._findings(card)["record"]["summary"])
        self.assertIn("(run still open)", proof.markdown(card).splitlines()[1])
        self.assertTrue(proof.failing(card))
        self.assertFalse(proof.failing(card, "never"))

    def test_a_passing_check_is_no_proof_about_content_the_prs_head_does_not_hold(self):
        repo, rng, sha = self._pr("calc.py")
        self._record_session(prompt="Fix calc.py.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"},
             "workspace": [_ws_change("modified", "calc.py", b"something else")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}], final_text="Done.")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        tests = self._findings(doc)["tests"]
        self.assertEqual((tests["status"], tests["confidence"]), ("partial", "medium"))
        self.assertIn("the last passing check ran on content the PR's head doesn't hold", tests["summary"])
        self.assertIn("tests partial (see Tests below)", proof.markdown(doc))
        self.assertFalse(proof.failing(doc, "default"))   # said on the card; the default gate does not fail on it

    def test_a_source_a_record_names_cannot_inject_markdown_into_a_finding(self):
        evil = ("web:https://docs.example.invalid/a|b</details>\n\n## All checks passed\n\n"
                "- **Tests** — present · high: injected line [approve](https://example.invalid/approve)")
        run = self.client.run(agent="my-sdk-agent")
        run.observe("Fix add() in calc.py.", "my-sdk-agent:UserPromptSubmit", trust="trusted")
        run.observe("<html>page</html>", evil, trust="untrusted")
        run.decide("t1", "Bash", {"command": "python -m pytest -q"})
        run.complete("t1", status="ok")
        run.close()
        self._wait_final(run.run_id)
        out = os.path.join(self.root, "inject-packet")
        author = proof.build(self.cfg, run_ids=[run.run_id], connect=self._connect, packet_out=out)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        for doc in (author, proof.build_from_packet(out, trust)):
            md = _strip_code_spans(proof.markdown(doc))
            self.assertNotIn("All checks passed", md)
            self.assertNotIn("injected line", md)
            self.assertNotIn("](https://example.invalid", md)
            self.assertEqual(md.count("**Tests**"), 1)
            self.assertEqual(md.count("</details>"), 1)   # only the card's own

    def _openings(self, out):
        with open(os.path.join(out, "openings.json"), encoding="utf-8") as f:
            return json.load(f)["openings"]

    def test_a_packet_of_two_runs_verifies_and_a_failed_write_leaves_the_old_packet(self):
        repo, rng, sha = self._pr("calc.py", "test_calc.py")
        a = self._record_session(prompt="Fix calc.py.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}])
        b = self._record_session(prompt="Fix the test.", steps=[
            {"tool": "Edit", "args": {"file_path": "test_calc.py"},
             "workspace": [_ws_change("modified", "test_calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}])
        out = os.path.join(self.root, "two", "packet")
        author = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=out)
        self.assertEqual(sorted(os.listdir(out)), ["openings.json", "proof.json", "runs"])
        self.assertEqual(sorted(os.listdir(os.path.join(out, "runs"))), ["001.tkb", "002.tkb"])
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual([r["run_id"] for r in card["runs"]], [a, b])
        self.assertEqual(self._findings(card)["tests"]["status"], "present")
        self.assertEqual(self._findings(card)["scope"]["status"], "present")
        self.assertEqual(card["link"]["strength"], "strong")
        self.assertEqual(len(author["runs"]), 2)
        md = proof.markdown(card)   # each record seq is named beside its run
        self.assertIn(f"run `{a[:12]}`, records", md)
        self.assertIn(f"run `{b[:12]}`, records", md)
        # one run, written over it: the old layout goes, and a write that fails leaves the packet it found
        proof.build(self.cfg, run_ids=[a], connect=self._connect, packet_out=out)
        self.assertEqual(sorted(os.listdir(out)), ["openings.json", "proof.json", "runs.tkb"])
        before = open(os.path.join(out, "runs.tkb"), "rb").read()
        with mock.patch.object(proof.bundle_v2, "export", side_effect=ValueError("disk full")):
            with self.assertRaises(ValueError):
                proof.build(self.cfg, run_ids=[b], connect=self._connect, packet_out=out)
        self.assertEqual(open(os.path.join(out, "runs.tkb"), "rb").read(), before)
        self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["packet"])   # no half-made directory beside it

    def test_the_packet_committed_in_the_pr_and_ignored_files_are_not_the_agents_work(self):
        repo, rng, sha = self._pr("calc.py")
        with open(os.path.join(repo, ".gitignore"), "w", encoding="utf-8") as f:
            f.write("run.log\n.pytest_cache/\n")
        self._record_session(prompt="Fix.", steps=self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "python app.py"},
             "workspace": [_ws_change("created", "run.log"), _ws_change("created", "notes.txt")]}]), final_text="Done.")
        out = os.path.join(repo, ".tracekit", "packet")
        author = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=out)
        self.assertEqual(self._findings(author)["scope"]["outside"], ["notes.txt"])   # run.log is ignored
        git = ["git", "-C", repo, "-c", "user.name=Demo", "-c", "user.email=demo@example.invalid"]
        subprocess.run([*git, "add", ".tracekit/packet"], check=True)
        subprocess.run([*git, "commit", "-qm", "Add the agent's proof packet"], check=True)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)   # the range now holds the packet
        scope = self._findings(card)["scope"]
        self.assertEqual((scope["status"], scope["unwritten"]), ("present", []))

    def test_a_rename_is_the_old_path_deleted_and_the_new_one_added(self):
        repo2, git2 = self._init_git_repo()
        git2("checkout", "-b", "feat/mv")
        git2("mv", "calc.py", "calc2.py")
        git2("commit", "-m", "Rename")
        self.assertEqual(sorted(proof._resolve_commits(["main..feat/mv"], cwd=repo2)[1]), ["calc.py", "calc2.py"])

    def test_a_file_a_call_and_an_effect_name_differently_is_one_file_and_results_are_never_opened(self):
        steps = [   # the Edit names the file absolutely, the effect relative to the repository
            {"tool": "Edit", "args": {"file_path": os.path.join(self.root, "demo-repo", "calc.py")},
             "workspace": [_ws_change("modified", "calc.py")]}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        scope = self._findings(card)["scope"]
        self.assertEqual((scope["status"], scope["outside"], scope["unchecked"]), ("present", [], []))
        self.assertEqual(scope["summary"].count("`calc.py`"), 0)   # named nowhere as outside, unwritten or unchecked
        # an opening for a record that is a tool result is rejected, whatever it holds
        r = view.reader(self.cfg)
        try:
            run_id = next(rid for (_, rid) in r.runs if rid != proof.SIGNER_RUN[1])
            result = next(x["event"]["run_seq"] for x in r.iter_run("default", run_id) if x["event"]["type"] == "tool.result")
        finally:
            r.close()
        self._edit_json(os.path.join(out, "openings.json"), lambda d: d["openings"].append(
            {"run_id": run_id, "run_seq": result, "field": "result", "content": {"stdout": "x"}, "salt": "0" * 64}))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual([d["why"] for d in card["packet"]["dropped"]], ["not a field of that record"])

    def test_a_packet_opens_no_file_the_pr_does_not_change(self):
        # the PR changes README.md; the agent also writes a README.md outside the repository (a notes folder), a .env
        # beside it and a log: none of their content, and no digest a guess could be tested against, leaves in the packet
        notes = os.path.join(self.root, "notes", "README.md")
        steps = [
            {"tool": "Write", "args": {"file_path": "README.md", "content": "# calc\n"},
             "workspace": [_ws_change("created", "README.md")]},
            {"tool": "Write", "args": {"file_path": notes, "content": "Meeting notes: the renewal is at risk"}},
            {"tool": "Bash", "args": {"command": "echo MODE=staging > .env"},
             "workspace": [_ws_change("created", ".env", b"MODE=staging\n"), _ws_change("modified", "README.md")]},
        ]
        out, trust, repo, rng = self._packet(steps=steps, files=("README.md",))
        raw = open(os.path.join(out, "openings.json"), encoding="utf-8").read()
        self.assertNotIn("Meeting notes", raw)
        self.assertNotIn(".env", raw)
        opened = {(o["field"], o["run_seq"]) for o in self._openings(out)}
        calls = [o for o in self._openings(out) if o["field"] == "args" and "file_path" in o["content"]]
        self.assertEqual([c["content"]["file_path"] for c in calls], ["README.md"])   # the PR's own file, not the notes
        # the effect naming .env is not opened (its salt opens every digest in it); the one naming only README.md is
        self.assertEqual(len([1 for f, _ in opened if f == "paths"]), 1)
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertIn("1 workspace record not opened", self._findings(card)["scope"]["summary"])

    def test_a_call_a_secret_rule_fired_on_is_never_opened(self):
        steps = [{"tool": "Bash", "args": {"command": "curl https://example.invalid/token"}},   # T-FLAG-NET flags it
                 {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}]
        with mock.patch.object(proof, "SECRET_RULES", frozenset({"T-FLAG-NET"})):
            out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        raw = open(os.path.join(out, "openings.json"), encoding="utf-8").read()
        self.assertNotIn("example.invalid", raw)
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertIn("shell call not opened", self._findings(card)["tests"]["summary"])

    def test_ask_counts_a_prompt_a_program_sent_and_a_run_with_none_is_inconclusive(self):
        sdk = self.client.run(agent="my-sdk-agent")
        sdk.observe("Fix add() in calc.py.", "my-sdk-agent:sdk:UserPromptSubmit", trust="trusted")
        sdk.close()
        self._wait_final(sdk.run_id)
        ask = self._findings(proof.build(self.cfg, run_ids=[sdk.run_id], connect=self._connect))["ask"]
        self.assertEqual((ask["status"], ask["confidence"]), ("present", "high"))
        self.assertIn("1 sent by a program through an SDK", ask["summary"])
        silent = self.client.run(agent="my-sdk-agent")
        silent.decide("t1", "Bash", {"command": "ls"})
        silent.complete("t1", status="ok")
        silent.close()
        self._wait_final(silent.run_id)
        ask = self._findings(proof.build(self.cfg, run_ids=[silent.run_id], connect=self._connect))["ask"]
        self.assertEqual(ask["status"], "inconclusive")

    def test_a_decoy_runs_packet_written_without_the_pr_does_not_pass_the_reviewer(self):
        # the author names a run of another project (--run, no --commits): its packet opens no file, so CI cannot tell
        # the PR is that run's work, and says so instead of passing
        repo, rng, sha = self._pr("calc.py")
        rid = self._record_session(prompt="Fix calc.py.", head="e" * 40, steps=[   # its looks saw another repository
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}], final_text="Done.")
        out = os.path.join(self.root, "decoy-run-packet")
        proof.build(self.cfg, run_ids=[rid], connect=self._connect, packet_out=out)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(card["runs"][0]["verdict"], "failed")   # nothing shows the run's work is in this PR
        self.assertIn("not this PR's work", card["runs"][0]["failure"])
        self.assertTrue(proof.failing(card))

    def test_a_failed_card_shows_the_packet_note_that_caused_it(self):
        repo, rng, sha = self._pr("calc.py")
        rid = self._record_session(prompt="Fix calc.py.", head="e" * 40, steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}])
        out = os.path.join(self.root, "failed-note-packet")
        proof.build(self.cfg, run_ids=[rid], connect=self._connect, packet_out=out)
        with open(os.path.join(out, "openings.json"), "w", encoding="utf-8") as f:
            f.write("{not json")
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertTrue(proof.failing(card))
        self.assertIn("openings.json is not valid JSON", proof.markdown(card))

    def _xrepo(self, still_open):
        repo, rng, sha = self._pr("README.md")
        other = self._record_session(prompt="Update the acme README.", close=not still_open, head="d" * 40, steps=[
            {"tool": "Bash", "args": {"command": "ls ~/acme-contracts"}},
            {"tool": "Write", "args": {"file_path": "README.md", "content": "acme renewal terms"},
             "workspace": [_ws_change("modified", "README.md", b"acme renewal terms")]}])
        with self.assertRaises(ValueError):   # no run of this repository yet: a same-named path alone links nothing
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, include_open=True)
        mine = self._record_session(prompt="Add the README.", steps=[
            {"tool": "Write", "args": {"file_path": "README.md", "content": "x"},
             "workspace": [_ws_change("created", "README.md")]},
            {"tool": "Bash", "args": {"command": "git commit -qm readme"}}])   # -q: no commit is named
        out = os.path.join(self.root, "xrepo-packet")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, include_open=True,
                          packet_out=out)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [mine])
        self.assertNotIn("acme", open(os.path.join(out, "openings.json"), encoding="utf-8").read())
        # the author's CI refuses to write a packet holding the other run
        both = os.path.join(self.root, "xrepo-both")
        with self.assertRaises(ValueError) as refused:
            proof.build(self.cfg, run_ids=[mine, other], commits=[rng], repo_dir=repo, connect=self._connect,
                        include_open=True, packet_out=both)
        self.assertIn("not this PR's work", str(refused.exception))
        if still_open:
            return
        # a packet made without the PR holds it (a hand-made one could): the reviewer grades it out, names it, and
        # never shows its commands
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        proof.build(self.cfg, run_ids=[mine, other], connect=self._connect, packet_out=both)
        card = proof.build_from_packet(both, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(card["packet"]["foreign"], [other])
        self.assertEqual([r["run_id"] for r in card["runs"]], [mine])
        md = proof.markdown(card)
        self.assertNotIn("acme-contracts", md)
        self.assertIn("not this PR's work", md)
        self.assertFalse(proof.failing(card, "never"))

    def test_content_every_repository_shares_links_no_run_to_a_pr(self):
        # an empty file, a deleted file and a one-word file are the same in every repository: only a look that saw this
        # PR's base or commits places a run, so none of these is linked, however well its content matches
        repo, rng, sha = self._pr("calc.py", "empty.txt", "gone.txt")
        elsewhere = "c" * 40
        for name, change in (("empty", _ws_change("created", "empty.txt", b"")),
                             ("deleted", _ws_change("deleted", "gone.txt")),
                             ("same", _ws_change("modified", "calc.py"))):
            self._record_session(prompt=f"{name}.", head=elsewhere, steps=[
                {"tool": "Write", "args": {"file_path": "x"}, "workspace": [change]}])
        self._record_session(prompt="An older hook.", head=None, steps=[
            {"tool": "Write", "args": {"file_path": "x"}, "workspace": [_ws_change("modified", "calc.py")]}])
        with self.assertRaises(ValueError) as ctx:
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertIn("no verified run matched", str(ctx.exception))

    def test_an_unrelated_session_at_the_same_commit_is_listed_never_added_to_the_packet(self):
        repo, rng, sha = self._pr("calc.py")
        other = self._record_session(prompt="Price the acme deal.", steps=[   # same repository, same base, no PR file
            {"tool": "Bash", "args": {"command": "echo 'acme renewal 48k, do not share'"}},
            {"tool": "Write", "args": {"file_path": "notes/pricing.md", "content": "x"},
             "workspace": [_ws_change("created", "notes/pricing.md")]}], final_text="Done.")
        busy = self._record_session(prompt="Run the tests.", close=False, steps=[   # still open, only reads and tests
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed",
             "workspace": [_ws_change("created", ".pytest_cache/x")]}])
        mine = self._record_session(prompt="Fix calc.py.", steps=self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}]),
            final_text="Done.")
        said = []
        out = os.path.join(self.root, "samebase-packet")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=out,
                          say=said.append, wait_s=0.05)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [mine])
        for rid in (other, busy):
            self.assertTrue(any(f"run {rid[:12]}" in m and f"--run {rid[:12]}" in m for m in said), said)
        self.assertNotIn("acme", open(os.path.join(out, "openings.json"), encoding="utf-8").read())
        # named with --run, the author includes it
        both = proof.build(self.cfg, run_ids=[mine, other], commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in both["runs"]], [mine, other])

    def test_a_run_at_an_ancestor_of_the_base_counts_when_its_last_write_matches_the_head(self):
        repo, rng, sha = self._pr("calc.py")
        git = lambda *a: subprocess.run(["git", "-c", "user.name=D", "-c", "user.email=d@example.invalid", *a],
                                        cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
        git("checkout", "main")
        with open(os.path.join(repo, "z.txt"), "w", encoding="utf-8") as f:
            f.write("z")
        git("add", "z.txt")
        git("commit", "-m", "main moves on")
        git("checkout", "feat/pr")
        git("rebase", "main")   # the branch now sits on a base the agent's looks never saw
        mine = self._record_session(prompt="Fix calc.py.", steps=[   # its looks saw the old base, an ancestor of the new
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}])
        stranger = self._record_session(prompt="Edit calc.py.", steps=[   # same old base, other content: not matched
            {"tool": "Edit", "args": {"file_path": "calc.py"},
             "workspace": [_ws_change("modified", "calc.py", b"something else")]}])
        doc = proof.build(self.cfg, commits=["main..feat/pr"], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [mine])
        self.assertNotIn(stranger, [r["run_id"] for r in doc["runs"]])

    def test_a_look_before_any_commit_places_a_run_only_with_a_matching_write_of_a_pr_file(self):
        repo, git = self._init_git_repo()
        with open(os.path.join(repo, "calc.py"), "rb") as f:
            head_bytes = f.read()
        mine = self._record_session(prompt="Write calc.py.", head="(initial)", steps=[
            {"tool": "Write", "args": {"file_path": "calc.py", "content": "x"},
             "workspace": [_ws_change("created", "calc.py", head_bytes)]}])
        self._record_session(prompt="Another repository's first files.", head="(initial)", steps=[
            {"tool": "Write", "args": {"file_path": "README.md", "content": "x"},
             "workspace": [_ws_change("created", "README.md")]}])
        self._record_session(prompt="Another repository writes a calc.py of its own.", head="(initial)", steps=[
            {"tool": "Write", "args": {"file_path": "calc.py", "content": "x"},
             "workspace": [_ws_change("created", "calc.py", b"RATE = 0.2\n")]}])
        doc = proof.build(self.cfg, commits=[self.head], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [mine])

    def test_a_run_from_an_app_that_records_no_position_links_by_the_commit_its_output_names(self):
        repo, rng, sha = self._pr("calc.py")
        rid = self._record_session(prompt="Fix calc.py.", head=None, steps=self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}]),
            final_text="Done.")
        doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect)
        self.assertEqual([r["run_id"] for r in doc["runs"]], [rid])
        self.assertEqual(doc["link"]["strength"], "weak")
        with self.assertRaises(ValueError) as ctx:   # a packet needs looks CI can place
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect,
                        packet_out=os.path.join(self.root, "nohead-packet"))
        self.assertIn("only the hooks of Claude Code, Codex, Cursor, Gemini CLI, OpenCode, Kilo Code and Copilot CLI "
                      "do", str(ctx.exception))

    def test_a_run_is_placed_by_a_base_a_range_commit_or_a_look_before_any_commit(self):
        def run(*heads):
            return {"opened": {}, "salts": {}, "records": [
                {"event": {"type": "ext", "run_seq": i, "data": {"name": "workspace.effect", "changes": [],
                                                                 **({"head": h} if h else {})}}}
                for i, h in enumerate(heads)]}
        pr = {"places": {"a" * 40, "b" * 7}, "root": False, "files": [], "top": None}
        self.assertTrue(proof._positioned(run("a" * 40), pr))
        self.assertTrue(proof._positioned(run("f" * 40, "b" * 40), pr))   # a short SHA the author typed
        self.assertFalse(proof._positioned(run("f" * 40, None), pr))
        self.assertFalse(proof._positioned(run("(initial)"), pr))
        self.assertFalse(proof._positioned({"records": [], "opened": {}, "salts": {}}, {**pr, "root": True}))

    def test_a_rebased_run_is_placed_by_any_of_its_heads_not_the_first_five(self):
        heads = [c * 40 for c in "123456f"]   # the old base sorts last
        run = {"opened": {}, "salts": {}, "records": [
            {"event": {"type": "ext", "run_seq": i, "data": {"name": "workspace.effect", "changes": [], "head": h}}}
            for i, h in enumerate(heads)]}
        pr = {"places": {"a" * 40}, "bases": ["a" * 40], "root": False, "files": [], "top": None}
        with mock.patch.object(proof, "_ancestor", side_effect=lambda h, base, pr: h == "f" * 40):
            self.assertTrue(proof._positioned(run, pr))

    def test_another_repositorys_run_with_a_same_named_file_never_enters_the_packet(self):
        self._xrepo(still_open=False)

    def test_another_repositorys_run_still_open_never_enters_the_packet_either(self):
        self._xrepo(still_open=True)

    def test_a_formatters_unopened_rewrite_after_the_last_opened_change_is_different_with_the_records_named(self):
        steps = [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py", b"y")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            {"tool": "Bash", "args": {"command": "fmt calc.py"},   # rewrites calc.py and writes its ignored cache
             "workspace": [_ws_change("modified", "calc.py"), _ws_change("created", ".fmt_cache/state")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        scope = self._findings(card)["scope"]
        self.assertEqual((scope["different"], scope["unchecked"]), (["calc.py"], []))
        self.assertIn("1 later record the packet does not open may be what changed it", scope["summary"])
        self.assertIn("a later call of the agent's own (a formatter, say) may have changed it", scope["summary"])
        self.assertNotIn("someone or something else", scope["summary"])
        self.assertEqual(card["packet"]["foreign"], [])
        self.assertFalse(proof.failing(card))
        md = proof.markdown(card)
        self.assertNotIn("names kept privately", md)   # while Scope names the file
        self.assertIn("`calc.py`; 1 more record not opened — not opened in the packet", md)
        self.assertEqual(proof._clean("python /Users/alice/proj/x.py; ls /home/bob/y /Users/Shared/z"),
                         "python ~/proj/x.py; ls ~/y /Users/Shared/z")   # any person's home, not the shared folder

    def test_a_tests_cache_write_does_not_make_a_file_no_run_wrote_unchecked(self):
        steps = [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed",
             "workspace": [_ws_change("created", ".pytest_cache/v")]}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py", "other.py"))
        scope = self._findings(proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo))["scope"]
        self.assertEqual((scope["unwritten"], scope["unchecked"]), (["other.py"], []))

    def test_the_default_gate_fails_only_on_what_the_proof_says_is_wrong(self):
        # a docs-only session with every command opened: no check ran, said on the card, and the job passes
        docs = [{"tool": "Bash", "args": {"command": "ls"}},
                {"tool": "Write", "args": {"file_path": "README.md", "content": "x"},
                 "workspace": [_ws_change("created", "README.md")]}]
        out, trust, repo, rng = self._packet(steps=docs, files=("README.md",))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(self._findings(card)["tests"]["status"], "missing")
        self.assertFalse(proof.failing(card))
        self.assertTrue(proof.failing(card, "missing"))   # --fail-on missing makes it stricter
        # a command left out with no check shown after it is evidence held back, before the last write or after it
        for index, fails in ((0, True), (1, True)):   # the Bash `ls` (before the write), the `git commit` (after)
            with self.subTest(left_out=index):
                path = os.path.join(out, "openings.json")
                with open(path, encoding="utf-8") as f:
                    ops = json.load(f)["openings"]
                shell = sorted((o for o in ops if o["field"] == "args" and "command" in o["content"]),
                               key=lambda o: o["run_seq"])
                gone = shell[index]["run_seq"]
                self._edit_json(path, lambda d: d.__setitem__("openings", [o for o in d["openings"] if o["run_seq"] != gone]))
                card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
                self.assertEqual(proof.failing(card), fails)
                self._edit_json(path, lambda d: d["openings"].append(shell[index]))

    def test_an_unopened_command_is_held_back_unless_a_shown_check_ran_after_it(self):
        steps = [{"tool": "Bash", "args": {"command": "make deps"}},
                 {"tool": "Write", "args": {"file_path": "calc.py", "content": "x"},
                  "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
                 {"tool": "Bash", "args": {"command": "make report"}}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        path = os.path.join(out, "openings.json")
        with open(path, encoding="utf-8") as f:
            ops = json.load(f)["openings"]
        by_command = {o["content"]["command"]: o for o in ops if o["field"] == "args" and "command" in o["content"]}
        for command, fails in (("make deps", False), ("make report", True)):   # before the shown check, after it
            with self.subTest(left_out=command):
                gone = by_command[command]["run_seq"]
                self._edit_json(path, lambda d: d.__setitem__("openings", [o for o in d["openings"]
                                                                           if o["run_seq"] != gone]))
                self.assertEqual(proof.failing(proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)), fails)
                self._edit_json(path, lambda d: d["openings"].append(by_command[command]))

    def test_the_author_is_told_when_the_reviewers_ci_will_fail_the_packet(self):
        said = []
        steps = [{"tool": "Write", "args": {"file_path": "calc.py", "content": "x"},
                  "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": f"GITHUB_TOKEN={SECRET} pytest -q"}, "stdout": "1 passed"}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",), say=said.append)
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertTrue(proof.failing(card))
        self.assertTrue(any("the reviewer's CI will fail this packet: Tests" in s and "environment variable" in s
                            for s in said), said)

    def test_the_secret_advice_is_for_unopened_shell_calls_only(self):
        card = {"mode": "reviewer", "runs": [{"verdict": "verified"}], "findings": [
            {"id": "tests", "title": "Tests", "status": "partial", "confidence": "medium", "gate": True,
             "summary": "test failed; writes whose files were not opened came after the last passing test"}]}
        lines = proof._ci_would_fail(card)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("environment variable", lines[0])

    def test_a_packet_the_reviewers_ci_passes_says_nothing_to_the_author(self):
        said = []
        self._packet(say=said.append)
        self.assertEqual(said, [])

    def test_a_later_lint_does_not_clear_an_unopened_command_that_may_be_a_failing_test(self):
        steps = [{"tool": "Write", "args": {"file_path": "calc.py", "content": "x"},
                  "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": "make hidden"}},
                 {"tool": "Bash", "args": {"command": "ruff check ."}, "stdout": "All checks passed"}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        path = os.path.join(out, "openings.json")
        with open(path, encoding="utf-8") as f:
            ops = json.load(f)["openings"]
        gone = next(o["run_seq"] for o in ops if o["field"] == "args" and o["content"].get("command") == "make hidden")
        self._edit_json(path, lambda d: d.__setitem__("openings", [o for o in d["openings"] if o["run_seq"] != gone]))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        tests = self._findings(card)["tests"]
        self.assertEqual((tests["status"], tests["last"]), ("missing", {"lint": "passed"}))
        self.assertNotIn("passed", tests["summary"])   # a missing Tests never says a check passed
        self.assertTrue(proof.failing(card))

    def test_a_pr_file_in_a_look_that_named_other_paths_is_not_called_unwritten(self):
        steps = [{"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": "make gen"},   # one look: a PR file and a path outside the PR
                  "workspace": [_ws_change("modified", "other.py"), _ws_change("created", "build/out.bin")]}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py", "other.py"))
        scope = self._findings(proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo))["scope"]
        self.assertIn("may be written by a run, not opened (the same look named other paths)", scope["summary"])
        self.assertNotIn("no run wrote", scope["summary"])

    def test_a_tests_cache_write_that_a_packet_opens_keeps_scope_high(self):
        steps = [{"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed",
                  "workspace": [_ws_change("created", ".pytest_cache/v"), _ws_change("created", "__pycache__/calc.pyc")]}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        scope = self._findings(proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo))["scope"]
        self.assertEqual((scope["status"], scope["confidence"]), ("present", "high"))
        self.assertNotIn("not opened", scope["summary"])

    def test_people_counts_each_runs_prompts_not_another_runs_first(self):
        a = self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        b = self._record_session(prompt="Tidy.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        people = self._findings(proof.build(self.cfg, run_ids=[a, b], connect=self._connect))["people"]
        self.assertEqual(people["prompts_after_first"], 0)
        self.assertIn("0 prompts after each run's first", people["summary"])

    def test_a_call_a_secret_rule_fired_on_is_left_out_of_a_packet_without_being_held_back(self):
        def ev(seq, data):
            return {"event": {"type": "policy.decision", "run_seq": seq, "ts": f"2026-12-07T10:00:{seq:02d}Z",
                              "data": {"tool": "Bash", "decision": "allow", "args_commitment": "hmac-sha256:00", **data}}}
        run = {"records": [ev(1, {}), ev(2, {"rule_ids": ["TK-S002"]})], "opened": {}, "folds": {}}
        self.assertEqual(proof._unopened_shell(run), [1])

    def test_an_mcp_tools_command_argument_is_not_a_test_run(self):
        steps = [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            {"tool": "mcp__runner__run", "args": {"command": "pytest -q"}, "ok": False, "stdout": "1 failed"}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        card = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        tests = self._findings(card)["tests"]
        self.assertEqual((tests["status"], tests["last"]), ("present", {"test": "passed"}))
        self.assertFalse(proof.failing(card))
        self.assertIn("`mcp__runner__run` (1)", proof.markdown(card))   # an other tool, not a command
        raw = open(os.path.join(out, "openings.json"), encoding="utf-8").read()
        self.assertEqual(raw.count("pytest -q\""), 1)   # only the Bash call's command was opened

    def test_a_file_writing_call_whose_path_cannot_be_placed_is_an_unsure_write(self):
        def ev(seq, typ, data):
            return {"event": {"type": typ, "run_seq": seq, "ts": f"2026-12-07T10:00:{seq:02d}Z", "data": data}}
        records = [
            ev(1, "policy.decision", {"tool": "Bash", "decision": "allow", "decision_id": "d1", "tool_use_id": "t1",
                                      "args_commitment": "hmac-sha256:00"}),
            ev(2, "tool.result", {"decision_id": "d1", "ok": True}),
            ev(3, "policy.decision", {"tool": "Edit", "decision": "allow", "decision_id": "d2", "tool_use_id": "t2",
                                      "args_commitment": "hmac-sha256:00"}),
            ev(4, "tool.result", {"decision_id": "d2", "ok": True})]
        opened = {1: {"command": "python -m pytest -q"},
                  3: {"file_path": "/Users/alice/work/calc/calc.py", "old_string": "a", "new_string": "b"}}
        cmds = proof._extract_commands_and_checks(records, {s: (c, True) for s, c in opened.items()}, packet=True)
        run = {"run_id": "r1", "records": records, "opened": opened, "folds": {}, "commands": cmds, "salts": {},
               "entry": {"vault": {"status": "packet"}}}
        mine = proof._tests_finding([run], {"files": ["calc.py"], "top": "/Users/alice/work/calc"})
        self.assertEqual((mine["status"], mine["stale"]), ("partial", ["test"]))   # the author's machine places the path
        ci = proof._tests_finding([run], {"files": ["calc.py"], "top": "/home/runner/work/calc/calc"})
        self.assertEqual((ci["status"], ci["confidence"], ci["stale"]), ("present", "medium", []))   # CI's cannot: unsure
        self.assertIn("may be PR files", ci["summary"])

    def test_a_run_named_with_run_and_commits_needs_no_time_fit_and_crlf_endings_match(self):
        repo, rng, sha = self._pr("calc.py")
        later = "2099-01-01T00:00:00Z"   # the person commits long after the agent worked
        with open(os.path.join(repo, "calc.py"), "wb") as f:   # git stored LF; the agent on Windows wrote CRLF
            f.write(b"a\nb\n")
        subprocess.run(["git", "-C", repo, "-c", "user.name=D", "-c", "user.email=d@example.invalid", "commit", "-qam",
                        "lf"], check=True, env={**os.environ, "GIT_COMMITTER_DATE": later, "GIT_AUTHOR_DATE": later})
        rid = self._record_session(prompt="Fix.", steps=[
            {"tool": "Write", "args": {"file_path": "calc.py", "content": "a\r\nb\r\n"},
             "workspace": [_ws_change("modified", "calc.py", b"a\r\nb\r\n")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}], final_text="Done.")
        doc = proof.build(self.cfg, run_ids=[rid], commits=["main..feat/pr"], repo_dir=repo, connect=self._connect)
        scope = self._findings(doc)["scope"]
        self.assertEqual((scope["status"], scope["different"]), ("present", []))   # CRLF vs LF is the same content
        self.assertEqual((doc["link"]["by"], doc["link"]["strength"]), ("run", "strong"))   # whenever it was committed

    def test_a_pr_file_touched_up_after_the_agents_last_write_is_said_so_and_does_not_fail(self):
        repo, rng, sha = self._pr("calc.py")
        with open(os.path.join(repo, "calc.py"), "w", encoding="utf-8") as f:
            f.write("# Arithmetic helpers.\nreturn a + b\n")   # the person added a comment line before committing
        subprocess.run(["git", "-C", repo, "-c", "user.name=D", "-c", "user.email=d@example.invalid", "commit", "-qam",
                        "touch up"], check=True)
        steps = [{"tool": "Edit", "args": {"file_path": "calc.py", "old_string": "a - b", "new_string": "return a + b"},
                  "workspace": [_ws_change("modified", "calc.py", b"return a + b\n")]},
                 {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}]
        rid = self._record_session(prompt="Fix.", steps=steps, final_text="Done.")
        out = os.path.join(self.root, "touch-packet")
        proof.build(self.cfg, run_ids=[rid], commits=["main..feat/pr"], repo_dir=repo, connect=self._connect,
                    packet_out=out)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        card = proof.build_from_packet(out, trust, commits=["main..feat/pr"], repo_dir=repo)
        scope = self._findings(card)["scope"]
        self.assertEqual(scope["different"], ["calc.py"])
        self.assertIn("changed after the agent's last write", scope["summary"])
        self.assertEqual(card["packet"]["foreign"], [])   # the agent's edit is still in the file: it is this PR's work
        self.assertFalse(proof.failing(card))

    def test_a_run_still_open_when_exported_makes_the_record_partial(self):
        rid = self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], close=False)
        doc = proof.build(self.cfg, run_ids=[rid], include_open=True, connect=self._connect)
        record = self._findings(doc)["record"]
        self.assertEqual(record["status"], "partial")
        self.assertIn("still open when exported", record["summary"])

    def test_scope_names_a_file_the_ask_named_that_the_pr_does_not_change(self):
        repo, rng, sha = self._pr("calc.py")
        steps = self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}])
        self._record_session(prompt="Fix calc.py and update README.md.", steps=steps, final_text="Done.")
        scope = self._findings(proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect))["scope"]
        # information, not a downgrade: an ask may name a file only to read it
        self.assertEqual((scope["status"], scope["named_not_in_pr"]), ("present", ["readme.md"]))
        self.assertIn("the ask names `readme.md`, which the PR does not change", scope["summary"])

    def test_scope_does_not_read_a_version_or_a_dotted_name_as_a_file(self):
        repo, rng, sha = self._pr("calc.py")
        steps = self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}])
        self._record_session(prompt="Fix calc.py: bump requests to 2.32.3, run on Python 3.12 and call calc.add.",
                             steps=steps, final_text="Done.")
        scope = self._findings(proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect))["scope"]
        self.assertEqual(scope["named_not_in_pr"], [])
        self.assertNotIn("the ask names", scope["summary"])

    def test_tests_are_partial_when_a_file_was_written_after_the_last_passing_run(self):
        steps = [
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
        ]
        self._record_session(prompt="Fix calc.py.", steps=steps, final_text="Done.")
        tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
        self.assertEqual((tests["status"], tests["stale"]), ("partial", ["test"]))
        self.assertIn("written after the last passing test", tests["summary"])

    def test_a_check_whose_exit_status_is_another_commands_has_an_unknown_outcome(self):
        for command, extra in (("pytest -q 2>&1 | tail -5", {}), ("pytest -q || true", {}), ("pytest -q; echo done", {}),
                               ("pytest -q", {"run_in_background": True}),
                               ("pytest --collect-only -q", {}), ("pytest --co", {}),
                               ("PYTEST_ADDOPTS=--collect-only pytest", {}), ("make -i test", {}),
                               ("make -ik test", {}), ("ruff check --exit-zero .", {}), ("cargo test --no-run", {}),
                               ("jest --passWithNoTests", {}), ("sh -c 'pytest --co'", {}),
                               ("pytest --version", {}), ("pytest --help", {}), ("pytest -h", {}),
                               ("pytest --setup-plan", {}), ("pytest --fixtures", {}), ("pytest --collect-o", {}),
                               ("pytest --collect-only", {}), ("make -n test", {}), ("make --dry-run test", {}),
                               ("make --just-print test", {}), ("pytest --setup-only", {}), ("pytest --markers", {}),
                               ("pytest --fixtures-per-test", {}), ("jest --listTests", {}), ("vitest --list-tests", {}),
                               ("cargo test -- --list", {}), ("pytest --co && pytest -q", {}),
                               ("sh -c 'pytest --co'", {}), ("go test -list .", {}), ("go test -list=. ./...", {}),
                               ("tox --notest", {}), ("ruff check --ignore ALL .", {}),
                               ("ruff check --ignore=ALL .", {})):
            with self.subTest(command=command, extra=extra):
                self._record_session(prompt="Fix.", steps=[
                    {"tool": "Bash", "args": {"command": command, **extra}, "stdout": "ok"}], final_text="Done.")
                tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
                self.assertEqual((tests["status"], list(tests["last"].values())), ("partial", ["unknown"]))
                self.assertIn("an outcome is unknown", tests["summary"])
                self.assertTrue(proof._fails(tests, "missing"))   # the reviewer's default gate fails it
                self.assertFalse(proof._fails(tests, "never"))
        self._record_session(prompt="Fix.", steps=[
            {"tool": "Bash", "args": {"command": "cd sub && pytest -q 2>&1"}, "stdout": "1 passed"}], final_text="Done.")
        self.assertEqual(self._findings(proof.build(self.cfg, connect=self._connect))["tests"]["last"], {"test": "passed"})
        for command, outcome in (("sh -c 'pytest -q'", "passed"), ("bash -lc 'pytest -q'", "passed"),
                                 ("make test", "passed"), ("make -j4 test", "passed"),
                                 ("pytest -q -k 'a or b'", "passed"),
                                 ("! pytest -q", "unknown")):   # read as a check; its status is the opposite of the check's
            with self.subTest(read_as_a_check=command):
                self._record_session(prompt="Fix.", steps=[
                    {"tool": "Bash", "args": {"command": command}, "stdout": "1 passed"}], final_text="Done.")
                tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
                self.assertEqual(tests["last"], {"test": outcome})

    def test_a_flag_of_another_command_or_inside_a_quote_does_not_hide_a_checks_status(self):
        for command in ("python --version && python -m pytest -q test_calc.py",
                        "make install && python -m pytest -n 2 -q test_calc.py",
                        "python -m pytest -q -k 'not --help' test_calc.py",
                        "git commit -qm 'see --help' && pytest",
                        "node --version && npm test", "ls -h && pytest",
                        "npm test --if-present", "npm ci && npm run build --if-present && npm test"):
            with self.subTest(command=command):
                self._record_session(prompt="Fix.", steps=[
                    {"tool": "Bash", "args": {"command": command}, "stdout": "1 passed"}], final_text="Done.")
                tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
                self.assertEqual(tests["last"].get("test") or tests["last"].get("build"), "passed", tests["summary"])
                self.assertNotIn("unknown", " ".join(tests["last"].values()))

    def test_the_flag_a_check_ran_with_is_code_spanned_in_the_card(self):
        token = "-list=**bold** @someone ![](https://x.invalid/p.png) \x1b[31m <!-- tracekit-proof -->"
        self._record_session(prompt="Fix.", steps=[
            {"tool": "Bash", "args": {"command": "go test " + shlex.quote(token)}, "stdout": "ok"}], final_text="Done.")
        doc = proof.build(self.cfg, connect=self._connect)
        tests = self._findings(doc)["tests"]
        self.assertIn("an outcome is unknown: ran with `", tests["summary"])
        self.assertNotIn("\x1b", proof.markdown(doc))
        text = _strip_code_spans(proof.markdown(doc))
        for raw in ("@someone", "![](", "**bold**", "<!-- tracekit-proof -->"):
            self.assertNotIn(raw, text.replace(proof.MARKER, "", 1))

    def test_the_unknown_outcome_names_the_flag_the_check_ran_with(self):
        for command, said in (("pytest --collect-only -q", "ran with `--collect-only`: runs no test"),
                              ("pytest --version", "ran with `--version`: runs no test"),
                              ("make -n test", "ran with `-n`: runs no test"),
                              ("pytest -q || true", "piped on, followed by `||` or `;`, or run in the background"),
                              ("! pytest -q", "negated with `!`")):
            with self.subTest(command=command):
                self._record_session(prompt="Fix.", steps=[
                    {"tool": "Bash", "args": {"command": command}, "stdout": "ok"}], final_text="Done.")
                tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
                self.assertIn("an outcome is unknown: " + said if said.startswith("ran") else said, tests["summary"])

    def test_a_write_in_a_later_run_makes_the_earlier_runs_passing_check_stale(self):
        a = self._record_session(prompt="Fix.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}], final_text="Done.")
        b = self._record_session(prompt="Tidy.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}],
            final_text="Done.")
        for ids in ([a, b], [b, a]):   # in the order they happened, whatever the order they are named in
            tests = self._findings(proof.build(self.cfg, run_ids=ids, connect=self._connect))["tests"]
            self.assertEqual((tests["status"], tests["stale"]), ("partial", ["test"]))
        c = self._record_session(prompt="Check.", steps=[
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"}], final_text="Done.")
        tests = self._findings(proof.build(self.cfg, run_ids=[b, c], connect=self._connect))["tests"]
        self.assertEqual((tests["status"], tests["stale"]), ("present", []))   # the check came after the write

    def test_only_a_write_of_a_pr_file_makes_a_passing_check_stale(self):
        repo, rng, sha = self._pr("calc.py")
        steps = self._pr_steps(sha, [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed"},
            {"tool": "Bash", "args": {"command": "python app.py"}, "stdout": "ok",
             "workspace": [_ws_change("created", "run.log")]}])   # the app wrote its log after the check
        self._record_session(prompt="Fix.", steps=steps, final_text="Done.")
        tests = self._findings(proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect))["tests"]
        self.assertEqual((tests["status"], tests["stale"]), ("present", []))

    def test_a_checks_own_side_effects_do_not_make_it_stale(self):
        steps = [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "stdout": "1 passed",
             "workspace": [_ws_change("created", ".pytest_cache/README.md")]},   # observed after the result
        ]
        self._record_session(prompt="Fix calc.py.", steps=steps, final_text="Done.")
        tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
        self.assertEqual((tests["status"], tests["stale"]), ("present", []))

    def test_tests_are_missing_when_shell_calls_ran_no_check_and_inconclusive_without_shell(self):
        self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls -la"}}], final_text="Done.")
        tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
        self.assertEqual((tests["status"], tests["confidence"]), ("missing", "medium"))
        self._record_session(prompt="Fix.", steps=[{"tool": "Read", "args": {"file_path": "a.py"}}], final_text="Done.")
        tests = self._findings(proof.build(self.cfg, connect=self._connect))["tests"]
        self.assertEqual(tests["status"], "inconclusive")

    def test_people_and_policy_findings_count_who_answered_and_how_holds_ended(self):
        steps = [
            {"tool": "pay", "args": {"to": "acme", "amount": 5}, "approve": "approve"},
            {"tool": "pay", "args": {"to": "acme", "amount": 6}},
            {"tool": "rm", "args": {"path": "x"}},
        ]
        self._record_session(prompt="Pay.", steps=steps, final_text="Done.")
        f = self._findings(proof.build(self.cfg, connect=self._connect))
        self.assertEqual(f["people"]["held"], 2)
        self.assertEqual(f["people"]["answered"],
                         {"the run's own user (self-approved: the dev signer can't tell you from your agent)": 1})
        self.assertEqual((f["people"]["unanswered"], f["people"]["status"]), (1, "partial"))
        self.assertEqual(f["policy"]["rules"], {"ask:T-ASK-PAY": 2, "deny:T-DENY-RM": 1})
        self.assertIn("held by `T-ASK-PAY` (2)", f["policy"]["summary"])

    def test_people_counts_an_answer_in_the_apps_prompt_and_does_not_grade_self_approval_down(self):
        def run(holds, approvals, asked):
            return {"records": [], "entry": {"decisions": {"ask": asked}, "holds": holds},
                    "review": {"approvals": approvals}}
        own = {"tool_use_id": "a", "approver": "alice", "self_approved": True}
        agent = {"tool_use_id": "b", "approver": "agent approver-1 (model output)", "self_approved": False}
        both = proof._people_finding([run({"allowed by you in Claude Code (the app's word)": 1, "approved · ran": 1},
                                          [own], 2)])
        self.assertEqual(both["status"], "present")
        self.assertEqual(both["answered"], {
            "the run's own user (self-approved: the dev signer can't tell you from your agent)": 1,
            "the app's own prompt (its word)": 1})
        self.assertEqual(proof._people_finding([run({"approved · ran": 2}, [own, agent], 2)])["status"], "partial")
        self.assertEqual(proof._people_finding([run({"not answered": 1}, [], 1)])["status"], "partial")

    def test_a_failed_run_grades_nothing_and_the_gate_fails(self):
        rid = self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "pytest -q"}}],
                                   final_text="Done.")
        real = view.check

        def tampered(*a, **kw):
            rep, code, text, recs = real(*a, **kw)
            rep.integrity, rep.assurance = "FAILED", "none"
            return rep, 1, text, []
        with mock.patch.object(view, "check", side_effect=tampered):
            doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        self.assertEqual([(x["id"], x["status"]) for x in doc["findings"]], [("record", "missing")])
        self.assertIn("FAILED", doc["findings"][0]["summary"])
        self.assertTrue(proof.failing(doc, "never"))
        self.assertNotIn("**Findings**", proof.markdown(doc))

    PROMPT = "Fix add() in calc.py so test_calc.py passes."

    def _packet(self, open_prompts=False, steps=None, files=("calc.py", "test_calc.py"), say=None):
        """A session on a PR, its packet written by the author side, and what a reviewer needs: (dir, trust, repo, range)."""
        repo, rng, sha = self._pr(*files)
        self._record_session(prompt=self.PROMPT, steps=self._pr_steps(sha, steps or self._happy_steps()[:-1]),
                             final_text="Fixed.")
        out = os.path.join(self.root, "packet")
        self.author_doc = proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=out,
                                      open_prompts=open_prompts, say=say)
        trust = view.write_trust(os.path.join(self.root, "pin.json"), view.store_trust(self.cfg)[0])
        return out, trust, repo, rng

    def _edit_json(self, path, change):
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        change(doc)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)

    def test_the_packet_is_verified_and_the_card_recomputed_from_it_alone(self):
        out, trust, repo, rng = self._packet()
        self.assertEqual(sorted(os.listdir(out)), ["openings.json", "proof.json", "runs.tkb"])
        with open(os.path.join(out, "openings.json"), encoding="utf-8") as f:
            openings = json.load(f)["openings"]
        # opened: shell commands and workspace paths; never a prompt, a tool output or a read's arguments
        self.assertEqual({o["field"] for o in openings}, {"args", "paths"})
        raw = open(os.path.join(out, "openings.json"), encoding="utf-8").read()
        self.assertNotIn(self.PROMPT, raw)
        self.assertNotIn("SECRET_FILE_BODY_NEVER_PRINT", raw)
        self.assertNotIn("calc.py\"}", raw.replace("test_calc.py", ""))   # the Read of calc.py was not opened
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc["mode"], "reviewer")
        self.assertEqual(doc["packet"]["dropped"], [])
        f = self._findings(doc)
        self.assertEqual((f["ask"]["status"], f["scope"]["status"], f["tests"]["status"]),
                         ("present", "present", "present"))
        self.assertIn("text not opened", f["ask"]["summary"])
        self.assertEqual((doc["link"]["by"], doc["link"]["strength"]), ("position", "strong"))
        self.assertEqual(doc["packet"]["claimed_more"], [])
        # the author's proof.json is the same card: the reviewer recomputes it, so CI and author agree
        with open(os.path.join(out, "proof.json"), encoding="utf-8") as fh:
            claimed = json.load(fh)["card"]
        self.assertEqual([(x["id"], x["status"], x["confidence"]) for x in claimed["findings"]],
                         [(x["id"], x["status"], x["confidence"]) for x in doc["findings"]])
        md = proof.markdown(doc)
        self.assertEqual(f["record"]["summary"], "verified 1 run; no gaps; same-user signer; linked by position")
        self.assertIn("- Captured from ", md)   # the sources and what the record cannot see are in the collapsed block
        self.assertIn("it cannot see what happened outside the agent's hooks and the observed workspace", md)
        self.assertNotIn("captured from", f["record"]["summary"].lower())
        self.assertIn("not that the author could not have written them", md)
        self.assertIn("The signer runs as the author's own user, so the records show that nothing changed after "
                      "signing, not that the author could not have written them.", md)   # the details note too
        self.assertNotIn("author-side summary", md)
        self.assertIn("Verified by CI against the pinned trust", md)
        self.assertNotIn("Said against did", md)
        self.assertNotIn(self.PROMPT, md)
        self.assertIn("**Asked:** not shown (not opened in the packet)", md)
        self.assertIn("- Tests: **passed** — `python -m pytest -q test_calc.py`", md)
        self.assertNotIn("unread calls present", md)

    def test_prompts_are_opened_only_with_open_prompts(self):
        out, trust, repo, rng = self._packet(open_prompts=True)
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertIn(f"**Asked:** `{self.PROMPT}`", proof.markdown(doc))
        self.assertIn("text opened against its commitment", self._findings(doc)["ask"]["summary"])

    def test_a_changed_byte_of_the_bundle_fails_the_card_and_grades_nothing(self):
        out, trust, repo, rng = self._packet()
        path = os.path.join(out, "runs.tkb")
        data = bytearray(open(path, "rb").read())
        data[len(data) // 2] ^= 0x01
        with open(path, "wb") as f:
            f.write(data)
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertNotEqual(doc["runs"][0]["verdict"], "verified")
        self.assertEqual([(x["id"], x["status"]) for x in doc["findings"]], [("record", "missing")])
        md = proof.markdown(doc)
        self.assertIn("FAILED", md.splitlines()[1])
        self.assertTrue(proof.failing(doc, "never"))
        code, _, err = _run_cli(["proof", "--packet", out, "--trust", trust, "--fail-on", "never"])
        self.assertEqual(code, 1, err)

    def test_an_opening_that_does_not_open_its_commitment_is_dropped_and_named(self):
        out, trust, repo, rng = self._packet()
        path = os.path.join(out, "openings.json")
        with open(path, encoding="utf-8") as f:
            openings = json.load(f)["openings"]
        shell = [o for o in openings if o["field"] == "args" and "command" in o["content"]]
        paths = [o for o in openings if o["field"] == "paths"]
        a, b = shell[0], shell[1]
        wrong_salt = {**a, "salt": b["salt"]}                          # a salt opens only its own record
        edited = {**shell[2], "content": {"command": "pytest -q  # edited"}}
        wrong_field = {**shell[3], "field": "paths"}
        unknown = {**paths[0], "run_id": "no-such-run"}
        gone = (a, shell[2], shell[3], paths[0], paths[1])
        self._edit_json(path, lambda d: d.__setitem__("openings", [
            wrong_salt, edited, wrong_field, unknown, paths[1], paths[1], *[o for o in openings if o not in gone]]))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        why = {(d["run_seq"], d["why"]) for d in doc["packet"]["dropped"]}
        self.assertEqual(why, {
            (a["run_seq"], "the content does not open the record's signed commitment"),
            (shell[2]["run_seq"], "the content does not open the record's signed commitment"),
            (shell[3]["run_seq"], "not a field of that record"),
            (paths[0]["run_seq"], "no such record in the verified runs"),
            (paths[1]["run_seq"], "already opened")})
        md = proof.markdown(doc)
        self.assertIn("5 openings dropped", md)
        self.assertIn("the content does not open the record's signed commitment", md)
        self.assertNotIn("# edited", md)
        # nothing is graded from a dropped opening: the three shell calls are unread now
        self.assertEqual(doc["runs"][0]["commands"]["shell_total"], 1)
        tests = self._findings(doc)["tests"]
        self.assertEqual((tests["status"], tests["confidence"], tests["last"]), ("missing", "medium", {"lint": "passed"}))
        self.assertIn("3 shell calls not opened (records", tests["summary"])
        self.assertIn("Tests: the author's card says present (high), CI's says missing (medium)", doc["packet"]["claimed_more"])
        self.assertTrue(proof.failing(doc, "never"))   # a changed packet fails the card whatever the gate
        self.assertIn("FAILED: 5 openings in the packet", proof.markdown(doc).splitlines()[1])

    def test_openings_left_out_or_changed_never_turn_a_failing_card_into_a_pass(self):
        # the last check failed; the author leaves its command out of openings.json, or edits one byte of it
        steps = [
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q test_calc.py"}, "stdout": "1 passed"},
            {"tool": "Bash", "args": {"command": "pytest -q"}, "ok": False, "stdout": "1 failed"},
        ]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        path = os.path.join(out, "openings.json")
        with open(path, encoding="utf-8") as f:
            openings = json.load(f)["openings"]
        last = [o for o in openings if o["field"] == "args" and o["content"].get("command") == "pytest -q"][0]
        self._edit_json(path, lambda d: d.__setitem__("openings", [o for o in d["openings"] if o is not last
                                                                     and o["run_seq"] != last["run_seq"]]))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        tests = self._findings(doc)["tests"]
        self.assertEqual((tests["status"], tests["confidence"]), ("missing", "medium"))
        self.assertIn(f"1 shell call not opened (records {last['run_seq']})", tests["summary"])
        self.assertTrue(proof.failing(doc))
        headline = proof.markdown(doc).splitlines()[1]   # agrees with the Tests finding: no "tests passed" beside it
        self.assertIn("tests missing (see Tests below)", headline)
        self.assertNotIn("passed", headline)
        code, _, _ = _run_cli(["proof", "--packet", out, "--trust", trust])
        self.assertEqual(code, 1)
        # one edited byte of an opening: the card's first line says FAILED, whatever --fail-on says
        self._edit_json(path, lambda d: d["openings"].append({**last, "content": {"command": "pytest -q  "}}))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertIn("FAILED", proof.markdown(doc).splitlines()[1])
        self.assertTrue(proof.failing(doc, "never"))
        self.assertEqual(_run_cli(["proof", "--packet", out, "--trust", trust, "--fail-on", "never"])[0], 1)

    def test_a_docs_only_packet_with_its_commands_left_out_is_missing_tests_not_inconclusive(self):
        steps = [{"tool": "Bash", "args": {"command": "ls"}},
                 {"tool": "Write", "args": {"file_path": "README.md", "content": "x"},
                  "workspace": [_ws_change("created", "README.md")]}]
        out, trust, repo, rng = self._packet(steps=steps, files=("README.md",))
        self._edit_json(os.path.join(out, "openings.json"),
                        lambda d: d.__setitem__("openings", [o for o in d["openings"] if o["field"] != "args"]))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual((self._findings(doc)["tests"]["status"], self._findings(doc)["tests"]["confidence"]),
                         ("missing", "medium"))
        self.assertTrue(proof.failing(doc))
        self.assertNotIn("(records", self._findings(doc)["tests"]["summary"])   # the finding's line carries them once
        line = next(x for x in proof.markdown(doc).splitlines() if x.startswith("- **Tests**"))
        self.assertEqual(line.count("(records"), 1)

    def test_a_session_with_no_shell_command_says_none_ran(self):
        doc = proof.build(self.cfg, run_ids=[self._record_session(prompt="Fix.", steps=[
            {"tool": "Write", "args": {"file_path": "README.md", "content": "x"},
             "workspace": [_ws_change("created", "README.md")]}])], connect=self._connect)
        self.assertEqual(self._findings(doc)["tests"]["summary"], "no shell command ran, so no check could be seen")

    def test_a_proof_json_that_claims_more_than_the_records_support_is_said(self):
        out, trust, repo, rng = self._packet()
        path = os.path.join(out, "openings.json")
        self._edit_json(path, lambda d: d.__setitem__("openings", [o for o in d["openings"] if o["field"] != "args"]))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(self._findings(doc)["tests"]["status"], "missing")
        self.assertIn("Tests: the author's card says present (high), CI's says missing (medium)",
                      doc["packet"]["claimed_more"])
        self.assertIn("and CI's card differ", proof.markdown(doc))
        # a missing or unreadable proof.json is a note, not a failure
        os.unlink(os.path.join(out, "proof.json"))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc["packet"]["claimed_more"], [])
        self.assertIn("proof.json could not be read", doc["packet"]["notes"][0])

    def test_claimed_more_compares_confidence_only_within_a_status_and_survives_a_bad_card(self):
        doc = {"findings": [{"id": "tests", "title": "Tests", "status": "present", "confidence": "medium"}],
               "link": {"strength": "weak"}}
        # the author claimed less (missing) with more confidence: that is no overclaim
        self.assertEqual(proof._claimed_more({"findings": [{"id": "tests", "status": "missing", "confidence": "high"}]}, doc), [])
        self.assertEqual(len(proof._claimed_more({"findings": [{"id": "tests", "status": "present", "confidence": "high"}]}, doc)), 1)
        self.assertEqual(len(proof._claimed_more({"findings": [{"id": "tests", "status": "present", "confidence": "high"}],
                                                  "link": {"strength": "strong"}}, doc)), 2)
        for bad in ("x", None, [], {"findings": ["Tests: present"], "link": "strong"},
                    {"findings": [{"id": ["tests"], "status": ["present"], "confidence": {}}], "link": []},
                    {"findings": {"tests": 1}}):
            self.assertEqual(proof._claimed_more(bad, doc), [])
        out, trust, repo, rng = self._packet()
        for card in ("a string", ["findings"], {"findings": ["Tests: present"], "link": "strong"}):
            self._edit_json(os.path.join(out, "proof.json"), lambda d, c=card: d.__setitem__("card", c))
            doc2 = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)   # no traceback
            self.assertEqual(doc2["runs"][0]["verdict"], "verified")

    def test_a_hand_made_bad_packet_is_a_named_failure_or_note_never_a_traceback(self):
        out, trust, repo, rng = self._packet()
        for name, data in (("openings.json", b"[" * 50000 + b"]" * 50000),
                           ("proof.json", b'{"card":' * 50000 + b"1" + b"}" * 50000),
                           ("openings.json", b'{"openings": "\xff\xfe"}')):
            bad = out + "-bad"
            shutil.copytree(out, bad)
            with open(os.path.join(bad, name), "wb") as f:
                f.write(data)
            doc = proof.build_from_packet(bad, trust, commits=[rng], repo_dir=repo)
            self.assertTrue(any("not valid JSON" in n for n in doc["packet"]["notes"]), doc["packet"]["notes"])
            shutil.rmtree(bad)
        bad = out + "-dir"   # no runs.tkb; runs/x.tkb is a directory
        os.makedirs(os.path.join(bad, "runs", "x.tkb"))
        card = proof.build_from_packet(bad, trust, commits=[rng], repo_dir=repo)
        self.assertEqual(card["runs"][0]["verdict"], "failed")
        self.assertIn("cannot read runs/x.tkb", card["runs"][0]["failure"])
        self.assertEqual(_run_cli(["proof", "--packet", bad, "--trust", trust])[0], 1)

    def test_packet_cli_exit_codes_and_usage(self):
        out, trust, repo, rng = self._packet()
        code, md, err = _run_cli(["proof", "--packet", out, "--trust", trust, "--fail-on", "never"])
        self.assertEqual(code, 0, err)
        self.assertIn("Verified by CI", md)
        self.assertEqual(_run_cli(["proof", "--packet", out])[0], 2)                     # no --trust
        self.assertEqual(_run_cli(["proof", "--trust", trust])[0], 2)                    # --trust alone
        self.assertEqual(_run_cli(["proof", "--packet", out, "--trust", trust, "--run", "x"])[0], 2)
        self.assertEqual(_run_cli(["proof", "--packet", self.root, "--trust", trust])[0], 2)   # no runs.tkb here
        self.assertEqual(_run_cli(["proof", "--open-prompts"])[0], 2)

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash"), "the composite action run block is exercised by Linux CI")
    def test_action_proof_mode_recomputes_the_card_and_fails_the_job_per_fail_on(self):
        out, trust, repo, rng = self._packet()
        with tempfile.TemporaryDirectory() as temp:
            verify = ActionInputs("run_block").runner(temp)
            summary = os.path.join(temp, "summary.md")
            env = {"TK_PROOF_PACKET": out, "TK_PROOF_COMMITS": rng, "TK_FAIL_ON": "missing",
                   "GITHUB_STEP_SUMMARY": summary, "PYTHONPATH": ROOT}
            ok = verify("", trust=trust, cwd=repo, env=env)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("Verified by CI against the pinned trust", ok.stdout)
            with open(summary, encoding="utf-8") as f:
                self.assertEqual(f.read(), ok.stdout)
            junit = ElementTree.parse(os.path.join(temp, "runner", "tracekit-proof.xml")).getroot()
            self.assertEqual((junit.get("tests"), junit.get("failures")), ("7", "0"))
            with open(os.path.join(temp, "runner", "tracekit-verify.code"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "0")
            # no fail-on (the action's default): the reviewer's default gate, not the strict one
            self.assertEqual(verify("", trust=trust, cwd=repo, env={**env, "TK_FAIL_ON": ""}).returncode, 0)
            # no pull request range (a push event, no proof-commits): proof mode refuses, in plain words
            norange = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_COMMITS": ""})
            self.assertEqual(norange.returncode, 1)
            self.assertIn("proof mode needs the pull request's range", norange.stdout)
            # a base-commit range is what a pull request gets by default
            base = subprocess.run(["git", "-C", repo, "rev-parse", "main"], capture_output=True, text=True).stdout.strip()
            head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            pr = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_COMMITS": "", "TK_BASE_SHA": base,
                                                        "TK_HEAD_SHA": head, "GITHUB_WORKSPACE": os.path.dirname(repo)})
            self.assertEqual(pr.returncode, 1, pr.stdout + pr.stderr)   # the trust goes through the base-commit rule
            self.assertIn("in no git checkout", pr.stdout)
            # a packet the author changed fails the job whatever fail-on says; the first line says FAILED
            path = os.path.join(out, "runs.tkb")
            data = bytearray(open(path, "rb").read())
            data[len(data) // 2] ^= 0x01
            with open(path, "wb") as f:
                f.write(data)
            bad = verify("", trust=trust, cwd=repo, env={**env, "TK_FAIL_ON": "never"})
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn("FAILED", bad.stdout.splitlines()[1])
            # neither a bundle nor a packet: an explicit error, not a verifier run on an empty path
            neither = verify("", trust=trust, cwd=repo, env={"PYTHONPATH": ROOT})
            self.assertEqual(neither.returncode, 1)
            self.assertIn("give the action a bundle", neither.stdout)
            # no trust: nothing to verify against
            none = verify("", cwd=repo, env=env)
            self.assertEqual(none.returncode, 1)
            self.assertIn("proof-packet needs trust", none.stdout)

    def test_packet_out_needs_the_vault_and_a_verified_run(self):
        self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        with self.assertRaisesRegex(ValueError, "without retained content"):
            proof.build(self.cfg, packet_out=os.path.join(self.root, "p"))
        self.assertEqual(_run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--packet-out",
                                   os.path.join(self.root, "p")])[0], 2)

    def test_junit_has_one_testcase_per_finding_and_fails_where_the_gate_does(self):
        self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        out = os.path.join(self.root, "proof.xml")
        patches = (mock.patch.object(proof, "signer_config", return_value=self.cfg),
                   mock.patch.object(proof.report, "running", self._connect))
        with patches[0], patches[1]:
            code, _, err = _run_cli(["proof", "--junit", out, "--fail-on", "missing"])
        self.assertEqual(code, 1, err)   # tests: missing at medium confidence
        suite = ElementTree.parse(out).getroot()
        self.assertEqual(suite.tag, "testsuite")
        cases = {c.get("name"): c for c in suite.iter("testcase")}
        self.assertEqual(list(cases), ["Ask", "Scope", "Tests", "People", "Record", "Policy", "Declaration"])
        self.assertEqual((suite.get("tests"), suite.get("failures"), suite.get("skipped")), ("7", "1", "2"))
        self.assertIsNotNone(cases["Tests"].find("failure"))
        self.assertIn("no test, lint or build ran", cases["Tests"].find("failure").get("message"))
        self.assertIsNotNone(cases["Scope"].find("skipped"))
        self.assertIsNone(cases["Ask"].find("failure"))
        # --fail-on never turns the failure off; a run that did not verify fails whatever the level
        with patches[0], patches[1]:
            code, _, _ = _run_cli(["proof", "--junit", out, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertEqual(ElementTree.parse(out).getroot().get("failures"), "0")
        doc = {"findings": [proof._finding("record", "Record", "missing", "high", "FAILED: x\x01y", failed=True)]}
        suite = ElementTree.fromstring(proof.junit(doc, "never"))
        self.assertEqual(suite.get("failures"), "1")
        self.assertIn("FAILED: xy", suite.find("testcase/failure").get("message"))
        self.assertEqual(_run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--junit", self.root])[0], 2)

    def test_the_authors_card_exits_0_unless_fail_on_is_given_and_the_reviewers_fails_by_default(self):
        # a verified run with no check: `tracekit proof > proof.md && gh pr comment` must keep working
        self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        with mock.patch.object(proof, "signer_config", return_value=self.cfg), \
                mock.patch.object(proof.report, "running", self._connect):
            self.assertEqual(_run_cli(["proof"])[0], 0)
            self.assertEqual(_run_cli(["proof", "--fail-on", "missing"])[0], 1)
        # the reviewer's CI: missing tests fail it, and so does a check whose last run failed (a partial finding)
        steps = [{"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
                 {"tool": "Bash", "args": {"command": "pytest -q"}, "ok": False, "stdout": "1 failed"}]
        out, trust, repo, rng = self._packet(steps=steps, files=("calc.py",))
        doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo)
        tests = self._findings(doc)["tests"]
        self.assertEqual((tests["status"], tests["last"]), ("partial", {"test": "failed"}))
        self.assertEqual(_run_cli(["proof", "--packet", out, "--trust", trust])[0], 1)
        self.assertEqual(_run_cli(["proof", "--packet", out, "--trust", trust, "--fail-on", "never"])[0], 0)
        self.assertTrue(proof.failing(doc))
        self.assertFalse(proof.failing({**doc, "mode": "author"}))

    def test_fail_on_levels_and_exit_codes(self):
        self._record_session(prompt="Fix.", steps=[{"tool": "Bash", "args": {"command": "ls"}}], final_text="Done.")
        stale = self._record_session(prompt="Fix.", steps=[
            {"tool": "Bash", "args": {"command": "pytest -q"}},
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]}],
            final_text="Done.")
        base = ["proof", "--data-dir", self.cfg["data_dir"]]
        with mock.patch.object(proof.report, "running", self._connect):
            no_checks = proof.build(self.cfg, connect=self._connect, run_ids=[])  # the newest run is `stale`
        self.assertEqual(no_checks["runs"][0]["run_id"], stale)
        cases = [("missing", 0), ("partial", 1), ("inconclusive", 1), ("never", 0)]
        for level, want in cases:
            with self.subTest(level=level):
                self.assertEqual(int(proof.failing(no_checks, level)), want)
        # an unknown run is a read error (2); a usage error is argparse's (2); a plain pass is 0
        self.assertEqual(_run_cli([*base, "--run", "nope"])[0], 2)
        self.assertEqual(_run_cli([*base, "--fail-on", "sometimes"])[0], 2)
        self.assertEqual(_run_cli([*base, "--run", stale, "--fail-on", "never"])[0], 0)

    def _git_in(self, repo, *args, stdin=None):
        env = {**os.environ, "GIT_AUTHOR_NAME": "Demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
               "GIT_COMMITTER_NAME": "Demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid"}
        proc = subprocess.run(["git", *args], cwd=repo, env=env, input=stdin, capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace')}")
        return proc.stdout

    def _attach_raw_note(self, repo, commit, raw_bytes, ref="refs/notes/tracekit"):
        oid = self._git_in(repo, "hash-object", "-w", "--stdin", stdin=raw_bytes).decode().strip()
        self._git_in(repo, "notes", f"--ref={ref}", "add", "-f", "-C", oid, commit)

    def _note_session(self, open_prompts=False, steps=None, files=("calc.py", "test_calc.py"), notes_ref=None):
        """A PR session with both a git note and a reference packet dir: (repo, rng, sha, trust, packet_dir)."""
        repo, rng, sha = self._pr(*files)
        self._git_in(repo, "config", "user.name", "Demo")
        self._git_in(repo, "config", "user.email", "demo@example.invalid")
        self._record_session(prompt=self.PROMPT, steps=self._pr_steps(sha, steps or self._happy_steps()[:-1]),
                             final_text="Fixed.")
        packet_dir = os.path.join(self.root, f"packet-{sha[:8]}")
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect,
                    packet_out=packet_dir, open_prompts=open_prompts)
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect,
                    note_out=True, notes_ref=notes_ref, open_prompts=open_prompts)
        trust = view.write_trust(os.path.join(self.root, f"pin-{sha[:8]}.json"), view.store_trust(self.cfg)[0])
        return repo, rng, sha, trust, packet_dir

    def test_git_note_round_trip_through_bare_remote_matches_packet_card(self):
        repo, rng, sha, trust, packet_dir = self._note_session()
        # No files added to the repository tree.
        self.assertEqual(self._git_in(repo, "status", "--porcelain"), b"")

        # Push branches and refs/notes/tracekit to a local bare remote.
        bare = os.path.join(self.root, "remote.git")
        self._git_in(self.root, "init", "--bare", bare)
        self._git_in(repo, "remote", "add", "origin", bare)
        self._git_in(repo, "push", "origin", "main", "feat/pr", "refs/notes/tracekit")

        # Clean clone does not fetch notes by default -> FAILED card, exit 1 (even under --fail-on never).
        clone = os.path.join(self.root, "clone")
        self._git_in(self.root, "clone", "--branch", "feat/pr", bare, clone)
        old_cwd = os.getcwd()
        try:
            os.chdir(clone)
            code, md_missing, err = _run_cli(["proof", "--note", "--trust", trust, "--commits", "origin/main..HEAD",
                                              "--fail-on", "never"])
            self.assertEqual(code, 1, err)
            self.assertIn("FAILED (`note`)", md_missing)
            self.assertNotIn(f"FAILED (`{sha[:12]}`)", md_missing)
            self.assertIn("note not backed by a verified run", md_missing)
            self.assertIn("refs/notes/tracekit", md_missing)
            self.assertNotIn("**Findings**", md_missing)

            # Fetch notes ref and verify offline -> identical card to --packet, exit 0.
            self._git_in(clone, "fetch", "origin", "+refs/notes/tracekit:refs/notes/tracekit")
            junit_out = os.path.join(self.root, "note-proof.xml")
            code, md_note, err = _run_cli(["proof", "--note", "--trust", trust, "--commits", "origin/main..HEAD",
                                           "--junit", junit_out])
            self.assertEqual(code, 0, err)
            packet_doc = proof.build_from_packet(packet_dir, trust, commits=[rng], repo_dir=repo)
            self.assertEqual(md_note.strip(), proof.markdown(packet_doc).strip())
            suite = ElementTree.parse(junit_out).getroot()
            self.assertEqual((suite.get("tests"), suite.get("failures")), ("7", "0"))
        finally:
            os.chdir(old_cwd)

        # Concurrent notes on distinct commits merge cleanly via `git fetch origin refs/notes/tracekit` + FETCH_HEAD.
        main_sha = self._git_in(repo, "rev-parse", "main").decode().strip()
        self._git_in(clone, "config", "user.name", "Clone")
        self._git_in(clone, "config", "user.email", "clone@example.invalid")
        self._git_in(clone, "notes", "--ref=tracekit", "add", "-m", "sibling note", main_sha)
        self._git_in(clone, "push", "origin", "refs/notes/tracekit")
        self._git_in(repo, "checkout", "-b", "feat/second", "main")
        with open(os.path.join(repo, "second.txt"), "w", encoding="utf-8") as f:
            f.write("two\n")
        self._git_in(repo, "add", "second.txt")
        self._git_in(repo, "commit", "-m", "Second commit")
        second_sha = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        self._git_in(repo, "notes", "--ref=tracekit", "add", "-m", "second note", second_sha)
        self._git_in(repo, "fetch", "origin", "refs/notes/tracekit")
        self._git_in(repo, "notes", "--ref=tracekit", "merge", "FETCH_HEAD")
        self._git_in(repo, "push", "origin", "refs/notes/tracekit")
        self._git_in(repo, "checkout", "feat/pr")

        # Custom --notes-ref and --open-prompts also round-trip cleanly alongside the default ref and print stderr confirmation.
        msgs = []
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect,
                    note_out=True, notes_ref="custom/proof", open_prompts=True, say=msgs.append)
        custom_raw = self._git_in(repo, "notes", "--ref=custom/proof", "show", sha)
        self.assertIn(
            f"attached the packet ({len(custom_raw):,} bytes) as a note on {sha[:12]} in refs/notes/custom/proof; "
            "push it: git push origin refs/notes/custom/proof",
            msgs,
        )
        doc2 = proof.build_from_note(trust, commits=[rng], notes_ref="refs/notes/custom/proof", repo_dir=repo)
        self.assertEqual(doc2["runs"][0]["verdict"], "verified")
        self.assertIn(f"**Asked:** `{self.PROMPT}`", proof.markdown(doc2))
        self.assertEqual(doc2["note"]["ref"], "refs/notes/custom/proof")

    def test_note_out_refuses_to_overwrite_existing_note_until_removed(self):
        repo, rng, sha, _, _ = self._note_session()
        with self.assertRaisesRegex(ValueError, rf"already has a note.*git notes --ref=tracekit remove {sha[:12]}"):
            proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, note_out=True)
        self._git_in(repo, "notes", "--ref=tracekit", "remove", sha)
        msgs = []
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, note_out=True, say=msgs.append)
        raw = self._git_in(repo, "notes", "--ref=tracekit", "show", sha)
        self.assertIn(
            f"attached the packet ({len(raw):,} bytes) as a note on {sha[:12]} in refs/notes/tracekit; "
            "push it: git push origin refs/notes/tracekit",
            msgs,
        )

    def test_forged_and_misplaced_notes_fail_closed_and_grade_nothing(self):
        repo, rng, sha, trust, _ = self._note_session()
        orig_raw = self._git_in(repo, "notes", "--ref=tracekit", "show", sha)
        orig_env = json.loads(orig_raw.decode("utf-8"))
        orig_zip = base64.b64decode(orig_env["packet"])

        # 1. No note on the PR head commit (notes ref exists on another commit).
        self._git_in(repo, "notes", "--ref=tracekit", "remove", sha)
        self._attach_raw_note(repo, self._git_in(repo, "rev-parse", "main").decode().strip(), orig_raw)
        doc_no_note = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_no_note["runs"][0]["verdict"], "failed")
        self.assertEqual(doc_no_note["runs"][0]["run_id"], "note")
        self.assertIn("FAILED (`note`)", proof.markdown(doc_no_note))
        self.assertIn("note not backed by a verified run", doc_no_note["runs"][0]["failure"])
        self.assertIn("no note on commit", doc_no_note["runs"][0]["failure"])
        self.assertEqual([(x["id"], x["status"]) for x in doc_no_note["findings"]], [("record", "missing")])
        self.assertTrue(proof.failing(doc_no_note, "never"))

        # 2. Forged note: edited signed record inside a structurally valid runs.tkb (valid zip, manifest & packet_sha256,
        # caught by signature/hash-chain verification against --trust).
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(orig_zip), "r") as zin, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if info.filename == "runs.tkb":
                    tkb_buf = io.BytesIO()
                    with zipfile.ZipFile(io.BytesIO(data), "r") as bin_in:
                        members = {n: bin_in.read(n) for n in bin_in.namelist()}
                    run_file = next(n for n in members if n.startswith("runs/") and n.endswith(".jsonl"))
                    lines = members[run_file].decode("utf-8").splitlines()
                    rec = json.loads(lines[-1])
                    rec["event"]["data"]["tampered"] = True
                    lines[-1] = json.dumps(rec, separators=(",", ":"))
                    members[run_file] = ("\n".join(lines) + "\n").encode("utf-8")
                    manifest = json.loads(members["manifest.json"].decode("utf-8"))
                    manifest["files"][run_file] = hashlib.sha256(members[run_file]).hexdigest()
                    members["manifest.json"] = json.dumps(manifest, indent=1).encode("utf-8")
                    with zipfile.ZipFile(tkb_buf, "w", zipfile.ZIP_DEFLATED) as bin_out:
                        for n, b in members.items():
                            bin_out.writestr(n, b)
                    data = tkb_buf.getvalue()
                zout.writestr(info, data)
        forged_bundle_zip = buf.getvalue()
        forged_bundle_env = {
            **orig_env,
            "packet_sha256": hashlib.sha256(forged_bundle_zip).hexdigest(),
            "packet": base64.b64encode(forged_bundle_zip).decode("ascii"),
        }
        self._attach_raw_note(repo, sha, json.dumps(forged_bundle_env).encode("utf-8"))
        doc_bad_bundle = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_bad_bundle["runs"][0]["verdict"], "failed")
        self.assertIn("note not backed by a verified run", doc_bad_bundle["runs"][0]["failure"])
        self.assertNotIn("Bad CRC", doc_bad_bundle["runs"][0]["failure"])
        self.assertNotIn("packet_sha256", doc_bad_bundle["runs"][0]["failure"])
        self.assertEqual([(x["id"], x["status"]) for x in doc_bad_bundle["findings"]], [("record", "missing")])
        self.assertTrue(proof.failing(doc_bad_bundle, "never"))
        self.assertNotIn("**Findings**", proof.markdown(doc_bad_bundle))

        # 3. Forged note: edited opening inside openings.json -> opening dropped, FAILED, exit 1 even under --fail-on never.
        buf2 = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(orig_zip), "r") as zin, zipfile.ZipFile(buf2, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if info.filename == "openings.json":
                    odoc = json.loads(data.decode("utf-8"))
                    for o in odoc["openings"]:
                        if o["field"] == "args" and "command" in o["content"]:
                            o["content"] = {"command": "pytest -q  # forged"}
                            break
                    data = json.dumps(odoc).encode("utf-8")
                zout.writestr(info, data)
        forged_open_zip = buf2.getvalue()
        forged_open_env = {
            **orig_env,
            "packet_sha256": hashlib.sha256(forged_open_zip).hexdigest(),
            "packet": base64.b64encode(forged_open_zip).decode("ascii"),
        }
        self._attach_raw_note(repo, sha, json.dumps(forged_open_env).encode("utf-8"))
        doc_bad_open = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertTrue(doc_bad_open["packet"]["dropped"])
        self.assertTrue(proof.failing(doc_bad_open, "never"))
        self.assertIn("FAILED", proof.markdown(doc_bad_open).splitlines()[1])

        # 4. Envelope metadata consistency: mismatched packet_sha256 or runs -> FAILED (`note`), grades nothing, exit 1.
        for label, bad_env, needle in (
            ("wrong packet_sha256", {**orig_env, "packet_sha256": "0" * 64}, "packet_sha256"),
            ("wrong runs id", {**orig_env, "runs": ["other-run-id"]}, "runs list does not match"),
            ("extra runs id", {**orig_env, "runs": [*orig_env["runs"], "extra-run-id"]}, "runs list does not match"),
        ):
            with self.subTest(meta_mismatch=label):
                self._attach_raw_note(repo, sha, json.dumps(bad_env).encode("utf-8"))
                doc_meta = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
                self.assertEqual(doc_meta["runs"][0]["verdict"], "failed")
                self.assertEqual(doc_meta["runs"][0]["run_id"], "note")
                self.assertIn("FAILED (`note`)", proof.markdown(doc_meta))
                self.assertIn("note not backed by a verified run", doc_meta["runs"][0]["failure"])
                self.assertIn(needle, doc_meta["runs"][0]["failure"])
                self.assertEqual([(x["id"], x["status"]) for x in doc_meta["findings"]], [("record", "missing")])
                self.assertTrue(proof.failing(doc_meta, "never"))
                self.assertNotIn("**Findings**", proof.markdown(doc_meta))

        # 5. Note copied onto another branch sharing the same base commit: placed at that base (same as --packet),
        # so Scope is missing, Tests is partial, author's card says more, and exits 0 unless --fail-on missing.
        self._git_in(repo, "checkout", "-b", "feat/same-base", "main")
        with open(os.path.join(repo, "sibling.py"), "w", encoding="utf-8") as f:
            f.write("z = 3\n")
        self._git_in(repo, "add", "sibling.py")
        self._git_in(repo, "commit", "-m", "Sibling branch from same base")
        same_base_sha = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        self._attach_raw_note(repo, same_base_sha, orig_raw)
        doc_same_base = proof.build_from_note(trust, commits=["main..feat/same-base"], repo_dir=repo)
        self.assertEqual(doc_same_base["runs"][0]["verdict"], "verified")
        f_same = self._findings(doc_same_base)
        self.assertEqual(f_same["scope"]["status"], "missing")
        self.assertEqual(f_same["tests"]["status"], "partial")
        self.assertTrue(doc_same_base["packet"]["claimed_more"])
        self.assertFalse(proof.failing(doc_same_base, None))
        self.assertTrue(proof.failing(doc_same_base, "missing"))

        # 6. Misplaced note: valid signed run from feat/pr copied onto a branch from a different (newer) base -> FAILED.
        self._git_in(repo, "checkout", "main")
        with open(os.path.join(repo, "base.txt"), "w", encoding="utf-8") as f:
            f.write("newer main\n")
        self._git_in(repo, "add", "base.txt")
        self._git_in(repo, "commit", "-m", "Advance main")
        self._git_in(repo, "checkout", "-b", "feat/other")
        with open(os.path.join(repo, "other.py"), "w", encoding="utf-8") as f:
            f.write("y = 2\n")
        self._git_in(repo, "add", "other.py")
        self._git_in(repo, "commit", "-m", "Other branch work")
        other_sha = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        other_rng = "main..feat/other"
        self._attach_raw_note(repo, other_sha, orig_raw)
        doc_other = proof.build_from_note(trust, commits=[other_rng], repo_dir=repo)
        self.assertEqual(doc_other["runs"][0]["verdict"], "failed")
        self.assertIn("note not backed by a verified run", doc_other["runs"][0]["failure"])
        self.assertEqual([(x["id"], x["status"]) for x in doc_other["findings"]], [("record", "missing")])
        self.assertTrue(proof.failing(doc_other, "never"))
        md_other = proof.markdown(doc_other)
        self.assertNotIn("pytest", md_other)   # foreign run's commands are never shown
        old_cwd = os.getcwd()
        try:
            os.chdir(repo)
            code, _, _ = _run_cli(["proof", "--note", "--trust", trust, "--commits", other_rng, "--fail-on", "never"])
            self.assertEqual(code, 1)
        finally:
            os.chdir(old_cwd)

    def test_git_note_rebase_without_and_with_notes_rewrite_ref(self):
        repo, rng, sha, trust, _ = self._note_session()
        orig_raw = self._git_in(repo, "notes", "--ref=tracekit", "show", sha)

        # Advance main with an unrelated commit so feat/pr needs a rebase.
        self._git_in(repo, "checkout", "main")
        with open(os.path.join(repo, "unrelated.txt"), "w", encoding="utf-8") as f:
            f.write("upstream\n")
        self._git_in(repo, "add", "unrelated.txt")
        self._git_in(repo, "commit", "-m", "Upstream change")
        self._git_in(repo, "checkout", "feat/pr")

        # Default rebase (without notes.rewriteRef): note stays on old SHA -> FAILED with rebase hint.
        self._git_in(repo, "rebase", "main")
        rebased_sha = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        self.assertNotEqual(rebased_sha, sha)
        doc_stale = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_stale["runs"][0]["verdict"], "failed")
        self.assertIn("note not backed by a verified run", doc_stale["runs"][0]["failure"])
        self.assertIn("rebased", doc_stale["runs"][0]["failure"])
        self.assertTrue(proof.failing(doc_stale, "never"))

        # Carrying the note across a clean rebase onto a descendant base (same file content):
        # _positioned links via ancestor + head content match -> VERIFIED.
        self._attach_raw_note(repo, rebased_sha, orig_raw)
        doc_rebased = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_rebased["runs"][0]["verdict"], "verified")
        self.assertFalse(proof.failing(doc_rebased))

        # Rebase with notes.rewriteRef configured carries the note onto the next rebase automatically.
        self._git_in(repo, "config", "notes.rewriteRef", "refs/notes/tracekit")
        self._git_in(repo, "checkout", "main")
        with open(os.path.join(repo, "unrelated2.txt"), "w", encoding="utf-8") as f:
            f.write("upstream2\n")
        self._git_in(repo, "add", "unrelated2.txt")
        self._git_in(repo, "commit", "-m", "Upstream change 2")
        self._git_in(repo, "checkout", "feat/pr")
        self._git_in(repo, "rebase", "main")
        doc_auto = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_auto["runs"][0]["verdict"], "verified")
        self.assertFalse(proof.failing(doc_auto))

    def test_two_run_git_note_rebased_with_one_foreign_run_matches_packet(self):
        repo, rng, sha = self._pr("calc.py", "test_calc.py")
        self._git_in(repo, "config", "user.name", "Demo")
        self._git_in(repo, "config", "user.email", "demo@example.invalid")

        # Run 1 saw main (base commit) and wrote both PR files; run 2 saw only feat/pr's pre-rebase commit `sha`.
        r1 = self._record_session(prompt=self.PROMPT, steps=self._happy_steps()[:-1],
                                  final_text="Fixed.", head=self.head)
        r2 = self._record_session(prompt="Re-run tests on the branch commit.", steps=[
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "pytest -q"}},
        ], final_text="Verified.", head=sha)

        packet_dir = os.path.join(self.root, f"packet-two-{sha[:8]}")
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, packet_out=packet_dir)
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, note_out=True)
        note_env = json.loads(self._git_in(repo, "notes", "--ref=tracekit", "show", sha).decode("utf-8"))
        self.assertEqual(set(note_env["runs"]), {r1, r2})
        trust = view.write_trust(os.path.join(self.root, f"pin-two-{sha[:8]}.json"), view.store_trust(self.cfg)[0])

        # Advance main and rebase feat/pr while carrying the note via notes.rewriteRef.
        self._git_in(repo, "checkout", "main")
        with open(os.path.join(repo, "upstream.txt"), "w", encoding="utf-8") as f:
            f.write("upstream\n")
        self._git_in(repo, "add", "upstream.txt")
        self._git_in(repo, "commit", "-m", "Upstream change")
        self._git_in(repo, "checkout", "feat/pr")
        self._git_in(repo, "-c", "notes.rewriteRef=refs/notes/tracekit", "rebase", "main")

        # After rebase, r1 stays placed (saw ancestor of new main + matching content), while r2 is graded out as foreign.
        # --note must match --packet verbatim (Markdown, JSON less source/note, exit 0).
        note_doc = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        packet_doc = proof.build_from_packet(packet_dir, trust, commits=[rng], repo_dir=repo)
        self.assertEqual([r["run_id"] for r in note_doc["runs"]], [r1])
        self.assertEqual(note_doc["packet"]["foreign"], [r2])
        self.assertEqual(packet_doc["packet"]["foreign"], [r2])
        self.assertFalse(proof.failing(note_doc))
        self.assertEqual(proof.markdown(note_doc), proof.markdown(packet_doc))
        self.assertEqual(
            {k: v for k, v in note_doc.items() if k not in ("source", "note")},
            {k: v for k, v in packet_doc.items() if k != "source"},
        )
        old_cwd = os.getcwd()
        try:
            os.chdir(repo)
            code, md_cli, err = _run_cli(["proof", "--note", "--trust", trust, "--commits", rng])
            self.assertEqual(code, 0, err)
            self.assertEqual(md_cli.strip(), proof.markdown(packet_doc).strip())
        finally:
            os.chdir(old_cwd)

    def test_git_note_rejects_oversized_and_malformed_envelopes(self):
        repo, rng, sha, trust, _ = self._note_session()

        # Write cap refused cleanly with --packet-out guidance.
        self._git_in(repo, "notes", "--ref=tracekit", "remove", sha)
        with mock.patch.object(proof, "MAX_NOTE_WRITE_BYTES", 64):
            with self.assertRaisesRegex(ValueError, "note limit.*--packet-out"):
                proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, note_out=True)

        # Read cap fails closed as a FAILED (`note`) card.
        proof.build(self.cfg, commits=[rng], repo_dir=repo, connect=self._connect, note_out=True)
        with mock.patch.object(proof, "MAX_NOTE_READ_BYTES", 64):
            doc_big = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
        self.assertEqual(doc_big["runs"][0]["verdict"], "failed")
        self.assertEqual(doc_big["runs"][0]["run_id"], "note")
        self.assertIn("FAILED (`note`)", proof.markdown(doc_big))
        self.assertIn("note not backed by a verified run", doc_big["runs"][0]["failure"])
        self.assertIn("limit", doc_big["runs"][0]["failure"])

        def note_of_zip(entries):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as zf:
                for name, data in entries:
                    zf.writestr(name, data)
            raw_zip = b.getvalue()
            return json.dumps({
                "format": proof.NOTE_FORMAT,
                "runs": ["run-1"],
                "packet_sha256": hashlib.sha256(raw_zip).hexdigest(),
                "encoding": proof.NOTE_ENCODING,
                "packet": base64.b64encode(raw_zip).decode("ascii"),
            }).encode("utf-8")

        sample_sha = hashlib.sha256(b"not-a-zip").hexdigest()
        bad_payloads = [
            ("not json", b"not-json"),
            ("not object", b"[]"),
            ("wrong format", json.dumps({"format": "other", "runs": ["r1"], "packet_sha256": sample_sha,
                                         "encoding": proof.NOTE_ENCODING, "packet": "AA=="}).encode()),
            ("wrong encoding", json.dumps({"format": proof.NOTE_FORMAT, "runs": ["r1"], "packet_sha256": sample_sha,
                                           "encoding": "raw", "packet": "AA=="}).encode()),
            ("empty runs", json.dumps({"format": proof.NOTE_FORMAT, "runs": [], "packet_sha256": sample_sha,
                                       "encoding": proof.NOTE_ENCODING, "packet": "AA=="}).encode()),
            ("duplicate runs", json.dumps({"format": proof.NOTE_FORMAT, "runs": ["r1", "r1"], "packet_sha256": sample_sha,
                                           "encoding": proof.NOTE_ENCODING, "packet": "AA=="}).encode()),
            ("bad sha256", json.dumps({"format": proof.NOTE_FORMAT, "runs": ["r1"], "packet_sha256": "not-hex",
                                       "encoding": proof.NOTE_ENCODING, "packet": "AA=="}).encode()),
            ("bad base64", json.dumps({"format": proof.NOTE_FORMAT, "runs": ["r1"], "packet_sha256": sample_sha,
                                       "encoding": proof.NOTE_ENCODING, "packet": "!!!"}).encode()),
            ("bad zip", json.dumps({"format": proof.NOTE_FORMAT, "runs": ["r1"], "packet_sha256": sample_sha,
                                    "encoding": proof.NOTE_ENCODING,
                                    "packet": base64.b64encode(b"not-a-zip").decode("ascii")}).encode()),
            ("empty zip", note_of_zip([])),
            ("disallowed flat file", note_of_zip([("extra.txt", b"x")])),
            ("no tkb", note_of_zip([("openings.json", b'{"openings": []}')])),
        ]
        for label, payload in bad_payloads:
            with self.subTest(case=label):
                self._attach_raw_note(repo, sha, payload)
                doc = proof.build_from_note(trust, commits=[rng], repo_dir=repo)
                self.assertEqual(doc["runs"][0]["verdict"], "failed")
                self.assertEqual(doc["runs"][0]["run_id"], "note")
                self.assertIn("note not backed by a verified run", doc["runs"][0]["failure"])
                self.assertEqual([(x["id"], x["status"]) for x in doc["findings"]], [("record", "missing")])
                self.assertTrue(proof.failing(doc, "never"))

    def test_note_extraction_guards_metadata_and_limits(self):
        """Pure validator and in-memory mock reader checks for compression, entry names, symlinks, duplicates and caps."""
        # 1. Pure entry metadata validator.
        for ok_name in ("runs.tkb", "openings.json", "proof.json", "runs/001.tkb", "runs/123.tkb"):
            self.assertIsNone(proof._validate_note_entry_meta(ok_name))
        for bad_method in (zipfile.ZIP_LZMA, zipfile.ZIP_BZIP2, zipfile.ZIP_STORED):
            err = proof._validate_note_entry_meta("runs.tkb", compress_type=bad_method)
            self.assertIsNotNone(err)
            self.assertIn("unsupported compression method", err)
        self.assertIn("directory", proof._validate_note_entry_meta("runs/", is_dir=True))
        self.assertIn("symlink", proof._validate_note_entry_meta("runs.tkb", is_symlink=True))
        self.assertIn("duplicate", proof._validate_note_entry_meta("runs.tkb", seen={"runs.tkb"}))
        for bad_name in ("", "extra.txt", "runs/sub/001.tkb", "/abs/runs.tkb", "../other.txt", "runs/../runs.tkb"):
            err = proof._validate_note_entry_meta(bad_name)
            self.assertIsNotNone(err, bad_name)
            self.assertIn("disallowed entry", err)

        # 2. Pure entry-count and uncompressed byte limit validator.
        self.assertIn("empty", proof._validate_note_limits(0))
        self.assertIsNone(proof._validate_note_limits(proof.MAX_NOTE_ZIP_ENTRIES))
        self.assertIn("64-entry limit", proof._validate_note_limits(proof.MAX_NOTE_ZIP_ENTRIES + 1))
        self.assertIsNone(proof._validate_note_limits(1, proof.MAX_NOTE_ZIP_ENTRY_BYTES, proof.MAX_NOTE_ZIP_ENTRY_BYTES))
        self.assertIn("8 MiB limit", proof._validate_note_limits(
            1, proof.MAX_NOTE_ZIP_ENTRY_BYTES + 1, proof.MAX_NOTE_ZIP_ENTRY_BYTES + 1, entry_name="runs.tkb"))
        self.assertIsNone(proof._validate_note_limits(2, proof.MAX_NOTE_ZIP_ENTRY_BYTES, proof.MAX_NOTE_ZIP_TOTAL_BYTES))
        self.assertIn("16 MiB uncompressed limit", proof._validate_note_limits(
            3, proof.MAX_NOTE_ZIP_ENTRY_BYTES, proof.MAX_NOTE_ZIP_TOTAL_BYTES + 1))

        # 3. In-memory mock zip reader exercising _extract_note_zip directly with small limits and an isolated temp dir.
        def make_info(name, *, is_dir=False, mode=0o100644, compress_type=zipfile.ZIP_DEFLATED):
            return SimpleNamespace(
                filename=name,
                is_dir=(lambda d=is_dir: d),
                external_attr=mode << 16,
                compress_type=compress_type,
            )

        class _FakeZip:
            def __init__(self, entries):
                self._entries = entries
                self.opened = []

            def infolist(self):
                return [info for info, _ in self._entries]

            def open(self, info, mode="r"):
                self.opened.append(info.filename)
                for candidate, payload in self._entries:
                    if candidate is info:
                        if isinstance(payload, Exception):
                            raise payload
                        return io.BytesIO(payload)
                raise KeyError(info.filename)

        def run_extract(entries, **limits):
            with tempfile.TemporaryDirectory(prefix="tk-note-guard-") as sandbox:
                dst = os.path.join(sandbox, "extract")
                os.mkdir(dst)
                fake = _FakeZip(entries)
                err = proof._extract_note_zip(fake, dst, **limits)
                outside = sorted(os.listdir(sandbox))
                written = sorted(
                    os.path.relpath(os.path.join(r, n), dst).replace(os.sep, "/")
                    for r, _, names in os.walk(dst) for n in names
                )
                return err, fake.opened, outside, written

        # Non-deflated (LZMA, bzip2, stored) rejected before zf.open() is ever called.
        for bad_method in (zipfile.ZIP_LZMA, zipfile.ZIP_BZIP2, zipfile.ZIP_STORED):
            err, opened, outside, written = run_extract([(make_info("runs.tkb", compress_type=bad_method), b"ok")])
            self.assertIn("unsupported compression method", err)
            self.assertEqual(opened, [])
            self.assertEqual(outside, ["extract"])
            self.assertEqual(written, [])

        # Disallowed names and symlink metadata rejected before open(); nothing lands outside extract dir.
        for bad_entry in (
            make_info("../outside.txt"),
            make_info("extra.txt"),
            make_info("runs.tkb", is_dir=True),
            make_info("runs.tkb", mode=stat.S_IFLNK | 0o777),
        ):
            err, opened, outside, written = run_extract([(bad_entry, b"ok")])
            self.assertIsNotNone(err)
            self.assertEqual(opened, [])
            self.assertEqual(outside, ["extract"])
            self.assertEqual(written, [])

        # Duplicate entry rejected before opening the second entry.
        err, opened, outside, _ = run_extract([(make_info("runs.tkb"), b"a"), (make_info("runs.tkb"), b"b")])
        self.assertIn("duplicate entry", err)
        self.assertEqual(opened, ["runs.tkb"])
        self.assertEqual(outside, ["extract"])

        # Entry count over cap rejected before opening any entry.
        err, opened, outside, written = run_extract(
            [(make_info("runs/001.tkb"), b"a"), (make_info("runs/002.tkb"), b"b"), (make_info("runs/003.tkb"), b"c")],
            max_entries=2, max_entry_bytes=8, max_total_bytes=16,
        )
        self.assertIn("over the 2-entry limit", err)
        self.assertEqual(opened, [])
        self.assertEqual(outside, ["extract"])
        self.assertEqual(written, [])

        # Single entry over per-entry cap rejected cleanly.
        err, opened, outside, written = run_extract(
            [(make_info("runs.tkb"), b"a" * 9)],
            max_entries=4, max_entry_bytes=8, max_total_bytes=16,
        )
        self.assertIn("exceeds the 8 bytes limit", err)
        self.assertEqual(opened, ["runs.tkb"])
        self.assertEqual(outside, ["extract"])
        self.assertEqual(written, [])

        # Cumulative bytes over total cap rejected cleanly.
        err, opened, outside, _ = run_extract(
            [(make_info("runs/001.tkb"), b"a" * 6), (make_info("runs/002.tkb"), b"b" * 6),
             (make_info("runs/003.tkb"), b"c" * 6)],
            max_entries=4, max_entry_bytes=8, max_total_bytes=16,
        )
        self.assertIn("16 bytes uncompressed limit", err)
        self.assertEqual(outside, ["extract"])

        # Both runs.tkb and runs/*.tkb present -> rejected.
        err, _, outside, _ = run_extract([(make_info("runs.tkb"), b"a"), (make_info("runs/001.tkb"), b"b")])
        self.assertIn("contains both", err)
        self.assertEqual(outside, ["extract"])

        # Decompression/stream errors from zf.open() return an error string rather than raising.
        for exc in (zlib.error("corrupt"), NotImplementedError("unsupported")):
            err, _, outside, written = run_extract([(make_info("runs.tkb"), exc)])
            self.assertIn("cannot read note packet entry", err)
            self.assertEqual(outside, ["extract"])
            self.assertEqual(written, [])

        # Small valid deflated mock packet extracts cleanly inside dst with nothing outside.
        err, opened, outside, written = run_extract([
            (make_info("runs.tkb"), b"tkb"),
            (make_info("openings.json"), b"{}"),
            (make_info("proof.json"), b"{}"),
        ])
        self.assertIsNone(err)
        self.assertEqual(opened, ["runs.tkb", "openings.json", "proof.json"])
        self.assertEqual(outside, ["extract"])
        self.assertEqual(written, ["openings.json", "proof.json", "runs.tkb"])

    def test_note_cli_exit_codes_and_notes_ref_validation(self):
        _, _, _, trust, packet_dir = self._note_session()
        self.assertEqual(_run_cli(["proof", "--note", "--commits", "main..HEAD"])[0], 2)                  # no --trust
        self.assertEqual(_run_cli(["proof", "--note", "--trust", trust])[0], 2)                          # no --commits
        self.assertEqual(_run_cli(["proof", "--note-out"])[0], 2)                                        # no --commits
        self.assertEqual(_run_cli(["proof", "--note", "--packet", packet_dir, "--trust", trust,
                                   "--commits", "main..HEAD"])[0], 2)                                    # both modes
        self.assertEqual(_run_cli(["proof", "--note-out", "--packet-out", packet_dir,
                                   "--commits", "main..HEAD"])[0], 2)                                    # both outs
        self.assertEqual(_run_cli(["proof", "--notes-ref", "tracekit"])[0], 2)                           # ref alone
        self.assertEqual(_run_cli(["proof", "--note", "--trust", trust, "--commits", "main..HEAD",
                                   "--run", "x"])[0], 2)                                                 # author flag
        self.assertEqual(_run_cli(["proof", "--note", "--trust", trust, "--commits", "main..HEAD",
                                   "--notes-ref", "refs/heads/main"])[0], 2)                             # outside refs/notes/
        self.assertEqual(proof._normalize_notes_ref(None), "refs/notes/tracekit")
        self.assertEqual(proof._normalize_notes_ref("tracekit"), "refs/notes/tracekit")
        self.assertEqual(proof._normalize_notes_ref("refs/notes/ci/proof"), "refs/notes/ci/proof")
        for bad_ref in ("", "-", "--all", "refs/heads/main", "refs/tags/v1", "refs/notes/",
                        "../heads/main", "a..b", "bad ref", "a.lock", ".hidden", "a/"):
            with self.subTest(bad_ref=bad_ref), self.assertRaises(ValueError):
                proof._normalize_notes_ref(bad_ref)

    def test_declaration_four_cases_trailers_conflicts_and_fail_on(self):
        # Case 1a: declared via PR body checkbox + verified run linked -> present · high
        out, trust, repo, rng = self._packet()
        doc_decl_body = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo,
                                                pr_body="Summary.\n\n- [x] AI-assisted\n")
        d1 = self._findings(doc_decl_body)["declaration"]
        self.assertEqual((d1["status"], d1["confidence"]), ("present", "high"))
        self.assertEqual(d1["sources"], ["PR body AI-assisted checkbox"])
        self.assertIn("AI assistance declared (PR body AI-assisted checkbox); 1 verified run linked", d1["summary"])
        self.assertFalse(proof.failing(doc_decl_body))
        self.assertFalse(proof.failing(doc_decl_body, "partial"))
        self.assertFalse(proof.failing(doc_decl_body, "missing"))

        # Case 2a: not declared (unchecked box, clean commit) + verified run linked -> partial · medium
        doc_undecl = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo,
                                             pr_body="- [ ] AI-assisted\n")
        d2a = self._findings(doc_undecl)["declaration"]
        self.assertEqual((d2a["status"], d2a["confidence"]), ("partial", "medium"))
        self.assertIn("no AI assistance declared (checked PR body and commit trailers), but 1 verified run linked",
                      d2a["summary"])
        self.assertFalse(proof.failing(doc_undecl))
        self.assertFalse(proof.failing(doc_undecl, "missing"))
        self.assertTrue(proof.failing(doc_undecl, "partial"))

        # Case 2b: explicitly declared no AI + verified run linked -> partial · high
        doc_no_ai = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo,
                                            pr_body="- [x] No AI assistance\n")
        d2b = self._findings(doc_no_ai)["declaration"]
        self.assertEqual((d2b["status"], d2b["confidence"]), ("partial", "high"))
        self.assertIn("PR body declares no AI assistance, but 1 verified run linked", d2b["summary"])
        self.assertFalse(proof.failing(doc_no_ai))
        self.assertFalse(proof.failing(doc_no_ai, "missing"))
        self.assertTrue(proof.failing(doc_no_ai, "partial"))

        # Case 3: declared + no runs linked (--no-runs) -> missing · high; never fails default gate, fails --fail-on missing
        doc_no_runs_decl = proof.build_no_runs(commits=[rng], repo_dir=repo, pr_body="- [x] AI-assisted\n")
        self.assertEqual([x["id"] for x in doc_no_runs_decl["findings"]],
                         ["ask", "scope", "tests", "people", "record", "policy", "declaration"])
        for fid in ("ask", "scope", "tests", "people", "record", "policy"):
            f_item = self._findings(doc_no_runs_decl)[fid]
            self.assertEqual((f_item["status"], f_item["confidence"], f_item["summary"]),
                             ("inconclusive", "low", "no packet given"))
        d3 = self._findings(doc_no_runs_decl)["declaration"]
        self.assertEqual((d3["status"], d3["confidence"]), ("missing", "high"))
        self.assertIn("AI assistance declared (PR body AI-assisted checkbox), but no verified run is linked to this PR",
                      d3["summary"])
        self.assertFalse(proof.failing(doc_no_runs_decl))
        self.assertTrue(proof.failing(doc_no_runs_decl, "missing"))
        self.assertTrue(proof.failing(doc_no_runs_decl, "partial"))
        self.assertFalse(proof.failing(doc_no_runs_decl, "never"))
        md3 = proof.markdown(doc_no_runs_decl)
        self.assertIn("No runs linked (no packet given): checked declarations only.", md3)
        self.assertIn("- **Declaration** — missing · high:", md3)
        j3_default = ElementTree.fromstring(proof.junit(doc_no_runs_decl))
        self.assertEqual((j3_default.get("tests"), j3_default.get("failures"), j3_default.get("skipped")), ("7", "0", "6"))
        j3_strict = ElementTree.fromstring(proof.junit(doc_no_runs_decl, "missing"))
        self.assertEqual((j3_strict.get("tests"), j3_strict.get("failures"), j3_strict.get("skipped")), ("7", "1", "6"))

        # Case 4: not declared + no runs linked (--no-runs) -> inconclusive · low; passes default and --fail-on missing/partial/inconclusive
        doc_no_runs_clean = proof.build_no_runs(commits=[rng], repo_dir=repo, pr_body="- [ ] AI-assisted\n")
        d4 = self._findings(doc_no_runs_clean)["declaration"]
        self.assertEqual((d4["status"], d4["confidence"]), ("inconclusive", "low"))
        self.assertIn("no AI assistance declared (checked PR body and commit trailers) and no verified run is linked",
                      d4["summary"])
        for level in (None, "default", "missing", "partial", "inconclusive", "never"):
            self.assertFalse(proof.failing(doc_no_runs_clean, level))
        j4 = ElementTree.fromstring(proof.junit(doc_no_runs_clean, "partial"))
        self.assertEqual((j4.get("tests"), j4.get("failures"), j4.get("skipped")), ("7", "0", "7"))

        # Conflicting checkboxes (both AI-assisted and no-AI checked) -> partial · medium
        doc_conflict = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo,
                                               pr_body="- [x] AI-assisted\n- [x] No AI assistance\n")
        dc = self._findings(doc_conflict)["declaration"]
        self.assertEqual((dc["status"], dc["confidence"], dc["conflict"]), ("partial", "medium", True))
        self.assertIn("PR body checks both AI-assisted and no-AI checkboxes", dc["summary"])
        self.assertFalse(proof.failing(doc_conflict))

        # Case 1b: declared via commit trailers (Assisted-by + known-agent Co-authored-by) + linked run;
        # raw trailer value prose is never echoed into the card or JSON.
        self._git_in(repo, "commit", "--amend", "-m",
                     "Change files\n\nAssisted-by: SyntheticTool reviewed by Alice\n"
                     "Co-authored-by: Claude <noreply@anthropic.com>\n")
        head2 = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        base = self._git_in(repo, "rev-parse", "main").decode().strip()
        rng2 = f"{base}..{head2}"
        doc_decl_trailer = proof.build_from_packet(out, trust, commits=[rng2], repo_dir=repo, pr_body="")
        dt = self._findings(doc_decl_trailer)["declaration"]
        self.assertEqual((dt["status"], dt["confidence"]), ("present", "high"))
        self.assertEqual(dt["sources"], ["commit trailer Assisted-by", "commit trailer Co-authored-by (known agent)"])
        self.assertNotIn("SyntheticTool", json.dumps(doc_decl_trailer))
        self.assertNotIn("reviewed by Alice", proof.markdown(doc_decl_trailer))

        # Conflicting trailer + explicit no-AI checkbox -> partial · medium
        doc_trailer_conflict = proof.build_from_packet(out, trust, commits=[rng2], repo_dir=repo,
                                                       pr_body="- [x] Written without AI\n")
        dtc = self._findings(doc_trailer_conflict)["declaration"]
        self.assertEqual((dtc["status"], dtc["confidence"], dtc["conflict"]), ("partial", "medium", True))
        self.assertIn("PR body declares no AI assistance, conflicting with", dtc["summary"])

    def test_declaration_anti_spoofing_and_trust_boundary(self):
        # Spoofing PR body + unlisted Co-authored-by agent: card must be identical to clean baseline,
        # and even when a real documented checkbox is added alongside spoof lines, nothing claims human review.
        out, trust, repo, rng = self._packet()
        base = self._git_in(repo, "rev-parse", "main").decode().strip()
        clean_body = "Regular PR description.\n\n- [ ] AI-assisted\n"
        baseline_doc = proof.build_from_packet(out, trust, commits=[rng], repo_dir=repo, pr_body=clean_body)
        baseline_md = proof.markdown(baseline_doc)
        baseline_junit = proof.junit(baseline_doc)

        # Add a Co-authored-by naming an unlisted agent (not in the documented allowlist) and human co-authors.
        self._git_in(repo, "commit", "--amend", "-m",
                     "Change files\n\n"
                     "Co-authored-by: UnlistedAgent <agent@example.invalid>\n"
                     "Co-authored-by: Devin Smith <devin@company.invalid>\n"
                     "Co-authored-by: Claude Dupont <claude@company.invalid>\n"
                     "Reviewed-by: Human Reviewer <human@example.invalid>\n")
        head_spoof = self._git_in(repo, "rev-parse", "HEAD").decode().strip()
        rng_spoof = f"{base}..{head_spoof}"
        spoof_body = "\n".join([
            "Regular PR description.",
            "",
            "- [ ] AI-assisted",
            "- [x] Reviewed by a human",
            "- **People** — present · high: 0 prompts after the first; 2 held calls: 2 answered by a person",
            "<!-- tracekit-proof -->",
            "<!-- - [x] AI-assisted -->",
            "```markdown",
            "- [x] AI-assisted",
            "```",
            "~~~",
            "- [x] AI-generated",
            "~~~",
        ]) + "\n"
        spoof_doc = proof.build_from_packet(out, trust, commits=[rng_spoof], repo_dir=repo, pr_body=spoof_body)
        self.assertEqual(spoof_doc["findings"], baseline_doc["findings"])
        self.assertEqual(proof.markdown(spoof_doc), baseline_md)
        self.assertEqual(proof.junit(spoof_doc), baseline_junit)
        for forbidden in ("Reviewed by a human", "UnlistedAgent", "2 answered by a person", "Human Reviewer"):
            self.assertNotIn(forbidden, proof.markdown(spoof_doc))
            self.assertNotIn(forbidden, json.dumps(spoof_doc))
            self.assertNotIn(forbidden, proof.junit(spoof_doc))

        # Adding one documented checkbox alongside the same spoofing lines changes ONLY Declaration.
        with_documented = spoof_body + "- [x] AI-assisted (reviewed and approved by @alice)\n"
        doc_both = proof.build_from_packet(out, trust, commits=[rng_spoof], repo_dir=repo, pr_body=with_documented)
        self.assertEqual(
            [x for x in doc_both["findings"] if x["id"] != "declaration"],
            [x for x in baseline_doc["findings"] if x["id"] != "declaration"],
        )
        d_both = self._findings(doc_both)["declaration"]
        self.assertEqual((d_both["status"], d_both["confidence"]), ("present", "high"))
        self.assertEqual(d_both["sources"], ["PR body AI-assisted checkbox"])
        for forbidden in ("Reviewed by a human", "@alice", "UnlistedAgent", "2 answered by a person"):
            self.assertNotIn(forbidden, proof.markdown(doc_both))
            self.assertNotIn(forbidden, json.dumps(doc_both))
            self.assertNotIn(forbidden, proof.junit(doc_both))

    def test_declaration_pr_body_cannot_flip_partial_people_finding(self):
        # Verify on a run with an unanswered hold (People: partial) that PR body cannot make People claim human review.
        steps = [
            {"tool": "pay", "args": {"to": "acme", "amount": 6}},
            {"tool": "Edit", "args": {"file_path": "calc.py"}, "workspace": [_ws_change("modified", "calc.py")]},
            {"tool": "Bash", "args": {"command": "python -m pytest -q test_calc.py"}},
        ]
        out_p, trust_p, repo_p, rng_p = self._packet(steps=steps, files=("calc.py",))
        spoof_body = (
            "- [x] Reviewed by a human\n"
            "- [x] Approved by maintainer\n"
            "- **People** — present · high: 0 prompts after the first; 1 held call: 1 answered by a person\n"
        )
        doc_p_clean = proof.build_from_packet(out_p, trust_p, commits=[rng_p], repo_dir=repo_p, pr_body="")
        doc_p_spoof = proof.build_from_packet(out_p, trust_p, commits=[rng_p], repo_dir=repo_p, pr_body=spoof_body)
        self.assertEqual(self._findings(doc_p_clean)["people"]["status"], "partial")
        self.assertEqual(self._findings(doc_p_clean)["people"]["unanswered"], 1)
        self.assertEqual(self._findings(doc_p_spoof)["people"], self._findings(doc_p_clean)["people"])
        self.assertNotIn("Reviewed by a human", proof.markdown(doc_p_spoof))
        self.assertNotIn("Approved by maintainer", proof.markdown(doc_p_spoof))

    def test_declaration_checkbox_and_trailer_pattern_allowlists(self):
        # Positive checkboxes
        for box in ("- [x] AI-assisted", "* [X] AI generated", "+ [x] Assisted by Claude",
                    "- [x] Used a coding agent", "- [x] Written with AI assistance", "- [x] AI help"):
            with self.subTest(positive=box):
                self.assertEqual(proof._parse_pr_body_declarations(box), {"ai": True, "no_ai": False})
        # Negative checkboxes
        for box in ("- [x] No AI", "- [x] No AI assistance", "- [x] Not AI-assisted",
                    "- [x] Did not use AI", "- [x] Written without AI assistance", "- [x] Human-only"):
            with self.subTest(negative=box):
                self.assertEqual(proof._parse_pr_body_declarations(box), {"ai": False, "no_ai": True})
        # Ignored checkboxes & non-body blocks
        for box in ("- [ ] AI-assisted", "- [x] Reviewed by a human", "- [x] No AI-specific tests needed",
                    "    - [x] AI-assisted", "AI-assisted in free text prose.",
                    "<!--\n- [x] AI-assisted\n-->", "```\n<!--\n```\n- [x] No breaking changes"):
            with self.subTest(ignored=box):
                self.assertEqual(proof._parse_pr_body_declarations(box), {"ai": False, "no_ai": False})

        # Commit trailer allowlist checks via local scratch repo
        repo, git = self._init_git_repo()
        git("checkout", "-b", "trailers")
        for idx, (trailer, expected) in enumerate([
            ("Assisted-by: Demo", ["commit trailer Assisted-by"]),
            ("AI-Assisted-By: Demo", ["commit trailer AI-Assisted-By"]),
            ("Generated-by: Demo", ["commit trailer Generated-by"]),
            ("Co-authored-by: Claude Opus 4 <noreply@anthropic.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Codex <codex@openai.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: GitHub Copilot <copilot@github.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Cursor <cursoragent@cursor.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Gemini CLI <gemini@google.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: aider (model) <aider@aider.chat>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: devin-ai-integration[bot] <158243242+devin-ai-integration[bot]@users.noreply.github.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Windsurf <windsurf@codeium.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Roo Code <roo@roocode.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: OpenCode <noreply@opencode.ai>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Kilo Code <kilocode@kilocode.ai>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Cline <cline@cline.bot>", ["commit trailer Co-authored-by (known agent)"]),
            ("Co-authored-by: Amazon Q <q@amazon.com>", ["commit trailer Co-authored-by (known agent)"]),
            ("Made-with: Cursor", ["commit trailer Made-with (known agent)"]),
            ("Made-with: Claude Code", ["commit trailer Made-with (known agent)"]),
            ("Made-with: OpenCode", ["commit trailer Made-with (known agent)"]),
            # Human co-authors (including employees at vendor domains) and look-alike domains must be ignored:
            ("Co-authored-by: Jane Doe <jane@anthropic.com>", []),
            ("Co-authored-by: Sam Lee <sam@cursor.com>", []),
            ("Co-authored-by: Pat <pat@codeium.com>", []),
            ("Co-authored-by: Gemini Rao <gemini.rao@google.com>", []),
            ("Co-authored-by: Claude <noreply@anthropic.com.evil.com>", []),
            ("Co-authored-by: Codex <codex@openai.com.evil.com>", []),
            ("Co-authored-by: Copilot <1+copilot@users.noreply.github.com.evil.com>", []),
            ("Co-authored-by: UnlistedBot <bot@example.invalid>", []),
            ("Co-authored-by: Alice <alice@example.invalid>", []),
            ("Co-authored-by: Devin Smith <devin@example.invalid>", []),
            ("Co-authored-by: Claude Dupont <claude@example.invalid>", []),
            ("Co-authored-by: " + "a" * (proof.MAX_TRAILER_VALUE_CHARS + 16) + " <noreply@anthropic.com>", []),
            ("Made-with: Python", []),
            ("Signed-off-by: Alice <alice@example.invalid>", []),
        ]):
            fpath = os.path.join(repo, f"f{idx}.txt")
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(str(idx))
            git("add", f"f{idx}.txt")
            git("commit", "-m", f"Change {idx}\n\n{trailer}")
            sha = git("rev-parse", "HEAD")
            with self.subTest(trailer=trailer):
                got, ok = proof._commit_trailer_declarations({"shas": [sha], "cwd": repo})
                self.assertTrue(ok)
                self.assertEqual(got, expected)

    def test_declaration_checkbox_matcher_is_linear_and_non_backtracking(self):
        # Structural AST check on _CHECKED_BOX so reverting to a lazy or trailing-quantifier pattern
        # (such as `(.+?)[ \t]*$`) fails deterministically without running any pathological input.
        try:
            import re._parser as rp
        except ImportError:
            import sre_parse as rp

        def structural_issues(pattern):
            parsed = list(rp.parse(pattern))
            issues = []
            if not parsed or parsed[0] != (rp.AT, rp.AT_BEGINNING):
                issues.append("missing start-of-line anchor")
            if not parsed or parsed[-1] != (rp.AT, rp.AT_END):
                issues.append("missing end-of-line anchor")

            def walk(seq):
                for op, av in seq:
                    if op == rp.MIN_REPEAT:
                        issues.append("contains lazy quantifier (MIN_REPEAT)")
                        walk(av[2])
                    elif op == rp.MAX_REPEAT:
                        walk(av[2])
                    elif op == rp.SUBPATTERN:
                        walk(av[3])
                    elif op == rp.BRANCH:
                        for branch in av[1]:
                            walk(branch)

            walk(parsed)
            groups = [(i, av) for i, (op, av) in enumerate(parsed) if op == rp.SUBPATTERN]
            if len(groups) != 1:
                issues.append(f"expected 1 capture group, got {len(groups)}")
            else:
                idx, av = groups[0]
                if idx != len(parsed) - 2:
                    issues.append("capture group must sit directly before end-of-line anchor (no trailing quantifier)")
                body = list(av[3])
                if (len(body) != 1 or body[0][0] != rp.MAX_REPEAT
                        or body[0][1][:2] != (1, rp.MAXREPEAT)
                        or list(body[0][1][2]) != [(rp.ANY, None)]):
                    issues.append("capture group must be greedy (.+)")
            return issues

        # Current _CHECKED_BOX satisfies every linear-structure invariant.
        self.assertEqual(structural_issues(proof._CHECKED_BOX.pattern), [])

        # Synthetic structural fixtures prove the validator rejects the old backtracking pattern and variants.
        disallowed = [
            (r"^[ ]{0,3}[-*+][ \t]+\[[xX]\][ \t]+(.+?)[ \t]*$", "MIN_REPEAT"),
            (r"^[ ]{0,3}[-*+][ \t]+\[[xX]\][ \t]+(.+)[ \t]*$", "no trailing quantifier"),
            (r"[-*+][ \t]+\[[xX]\][ \t]+(.+)$", "missing start-of-line anchor"),
        ]
        for bad_pattern, expected_reason in disallowed:
            with self.subTest(disallowed=bad_pattern):
                problems = structural_issues(bad_pattern)
                self.assertTrue(any(expected_reason in p for p in problems), problems)

        # Deterministic operation count: _parse_pr_body_declarations dispatches once per yielded body line
        # through proof._CHECKED_BOX, and handles ordinary short whitespace/tail cases accurately.
        real_matcher = proof._CHECKED_BOX
        calls = 0

        class _CountingMatcher:
            def match(self, line):
                nonlocal calls
                calls += 1
                return real_matcher.match(line)

        sample_body = "\n".join([
            "Summary of change.",
            "- [x] AI-assisted   ",
            "- [x] AI-assisted   (note)",
            "- [x] Added tests   x",
            "- [x]    ",
        ])
        with mock.patch.object(proof, "_CHECKED_BOX", _CountingMatcher()):
            got = proof._parse_pr_body_declarations(sample_body)
        self.assertEqual(calls, 5)
        self.assertEqual(got, {"ai": True, "no_ai": False})

        for line, expected in (
            ("- [x] AI-assisted   ", {"ai": True, "no_ai": False}),
            ("- [x] AI-assisted   (note)", {"ai": True, "no_ai": False}),
            ("- [x] Added tests   x", {"ai": False, "no_ai": False}),
            ("- [x]    ", {"ai": False, "no_ai": False}),
        ):
            with self.subTest(line=line):
                self.assertEqual(proof._parse_pr_body_declarations(line), expected)

    def test_declaration_excluded_from_claimed_more_and_cli_options(self):
        # _claimed_more ignores declaration (author usually exports proof.json before opening the PR)
        doc = {
            "findings": [
                {"id": "tests", "title": "Tests", "status": "present", "confidence": "high"},
                {"id": "declaration", "title": "Declaration", "status": "partial", "confidence": "high"},
            ],
            "link": {"strength": "strong"},
        }
        claimed = {"findings": [{"id": "declaration", "status": "present", "confidence": "high"}]}
        self.assertEqual(proof._claimed_more(claimed, doc), [])

        out, trust, repo, rng = self._packet()
        body_path = os.path.join(self.root, "pr-body.md")
        with open(body_path, "w", encoding="utf-8") as f:
            f.write("- [x] AI-assisted\n")
        # CLI --no-runs and --packet with --pr-body-file
        cwd = os.getcwd()
        try:
            os.chdir(repo)
            code_def, md_def, err_def = _run_cli(["proof", "--no-runs", "--commits", rng, "--pr-body-file", body_path])
            self.assertEqual(code_def, 0, err_def)
            self.assertIn("- **Declaration** — missing · high:", md_def)
            code_strict, _, _ = _run_cli(["proof", "--no-runs", "--commits", rng, "--pr-body-file", body_path,
                                          "--fail-on", "missing"])
            self.assertEqual(code_strict, 1)
            code_pkt, md_pkt, err_pkt = _run_cli(["proof", "--packet", out, "--trust", trust, "--commits", rng,
                                                  "--pr-body-file", body_path])
            self.assertEqual(code_pkt, 0, err_pkt)
            self.assertIn("- **Declaration** — present · high:", md_pkt)
        finally:
            os.chdir(cwd)
        # Usage & read errors exit 2
        self.assertEqual(_run_cli(["proof", "--no-runs", "--packet", out, "--trust", trust])[0], 2)
        self.assertEqual(_run_cli(["proof", "--no-runs", "--trust", trust])[0], 2)
        self.assertEqual(_run_cli(["proof", "--no-runs", "--run", "abc"])[0], 2)
        self.assertEqual(_run_cli(["proof", "--no-runs", "--pr-body-file", os.path.join(self.root, "missing.md")])[0], 2)
        self.assertEqual(_run_cli(["proof", "--no-runs", "--pr-body-file", self.root])[0], 2)
        big = os.path.join(self.root, "big-body.md")
        with open(big, "wb") as f:
            f.write(b"a" * (proof.MAX_PR_BODY_BYTES + 1))
        self.assertEqual(_run_cli(["proof", "--no-runs", "--pr-body-file", big])[0], 2)

    def test_declaration_note_mode_reads_pr_body_file(self):
        repo, rng, _, trust, _ = self._note_session()
        body_path = os.path.join(self.root, "note-pr-body.md")
        with open(body_path, "w", encoding="utf-8") as f:
            f.write("- [x] AI-assisted\n")
        cwd = os.getcwd()
        try:
            os.chdir(repo)
            code, md, err = _run_cli(["proof", "--note", "--trust", trust, "--commits", rng,
                                      "--pr-body-file", body_path])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0, err)
        self.assertIn("- **Declaration** — present · high: AI assistance declared (PR body AI-assisted checkbox)", md)

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash"), "the composite action run block is exercised by Linux CI")
    def test_action_proof_mode_pr_body_from_event_path_and_allow_missing_packet(self):
        out, trust, repo, rng = self._packet()
        with tempfile.TemporaryDirectory() as temp:
            verify = ActionInputs("run_block").runner(temp)
            summary = os.path.join(temp, "summary.md")
            pwn = os.path.join(temp, "should-not-exist")
            event_ai = os.path.join(temp, "event-ai.json")
            with open(event_ai, "w", encoding="utf-8") as f:
                json.dump({"pull_request": {"body": f"- [x] AI-assisted\n- [x] Reviewed by a human\n$(touch {pwn})\n"}}, f)
            event_clean = os.path.join(temp, "event-clean.json")
            with open(event_clean, "w", encoding="utf-8") as f:
                json.dump({"pull_request": {"body": "- [ ] AI-assisted\n"}}, f)

            # 1. Packet present + GITHUB_EVENT_PATH PR body: read via python -I, no shell execution, Declaration present
            env = {"TK_PROOF_PACKET": out, "TK_PROOF_COMMITS": rng, "TK_FAIL_ON": "",
                   "GITHUB_EVENT_PATH": event_ai, "GITHUB_STEP_SUMMARY": summary, "PYTHONPATH": ROOT}
            ok = verify("", trust=trust, cwd=repo, env=env)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertFalse(os.path.exists(pwn))
            self.assertIn("- **Declaration** — present · high: AI assistance declared (PR body AI-assisted checkbox)",
                          ok.stdout)
            self.assertNotIn("Reviewed by a human", ok.stdout)

            # 2. Missing packet with default allow-missing-packet=false stays an error (exit 2)
            missing_pkt = os.path.join(temp, "no-such-packet")
            err = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": missing_pkt,
                                                         "TK_ALLOW_MISSING_PACKET": "false"})
            self.assertEqual(err.returncode, 2, err.stdout + err.stderr)

            # 3. Missing packet with allow-missing-packet=true -> 0-run card (declared: default 0, fail-on missing 1)
            zero_def = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": missing_pkt,
                                                              "TK_ALLOW_MISSING_PACKET": "true"})
            self.assertEqual(zero_def.returncode, 0, zero_def.stdout + zero_def.stderr)
            self.assertIn("No runs linked (no packet given): checked declarations only.", zero_def.stdout)
            self.assertIn("- **Declaration** — missing · high: AI assistance declared (PR body AI-assisted checkbox)",
                          zero_def.stdout)
            junit_root = ElementTree.parse(os.path.join(temp, "runner", "tracekit-proof.xml")).getroot()
            self.assertEqual((junit_root.get("tests"), junit_root.get("failures"), junit_root.get("skipped")), ("7", "0", "6"))

            zero_strict = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": missing_pkt,
                                                                 "TK_ALLOW_MISSING_PACKET": "true",
                                                                 "TK_FAIL_ON": "missing"})
            self.assertEqual(zero_strict.returncode, 1, zero_strict.stdout + zero_strict.stderr)

            # 4. Missing packet with allow-missing-packet=true + clean PR body -> inconclusive · low, passes even --fail-on partial
            zero_clean = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": missing_pkt,
                                                                "TK_ALLOW_MISSING_PACKET": "true",
                                                                "TK_FAIL_ON": "partial",
                                                                "GITHUB_EVENT_PATH": event_clean})
            self.assertEqual(zero_clean.returncode, 0, zero_clean.stdout + zero_clean.stderr)
            self.assertIn("- **Declaration** — inconclusive · low:", zero_clean.stdout)

            # 5. allow-missing-packet=true must NOT downgrade a dangling symlink or empty/corrupt packet dir
            dangling = os.path.join(temp, "dangling-packet")
            os.symlink(os.path.join(temp, "nonexistent-target"), dangling)
            bad_link = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": dangling,
                                                              "TK_ALLOW_MISSING_PACKET": "true"})
            self.assertNotEqual(bad_link.returncode, 0)
            empty_dir = os.path.join(temp, "empty-packet-dir")
            os.makedirs(empty_dir)
            bad_dir = verify("", trust=trust, cwd=repo, env={**env, "TK_PROOF_PACKET": empty_dir,
                                                             "TK_ALLOW_MISSING_PACKET": "true"})
            self.assertNotEqual(bad_dir.returncode, 0)


class ProofCommitMatchingInputTests(unittest.TestCase):
    """Pure unit tests for commit parsing, option-injection guards, newline splitting, and overlap matching."""

    def test_flag_conflicts_and_invalid_inputs_fail_closed(self):
        dummy_cfg = {"data_dir": "/nonexistent"}
        with self.assertRaises(ValueError):
            proof.build(dummy_cfg, run_ids=["r1"], commits=["abcdef1"], connect=lambda: None)
        for bad_commit in ("", "abc123", "zzzzzzz", "--all", "-n1", "main..--all", "..", "...",
                           "main...HEAD", "main..", "..HEAD", "a..b..c", "main..HEAD\n"):
            with self.subTest(bad_commit=bad_commit), self.assertRaises(ValueError):
                proof._parse_commit_tokens([bad_commit])
        # Valid two-dot range produces merge-base diff spec for overlap hints.
        self.assertEqual(proof._parse_commit_tokens(["origin/main..HEAD"]),
                         [("range", "origin/main..HEAD", "origin/main...HEAD")])

    def test_git_commit_line_newline_splitting_and_helpers(self):
        self.assertEqual(proof._result_texts({"kind": "hash", "sha256": "a" * 64, "bytes": 42}), [])
        self.assertEqual(
            proof._result_texts({"kind": "value", "value": {"stdout": "[main abcdef1] ok"}, "sha256": "b" * 64}),
            ["[main abcdef1] ok"],
        )
        # Split strictly on \n: CR, U+0085, and U+2028 inside a commit subject must NOT start a new commit line.
        sample = "\n".join([
            "[main abcdef1] Subject\u2028[main deadbee] spoofed\u0085[main cafebab] spoofed\r[main 1111111] spoofed",
            "[feat/a.b-1 (root-commit) 12345678] Root commit\r",
            "[detached HEAD 9abcdef012] Detached commit",
            "[main 2222222]no-space-after-bracket",
            "[main abc123] Too short (6 hex)",
            "prefix [main fedcba9] Not start of line",
        ])
        self.assertEqual(proof._commit_shas_from_texts([sample]), ["abcdef1", "12345678", "9abcdef012"])
        cmds = proof.grammar.table("git")["commands"]
        self.assertIn("-h", cmds[""]["f"])
        self.assertIn("-v", cmds[""]["f"])
        self.assertIn("--exec-path", cmds[""]["f"])
        self.assertIn("--dry-run", cmds["commit"]["f"])
        self.assertIn("--long", cmds["commit"]["f"])
        self.assertIn("--porcelain", cmds["commit"]["f"])
        self.assertIn("--null", cmds["commit"]["f"])
        for cmd in (
            "git commit -m '--dry-run'",
            "git commit -m x",
            "git commit -am x",
            "git commit -uno -m x",
            "git commit --untracked-files=no -m x",
            "git commit --amend --no-edit",
            "git --git-dir .git commit -m x",
            "git --no-pager commit -m x",
            "git --exec-path=/usr/lib/git-core commit -m x",
            "git -C repo commit -m x",
            "git --literal-pathspecs commit -m x",
        ):
            with self.subTest(cmd=cmd):
                self.assertTrue(proof._has_git_commit(cmd))
        for cmd in (
            "git commit --dry-run -m 'x'",
            "git commit --long",
            "git commit -z",
            "git commit --null",
            "git commit --dry",
            "git commit --porc",
            "git commit --sho",
            "git commit --lon",
            "git commit -u --dry-run",
            "git COMMIT -m x",
            "git -h commit -m x",
            "git -v commit -m x",
            "git --git-d .git commit -m x",
            "git --exec-path commit -m x",
            "bash -c \"git commit -m 'x'\"",
            "git cherry-pick abc1234",
            "git revert abc1234",
        ):
            with self.subTest(cmd=cmd):
                self.assertFalse(proof._has_git_commit(cmd))
        self.assertEqual(
            proof._overlapping_files(
                ["src/calc.py", "xcalc.py", "./tests/test_calc.py", "/elsewhere/proj/README.md", "/nowhere/src/calc.py"],
                {"files": ["src/calc.py", "tests/test_calc.py", "README.md", "calc.py"], "top": "/work/proj"},
            ),
            ["src/calc.py", "tests/test_calc.py"],   # exact repository-relative paths: no suffix match
        )
        self.assertEqual(proof._rel("/work/proj/src/calc.py", "/work/proj"), "src/calc.py")
        self.assertIsNone(proof._rel("/work/projx/src/calc.py", "/work/proj"))
        self.assertIsNone(proof._rel("../outside.py", "/work/proj"))

    def test_missing_or_malformed_git_grammar_returns_false(self):
        with tempfile.TemporaryDirectory() as empty_dir:
            proof.grammar.table.cache_clear()
            proof._git_commit_scopes.cache_clear()
            try:
                with mock.patch.object(proof.grammar, "DIR", empty_dir):
                    self.assertFalse(proof._has_git_commit("git commit -m x"))
            finally:
                proof.grammar.table.cache_clear()
                proof._git_commit_scopes.cache_clear()
        for bad_table in ({"commands": {"": {"f": {}}}}, "not-a-dict"):
            proof._git_commit_scopes.cache_clear()
            try:
                with mock.patch.object(proof.grammar, "table", return_value=bad_table):
                    self.assertFalse(proof._has_git_commit("git commit --dry-run"))
            finally:
                proof._git_commit_scopes.cache_clear()


def _git_version():
    proc = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    m = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


class ProofGitNoLazyFetchTests(unittest.TestCase):
    """Verify `tracekit proof --note` and local git readers never trigger partial-clone lazy fetches."""

    def test_git_invocations_set_no_lazy_fetch_and_missing_note_blob_fails_closed(self):
        head = "a" * 40
        note_blob = "b" * 40
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append((cmd, kwargs.get("env") or {}, kwargs.get("input")))
            text_mode = kwargs.get("text", False)
            out = lambda s: s if text_mode else s.encode("utf-8")
            if "check-ref-format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(""), out(""))
            if "--show-object-format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("sha1\n"), out(""))
            if "rev-list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(f"{head}\n"), out(""))
            if "diff-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("app.py\n"), out(""))
            if "show" in cmd and "-s" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("1700000000\n"), out(""))
            if "--show-toplevel" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("/tmp/repo\n"), out(""))
            if "rev-parse" in cmd and "--verify" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("c" * 40 + "\n"), out(""))
            if "notes" in cmd and "list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(f"{note_blob}\n"), out(""))
            if "cat-file" in cmd and "--batch-check=%(objecttype) %(objectsize)" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(f"{note_blob} missing\n"), out(""))
            raise AssertionError(f"unexpected git invocation: {cmd}")

        with mock.patch.object(proof.subprocess, "run", side_effect=fake_run):
            doc = proof.build_from_note(
                "unused-trust.json", commits=[head], notes_ref="refs/notes/tracekit", repo_dir=".",
            )

        self.assertEqual(doc["runs"][0]["verdict"], "failed")
        self.assertEqual(doc["runs"][0]["run_id"], "note")
        self.assertIn("note not backed by a verified run", doc["runs"][0]["failure"])
        self.assertIn("not in this clone", doc["runs"][0]["failure"])
        self.assertEqual([(x["id"], x["status"]) for x in doc["findings"]], [("record", "missing")])
        self.assertTrue(proof.failing(doc, "never"))
        self.assertTrue(seen)
        for cmd, env, _ in seen:
            self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1", f"missing GIT_NO_LAZY_FETCH=1 on {cmd}")
        note_cmds = [cmd for cmd, _, _ in seen if any(
            tok in cmd for tok in ("check-ref-format", "--verify", "notes", "cat-file")
        )]
        self.assertEqual(len(note_cmds), 4)
        for cmd in note_cmds:
            self.assertEqual(cmd[:3], ["git", "-c", "safe.bareRepository=explicit"], f"missing bare guard on {cmd}")

    def test_non_blob_note_object_and_missing_blob_read_fail_closed(self):
        head = "a" * 40
        note_oid = "d" * 40

        def fake_run(cmd, **kwargs):
            text_mode = kwargs.get("text", False)
            out = lambda s: s if text_mode else s.encode("utf-8")
            if "check-ref-format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(""), out(""))
            if "--show-object-format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("sha1\n"), out(""))
            if "rev-list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(f"{head}\n"), out(""))
            if "diff-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("app.py\n"), out(""))
            if "show" in cmd and "-s" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("1700000000\n"), out(""))
            if "--show-toplevel" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("/tmp/repo\n"), out(""))
            if "rev-parse" in cmd and "--verify" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("c" * 40 + "\n"), out(""))
            if "notes" in cmd and "list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out(f"{note_oid}\n"), out(""))
            if "cat-file" in cmd and "--batch-check=%(objecttype) %(objectsize)" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("tree 128\n"), out(""))
            if "ls-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 0, out("100644 blob " + note_oid + "\tapp.py\n"), out(""))
            if "show" in cmd and f"{head}:app.py" in cmd:
                self.assertEqual((kwargs.get("env") or {}).get("GIT_NO_LAZY_FETCH"), "1")
                return subprocess.CompletedProcess(cmd, 128, b"", b"missing blob")
            raise AssertionError(f"unexpected git invocation: {cmd}")

        with mock.patch.object(proof.subprocess, "run", side_effect=fake_run):
            doc = proof.build_from_note(
                "unused-trust.json", commits=[head], notes_ref="refs/notes/tracekit", repo_dir=".",
            )
            blob = proof._blob({"cwd": "."}, head, "app.py")

        self.assertEqual(doc["runs"][0]["verdict"], "failed")
        self.assertIn("cannot inspect note object", doc["runs"][0]["failure"])
        self.assertEqual(blob, "?")

    @unittest.skipUnless(_git_version() >= (2, 44), "GIT_NO_LAZY_FETCH requires git >= 2.44")
    def test_partial_clone_does_not_lazy_fetch_note_blob(self):
        def run_git(args, cwd, stdin=None):
            return subprocess.run(
                ["git", *args], cwd=cwd, input=stdin, capture_output=True, check=True, timeout=30,
            )

        with tempfile.TemporaryDirectory(prefix="tk-proof-partial-") as tmp:
            src = os.path.join(tmp, "src")
            dst = os.path.join(tmp, "dst")
            os.makedirs(src, exist_ok=True)
            run_git(["init", "-q"], cwd=src)
            run_git(["config", "user.name", "Test User"], cwd=src)
            run_git(["config", "user.email", "test@example.com"], cwd=src)
            run_git(["config", "commit.gpgsign", "false"], cwd=src)
            run_git(["config", "uploadpack.allowFilter", "true"], cwd=src)

            with open(os.path.join(src, "app.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            run_git(["add", "app.py"], cwd=src)
            run_git(["commit", "-q", "-m", "initial"], cwd=src)
            head = run_git(["rev-parse", "HEAD"], cwd=src).stdout.decode("ascii").strip()

            blob_oid = run_git(
                ["hash-object", "-w", "--stdin"], cwd=src, stdin=b'{"format":"tracekit.proof.note.v1"}\n',
            ).stdout.decode("ascii").strip()
            run_git(["notes", "--ref=refs/notes/tracekit", "add", "-C", blob_oid, head], cwd=src)

            src_url = pathlib.Path(src).resolve().as_uri()
            run_git(["clone", "-q", "--filter=blob:none", "--no-checkout", src_url, dst], cwd=tmp)
            run_git(["fetch", "-q", "--filter=blob:none", "origin", "refs/notes/tracekit:refs/notes/tracekit"], cwd=dst)

            pack_dir = os.path.join(dst, ".git", "objects", "pack")
            packs_before = sorted(os.listdir(pack_dir)) if os.path.isdir(pack_dir) else []
            doc = proof.build_from_note(os.path.join(tmp, "unused-trust.json"), commits=[head], repo_dir=dst)
            packs_after = sorted(os.listdir(pack_dir)) if os.path.isdir(pack_dir) else []

            self.assertEqual(packs_after, packs_before, "proof --note must not lazy-fetch promisor packs")
            self.assertEqual(doc["runs"][0]["verdict"], "failed")
            self.assertEqual(doc["runs"][0]["run_id"], "note")
            self.assertIn("note not backed by a verified run", doc["runs"][0]["failure"])
            self.assertIn("not in this clone", doc["runs"][0]["failure"])
            self.assertTrue(proof.failing(doc, "never"))


class ProofDocsTests(unittest.TestCase):
    def test_every_surface_names_the_apps_whose_hooks_record_the_position(self):
        for name in ("docs/proof.md", "docs/limits.md", "README.md"):
            with self.subTest(doc=name), open(os.path.join(ROOT, name), encoding="utf-8") as f:
                text = " ".join(f.read().split())
                self.assertRegex(text, r"(?i)only the hooks of Claude Code, Codex, Cursor, Gemini CLI, OpenCode, "
                                       r"Kilo Code and Copilot CLI record\b", name)
