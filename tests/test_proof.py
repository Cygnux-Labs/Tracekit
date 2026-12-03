"""`tracekit proof`: verified Markdown summary of one or more v2 runs for a pull request.
python3 -m pytest tests/test_proof.py -q"""
import contextlib
import hashlib
import io
import json
import os
import re
import socket
import sys
import time
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import machine_scale, wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import cli, proof, tailer, view  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.integrations import claude_code  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.verify import v2 as verify_v2  # noqa: E402
from tracekit.why.signed import EvidenceAlert  # noqa: E402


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

    def _record_session(self, prompt=None, steps=(), final_text=None, close=True, agent="claude-code"):
        """Record a Claude Code-style v2 run with optional prompt, tool steps, workspace effects, and final message."""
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
                run.complete(tid, status="ok" if ok else "error",
                             result={"stdout": out_text, "exit_code": 0 if ok else 1})
                if step.get("workspace"):
                    run.call("observe_workspace", tool_call_id=tid, scan="git",
                             changes=step["workspace"], more=step.get("ws_more", 0),
                             truncated=step.get("ws_truncated", False), elapsed_ms=3)
                line({"type": "user", "cwd": cwd, "message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": tid, "content": out_text,
                     **({"is_error": True} if not ok else {})}]}})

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
        self.assertIn("names kept privately — no retained content", md)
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
        # Only your own qualifying home prints as `~`; every other path prints as recorded and stays separate.
        self.assertIn("~/repo/app.py", md)
        self.assertIn("/Users/alice/work/calc.py", md)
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
        self.assertEqual(ws_paths, [
            "/home/bob/app.py",
            "/home/alice/app.py",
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
        self.assertEqual(code_multi, 1)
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
        self.assertEqual(code_bad, 1)
        self.assertIn("not found", err_bad)

    def test_cli_help_and_experimental_banner(self):
        code, out, err = _run_cli(["help", "proof"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("usage: tracekit proof", out)
        self.assertIn("tracekit proof is experimental", out)
