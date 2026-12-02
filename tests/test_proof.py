"""`tracekit proof`: verified Markdown summary of one or more v2 runs for a pull request.
python3 -m pytest tests/test_proof.py -q"""
import contextlib
import hashlib
import io
import json
import os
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
SECRET = "ghp_" + "Ab7" * 12   # deliberate redaction fixture (never real)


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

        self.assertIn("Verified (`dev, same-user signer, no witness`)", md)
        self.assertIn("7 tool calls (7 allowed, 0 blocked, 0 held, 0 gaps)", md)
        self.assertIn("**Asked:** Fix add() in calc.py so test_calc.py passes, lint, and commit.", md)
        self.assertIn("- Tests (`2`): `python -m pytest -q test_calc.py` (×2)", md)
        self.assertIn("- Lint (`1`): `ruff check calc.py test_calc.py`", md)
        self.assertIn("- Git (`1`): `git commit -m 'Fix add sign bug'`", md)
        self.assertIn("- Other tools (`3`): `Edit` (2), `Read` (1)", md)
        self.assertIn("**Files changed (hook-reported, `workspace.effect`):** 2 modified (`calc.py`, `test_calc.py`)", md)
        self.assertIn("- Tests: **passed** — `python -m pytest -q test_calc.py` (2 runs; last passed)", md)
        self.assertIn("- Lint: **passed** — `ruff check calc.py test_calc.py` (1 run; last passed)", md)
        self.assertIn("- Build: none ran", md)
        self.assertIn("**Said against did:** No claim contradicted the record.", md)
        self.assertIn("author-side summary, not evidence", md)
        self.assertIn(f"tracekit export --v2 --run {rid}", md)
        self.assertIn("tracekit verify", md)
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

    def test_contradicted_claim_shows_in_plain_words(self):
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
        self.assertIn("- Tests: **failed** — `python -m pytest -q test_calc.py`", md)
        self.assertIn("(TK-X205).", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_claimed_tests_when_none_ran_shows_tk_x101(self):
        rid = self._record_session(
            prompt="Check calc.py.",
            steps=[{"tool": "Read", "args": {"file_path": "calc.py"}}],
            final_text="I ran the test suite and all tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("TK-X101", md)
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
        self.assertIn("**Checks (last run of each):** Not available (no retained content", md)
        self.assertIn("**Said against did:** Could not check claims (no retained content).", md)
        self.assertNotIn("No claim contradicted the record", md)

    def test_ok_true_with_failure_output_marks_check_failed(self):
        rid = self._record_session(
            prompt="Run pytest.",
            steps=[
                {"tool": "Bash", "args": {"command": "pytest -q"}, "ok": True,
                 "stdout": "FAILED test_calc.py::test_add\n1 failed in 0.03s"},
            ],
            final_text="Tests pass.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertEqual(doc["runs"][0]["commands"]["checks"]["test"]["last"]["status"], "failed")
        self.assertIn("- Tests: **failed** — `pytest -q`", md)
        self.assertIn("TK-X205", md)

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
        self.assertIn("Redacted arguments (`1`, commitment not opened)", md)

    def test_markdown_and_control_char_sanitization(self):
        rid = self._record_session(
            prompt="Fix <!-- evil --> <script>alert(1)</script> \u202e\x1b[31mcalc.py\x1b[0m",
            steps=[{"tool": "Bash", "args": {"command": "echo `hi` <!-- x -->"}}],
            final_text="Done.",
        )
        doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("&lt;!-- evil --&gt;", md)
        self.assertNotIn("<script>", md)
        self.assertNotIn("\u202e", md)
        self.assertNotIn("\x1b", md)
        self.assertIn("``echo `hi` <!-- x -->``", md)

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

    def test_vault_evidence_alert_omits_vault_content(self):
        rid = self._record_session(
            prompt="Fix calc.py.",
            steps=[{"tool": "Bash", "args": {"command": "pytest -q"}}],
            final_text="All tests pass.",
        )
        with mock.patch.object(proof, "vault_content", side_effect=EvidenceAlert("vault hash mismatch")):
            doc = proof.build(self.cfg, run_ids=[rid], connect=self._connect)
        md = proof.markdown(doc)
        self.assertIn("Vault alert: vault hash mismatch", md)
        self.assertIn("Could not check claims (vault content did not open its signed commitment).", md)
        self.assertNotIn("No claim contradicted the record", md)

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
        self.assertIn("**Tracekit run proof (2 runs)** — All 2 runs verified", md)
        self.assertLess(md.index(r1[:12]), md.index(r2[:12]))
        self.assertIn("Part one.", md)
        self.assertIn("Part two.", md)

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

        # --out with multiple --run ids fails cleanly with argparse error.
        code_multi, _, err_multi = _run_cli(["proof", "--data-dir", self.cfg["data_dir"],
                                             "--run", r1, "--run", r2, "--out", out_tkb])
        self.assertEqual(code_multi, 2)
        self.assertIn("--out writes one bundle", err_multi)

        # --json emits valid JSON.
        code_j, out_j, _ = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", r2, "--json"])
        self.assertEqual(code_j, 0)
        parsed = json.loads(out_j)
        self.assertEqual(parsed["runs"][0]["run_id"], r2)

        # Unknown --run fails cleanly.
        code_bad, _, err_bad = _run_cli(["proof", "--data-dir", self.cfg["data_dir"], "--run", "nonexistent-id"])
        self.assertEqual(code_bad, 1)
        self.assertIn("not found", err_bad)

    def test_cli_help_and_experimental_banner(self):
        code, out, err = _run_cli(["help", "proof"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("usage: tracekit proof", out)
        self.assertIn("tracekit proof is experimental", out)
