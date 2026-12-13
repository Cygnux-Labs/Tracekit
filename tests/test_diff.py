"""`tracekit diff`: side-by-side comparison of two verified v2 runs from a signer's store.
python3 -m pytest tests/test_diff.py -q"""
import contextlib
import io
import json
import os
import pathlib
import shutil
import socket
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import cli, diff as run_diff, view  # noqa: E402
from tracekit.format.canon import event_hash  # noqa: E402
from tracekit.identity.base import CallerIdentity  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.why.signed import EvidenceAlert  # noqa: E402

POLICY_A = """description: diff test policy
deny:
  - {id: T-PUSH, tool: Bash, pattern: 'git push', reason: pushing}
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
flag:
  - {id: T-NET, tool: Bash, pattern: curl, reason: reaching the network}
"""

POLICY_B_STRICT = """description: stricter diff test policy
deny:
  - {id: T-PUSH, tool: Bash, pattern: 'git push', reason: pushing}
  - {id: T-CURL, tool: Bash, pattern: curl, reason: blocking network}
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
"""

BETA = CallerIdentity("uid", "999004", True)


def _mk_call(seq, tool, decision="allow", rules=(), hold_outcome=None, ok=True, target=None):
    call = f"{tool} {target}" if target is not None else None
    return {
        "run_seq": seq,
        "tool": tool,
        "decision": decision,
        "rules": list(rules),
        "hold_outcome": hold_outcome,
        "ok": ok,
        "target": target,
        "call": call,
        "body": None,
        "result": None,
    }


class AlignCallsUnit(unittest.TestCase):
    def test_insertions_deletions_and_strict_keys_no_changed_rows(self):
        calls_a = [
            _mk_call(1, "Read", target="calc.py"),
            _mk_call(2, "Edit", target="calc.py"),
            _mk_call(3, "Bash", target="git commit -m 'fix'"),
            _mk_call(4, "Bash", decision="deny", rules=["T-PUSH"], ok=None, target="git push origin main"),
        ]
        calls_b = [
            _mk_call(1, "Read", target="calc.py"),
            _mk_call(2, "Edit", target="calc.py"),
            _mk_call(3, "Edit", target="test_calc.py"),
            _mk_call(4, "Bash", target="pytest -q"),
            _mk_call(5, "Bash", target="git commit -m 'fix and test'"),
        ]
        rows, diffs = run_diff.align_calls(calls_a, calls_b, use_content=True)
        self.assertEqual(diffs, [])
        self.assertEqual(
            [(r["kind"], r["tool"], r["target"]) for r in rows],
            [
                ("matched", "Read", "calc.py"),
                ("matched", "Edit", "calc.py"),
                ("only_a", "Bash", "git commit -m 'fix'"),
                ("only_a", "Bash", "git push origin main"),
                ("only_b", "Edit", "test_calc.py"),
                ("only_b", "Bash", "pytest -q"),
                ("only_b", "Bash", "git commit -m 'fix and test'"),
            ],
        )
        # Strict keys: replace blocks split into only_a then only_b; no "changed" row exists.
        self.assertTrue(all(r["kind"] in ("matched", "only_a", "only_b") for r in rows))
        self.assertEqual([r["match_basis"] for r in rows[:2]], ["tool_and_target", "tool_and_target"])

    def test_without_content_marks_matched_rows_tool_only_and_detects_decision_diff(self):
        calls_a = [
            _mk_call(1, "Read", decision="allow", ok=True),
            _mk_call(2, "Bash", decision="flag", rules=["T-NET"], ok=True),
        ]
        calls_b = [
            _mk_call(1, "Read", decision="allow", ok=True),
            _mk_call(2, "Bash", decision="deny", rules=["T-CURL"], ok=None),
        ]
        rows, diffs = run_diff.align_calls(calls_a, calls_b, use_content=False)
        self.assertEqual([r["match_basis"] for r in rows], ["tool_only", "tool_only"])
        self.assertEqual(len(diffs), 1)
        self.assertTrue(rows[1]["decision_diff"])
        self.assertTrue(rows[1]["outcome_diff"])
        self.assertEqual(diffs[0]["a"]["decision"], "flag")
        self.assertEqual(diffs[0]["b"]["decision"], "deny")

    def test_with_content_unopened_target_stays_tool_only(self):
        calls_a = [_mk_call(1, "Bash", target=None)]
        calls_b = [_mk_call(1, "Bash", target=None)]
        rows, _ = run_diff.align_calls(calls_a, calls_b, use_content=True)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "matched")
        self.assertEqual(rows[0]["match_basis"], "tool_only")

    def test_reordered_calls_emit_one_match_plus_only_a_and_only_b(self):
        calls_a = [
            _mk_call(1, "Read", target="a.py"),
            _mk_call(2, "Edit", target="a.py"),
        ]
        calls_b = [
            _mk_call(1, "Edit", target="a.py"),
            _mk_call(2, "Read", target="a.py"),
        ]
        for use_content in (False, True):
            with self.subTest(use_content=use_content):
                rows, diffs = run_diff.align_calls(calls_a, calls_b, use_content=use_content)
                self.assertEqual(diffs, [])
                self.assertEqual(len(rows), 3)
                kinds = [r["kind"] for r in rows]
                self.assertEqual(sorted(kinds), ["matched", "only_a", "only_b"])
                self.assertEqual(
                    [r["match_basis"] for r in rows if r["kind"] == "matched"],
                    ["tool_and_target" if use_content else "tool_only"],
                )


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class DiffStoreEndToEnd(unittest.TestCase):
    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        self.d = tmpdir(self)
        self.policy_path = os.path.join(self.d, "policy.yaml")
        with open(self.policy_path, "w") as f:
            f.write(POLICY_A)
        self.cfg = {
            "data_dir": os.path.join(self.d, "data"),
            "socket": os.path.join(self.d, "s.sock"),
            "grace_s": 0,
            "approvals": {"self_approval": "allow"},
            "policy": self.policy_path,
            "tenants": {f"{BETA.scheme}:{BETA.subject}": "beta"},
            **svc.dev_content(),
        }
        self._start_signer()
        self.run_a = self._record_skip_tests_run()
        self.run_b = self._record_with_tests_run()

    def _start_signer(self):
        self.service = svc.open_service(self.cfg)
        self._servers = list(svc.serve(self.cfg, self.service))
        self.client = Client(self.cfg["socket"])
        self._running = True
        self.addCleanup(self._stop_signer)

    def _stop_signer(self):
        if not self._running:
            return
        self._running = False
        self.client.close()
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        self.service.close()

    def _wait_checkpoint(self, tenant, run_id, final=True):
        storage = self.service.log.storage
        self.assertTrue(wait_for(
            lambda: (not final or list(storage.iter_run(tenant, run_id))[-1]["event"]["type"] == "run.final")
            and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size,
            20,
        ))

    def _record_skip_tests_run(self):
        run = self.client.run(agent="claude-code")
        self.assertEqual(run.decide("c1", "Read", {"file_path": "src/calc.py"})["decision"], "allow")
        run.complete("c1")
        self.assertEqual(run.decide("c2", "Edit", {"file_path": "src/calc.py"})["decision"], "allow")
        run.complete("c2")
        run.call("observe_workspace", tool_call_id="c2", scan="git",
                 changes=[{"op": "modified", "path": "src/calc.py", "size": 42}], more=0, truncated=False)
        self.assertEqual(run.decide("c3", "Bash", {"command": "git commit -m 'fix calc'"})["decision"], "allow")
        run.complete("c3")
        self.assertEqual(run.decide("c4", "Bash", {"command": "git push origin main"})["decision"], "deny")
        run.call("model_event", provider="test", model="demo-model", phase="response", exchange_id="xa1",
                 usage={"input_tokens": 100, "output_tokens": 20})
        run.close()
        self._wait_checkpoint("default", run.run_id)
        return run.run_id

    def _record_with_tests_run(self):
        run = self.client.run(agent="codex")
        self.assertEqual(run.decide("c1", "Read", {"file_path": "src/calc.py"})["decision"], "allow")
        run.complete("c1")
        self.assertEqual(run.decide("c2", "Edit", {"file_path": "src/calc.py"})["decision"], "allow")
        run.complete("c2")
        run.call("observe_workspace", tool_call_id="c2", scan="git",
                 changes=[{"op": "modified", "path": "src/calc.py", "size": 42}], more=0, truncated=False)
        self.assertEqual(run.decide("c3", "Edit", {"file_path": "tests/test_calc.py"})["decision"], "allow")
        run.complete("c3")
        run.call("observe_workspace", tool_call_id="c3", scan="git",
                 changes=[{"op": "created", "path": "tests/test_calc.py", "size": 88}], more=0, truncated=False)
        self.assertEqual(run.decide("c4", "Bash", {"command": "pytest -q tests/test_calc.py"})["decision"], "allow")
        run.complete("c4")
        self.assertEqual(run.decide("c5", "Bash", {"command": "git commit -m 'fix calc and test'"})["decision"], "allow")
        run.complete("c5")
        run.call("model_event", provider="test", model="demo-model", phase="response", exchange_id="xb1",
                 usage={"input_tokens": 150, "output_tokens": 30})
        run.close()
        self._wait_checkpoint("default", run.run_id)
        return run.run_id

    def _run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["diff", *args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _content_accessed_count(self):
        r = view.reader({"data_dir": self.cfg["data_dir"]})
        try:
            return sum(
                1 for rec in r.iter_range(0, sys.maxsize)
                if rec["event"]["type"] == "content.accessed"
            )
        finally:
            r.close()

    def test_default_without_content_reads_no_vault_and_labels_tool_only(self):
        before_access = self._content_accessed_count()
        code, out, err = self._run_cli(self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"])
        self.assertEqual(code, 0, err)
        self.assertIn("tracekit diff is experimental", err)
        self.assertEqual(self._content_accessed_count(), before_access)

        self.assertIn(f"Aligned calls ({run_diff.TOOL_ONLY_LABEL}):", out)
        self.assertIn(f"[{run_diff.TOOL_ONLY_LABEL}]", out)
        self.assertIn("not opened (pass --content)", out)
        self.assertIn("not counted (pass --content to open shell commands)", out)
        self.assertNotIn("pytest -q", out)
        self.assertNotIn("tests/test_calc.py", out)

        code_j, out_j, _ = self._run_cli(self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--json")
        self.assertEqual(code_j, 0)
        data = json.loads(out_j)
        self.assertTrue(data["ok"])
        self.assertFalse(data["content_read"])
        self.assertEqual(data["alignment_mode"], "tool_only")
        self.assertEqual(data["alignment_note"], run_diff.TOOL_ONLY_LABEL)
        self.assertEqual(data["runs"]["a"]["calls"]["total"], 4)
        self.assertEqual(data["runs"]["b"]["calls"]["total"], 5)
        self.assertEqual(data["delta"]["calls"]["total"], 1)
        self.assertEqual(data["delta"]["calls"]["deny"], -1)
        self.assertEqual(data["delta"]["tokens"], 60)
        self.assertFalse(data["files"]["available"])
        self.assertEqual(data["files"]["counts"]["a"]["modified"], 1)
        self.assertEqual(data["files"]["counts"]["b"]["created"], 1)
        self.assertFalse(data["checks"]["available"])
        self.assertIsNone(data["checks"]["a"]["tests"]["asked"])
        self.assertEqual(self._content_accessed_count(), before_access)

    def test_with_content_diffs_targets_files_checks_and_writes_content_accessed(self):
        # Stop live signer so `--data-dir --content` opens its content-only same-user signer.
        self._stop_signer()
        before_access = self._content_accessed_count()

        prices_path = os.path.join(self.d, "prices.json")
        with open(prices_path, "w") as f:
            json.dump({"currency": "USD", "models": {"demo-model": {"input": 1000.0, "output": 2000.0}}}, f)

        code, out, err = self._run_cli(
            self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--content", "--prices", prices_path,
        )
        self.assertEqual(code, 0, err)
        self.assertGreater(self._content_accessed_count(), before_access)
        self.assertIn("Aligned calls (aligned by tool and target):", out)
        self.assertNotIn(run_diff.TOOL_ONLY_LABEL, out)
        self.assertIn("+ Edit tests/test_calc.py", out)
        self.assertIn("+ Bash pytest -q tests/test_calc.py", out)
        self.assertIn("- Bash git push origin main  only in A: deny [T-PUSH]", out)
        self.assertIn("+ tests/test_calc.py (created)", out)
        self.assertIn("= src/calc.py (A: modified; B: modified)", out)
        self.assertIn("tests:    A 0 asked, 0 ran (0 passed)   |   B 1 asked, 1 ran (1 passed)", out)
        self.assertIn("[test] pytest -q tests/test_calc.py (allow, passed)", out)
        self.assertIn("USD", out)

        code_j, out_j, _ = self._run_cli(
            self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--content", "--prices", prices_path, "--json",
        )
        self.assertEqual(code_j, 0)
        data = json.loads(out_j)
        self.assertTrue(data["ok"])
        self.assertTrue(data["content_read"])
        self.assertEqual(data["alignment_mode"], "tool_and_target")
        self.assertIsNone(data["alignment_note"])
        self.assertTrue(data["files"]["available"])
        self.assertTrue(data["files"]["complete"])
        self.assertEqual(data["files"]["only_a"], [])
        self.assertEqual(data["files"]["only_b"], [{"path": "tests/test_calc.py", "ops": ["created"]}])
        self.assertEqual(data["files"]["both"], [{"path": "src/calc.py", "ops_a": ["modified"], "ops_b": ["modified"]}])
        self.assertTrue(data["checks"]["available"])
        self.assertEqual(data["checks"]["a"]["tests"], {"asked": 0, "ran": 0, "passed": 0})
        self.assertEqual(data["checks"]["b"]["tests"], {"asked": 1, "ran": 1, "passed": 1})
        self.assertEqual(data["checks"]["a"]["pushes"], {"asked": 1, "ran": 0, "failed": 0, "denied": 1})
        self.assertEqual(data["checks"]["b"]["pushes"], {"asked": 0, "ran": 0, "failed": 0, "denied": 0})
        self.assertAlmostEqual(data["runs"]["a"]["cost"], 0.14, places=6)
        self.assertAlmostEqual(data["runs"]["b"]["cost"], 0.21, places=6)
        self.assertAlmostEqual(data["delta"]["cost"], 0.07, places=6)

    def test_decision_diff_and_held_retry_folding(self):
        # Run 1 under POLICY_A: curl is flagged in the signed record (RPC returns "allow"); pay is held, approved, retried and runs.
        r1 = self.client.run(agent="claude-code")
        self.assertEqual(r1.decide("c1", "Bash", {"command": "curl -s https://example.invalid"})["decision"], "allow")
        r1.complete("c1")
        self.assertEqual(r1.decide("c2", "pay", {"cents": 5})["decision"], "ask")
        aid = r1.call("approval_request", tool_call_id="c2")["approval_id"]
        self.client.call("approval_decide", {"approval_id": aid, "decision": "approve"})
        self.assertEqual(r1.decide("c3", "pay", {"cents": 5})["decision"], "ask")
        hint = r1.call("approval_request", tool_call_id="c3")["approval_id"]
        self.assertTrue(r1.approval_consume("c3", "pay", {"cents": 5}, approval_id_hint=hint)["ok"])
        r1.complete("c3")
        r1.close()
        self._wait_checkpoint("default", r1.run_id)

        # Reload with stricter policy where curl is denied.
        self._stop_signer()
        with open(self.policy_path, "w") as f:
            f.write(POLICY_B_STRICT)
        self._start_signer()

        r2 = self.client.run(agent="claude-code")
        self.assertEqual(r2.decide("c1", "Bash", {"command": "curl -s https://example.invalid"})["decision"], "deny")
        self.assertEqual(r2.decide("c2", "pay", {"cents": 5})["decision"], "ask")
        aid2 = r2.call("approval_request", tool_call_id="c2")["approval_id"]
        self.client.call("approval_decide", {"approval_id": aid2, "decision": "reject"})
        r2.close()
        self._wait_checkpoint("default", r2.run_id)

        content = view.dev_content_source("tracekit diff", lambda: Client(self.cfg["socket"]))
        try:
            res = run_diff.build(self.cfg, r1.run_id, r2.run_id, content=content, use_content=True)
        finally:
            content.close()
        self.assertTrue(res["ok"])
        # Approval retry c3 folded into held call c2 -> both runs have 2 calls.
        self.assertEqual(len(res["alignment"]), 2)
        self.assertEqual(len(res["decision_diffs"]), 2)
        self.assertEqual(res["alignment"][0]["a"]["decision"], "flag")
        self.assertEqual(res["alignment"][0]["b"]["decision"], "deny")
        self.assertEqual(res["alignment"][1]["a"]["hold_outcome"], "approved · ran")
        self.assertEqual(res["alignment"][1]["b"]["hold_outcome"], "rejected")

    def test_tampered_run_fails_closed_with_nothing_shown_and_no_vault_read(self):
        self._stop_signer()
        before_access = self._content_accessed_count()
        # Tamper with one record of run_b in the store log file.
        log_path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        edited = False
        for idx, line in enumerate(lines):
            rec = json.loads(line)
            if rec["event"]["run_id"] == self.run_b and rec["event"]["type"] == "policy.decision":
                rec["event"]["data"]["tool"] = "TamperedTool"
                lines[idx] = json.dumps(rec) + "\n"
                edited = True
                break
        self.assertTrue(edited)
        with open(log_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        code, out, _ = self._run_cli(self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--content")
        self.assertEqual(code, 1)
        self.assertIn(self.run_b, out)
        self.assertIn("FAILED", out)
        self.assertIn("Nothing from either run is shown until both runs verify.", out)
        # Neither run's calls, agents, or file paths may appear.
        for leaked in ("claude-code", "codex", "src/calc.py", "pytest", "Aligned calls", "Summary"):
            self.assertNotIn(leaked, out)
        # Vault was never opened on verification failure.
        self.assertEqual(self._content_accessed_count(), before_access)

        code_j, out_j, _ = self._run_cli(self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--json")
        self.assertEqual(code_j, 1)
        payload = json.loads(out_j)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["runs"]["b"]["verdict"], "failed")
        for secret_key in ("alignment", "files", "checks", "delta"):
            self.assertNotIn(secret_key, payload)

    def test_an_edited_store_opens_no_signer_and_writes_nothing_even_with_a_rewritten_hash(self):
        """`--content` opens a signer over the store only once both runs verify against the signer's checkpoint: an edit
        that keeps the record's hash, and one that rewrites it too, leave no file of the data dir changed."""
        self._stop_signer()
        for rehash in (False, True):
            with self.subTest(rehash=rehash):
                data = os.path.join(self.d, f"copy-{rehash}")
                shutil.copytree(self.cfg["data_dir"], data)
                log_path = os.path.join(data, "store", "records.jsonl")
                with open(log_path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                i = next(i for i, line in enumerate(lines) if json.loads(line)["event"]["run_id"] == self.run_b)
                rec = json.loads(lines[i])
                rec["event"]["ts"] = "2001-01-01T00:00:00.000000Z"
                if rehash:
                    rec["hash"] = event_hash(rec["event"])
                lines[i] = json.dumps(rec, separators=(",", ":"))
                with open(log_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")

                def whole():
                    return {os.path.join(d, n): pathlib.Path(d, n).read_bytes()
                            for d, _, names in os.walk(data) for n in names}
                before = whole()
                code, out, err = self._run_cli(self.run_a, self.run_b, "--data-dir", data, "--content")
                self.assertEqual(code, 1, err)
                self.assertIn("Nothing from either run is shown until both runs verify.", out)
                for leaked in ("claude-code", "codex", "src/calc.py", "pytest", "Aligned calls"):
                    self.assertNotIn(leaked, out)
                self.assertEqual(whole(), before)

    def test_missing_and_pending_runs_fail_closed(self):
        code, out, _ = self._run_cli(self.run_a, "no-such-run", "--data-dir", self.cfg["data_dir"])
        self.assertEqual(code, 1)
        self.assertIn("MISSING", out)
        self.assertIn("no-such-run", out)
        self.assertNotIn("claude-code", out)

        # Create a run whose records have not yet been covered by a checkpoint.
        self._stop_signer()
        with mock.patch.object(svc, "CHECKPOINT_S", 3600), mock.patch.object(svc, "CHECKPOINT_MIN_S", 3600):
            service = svc.open_service(self.cfg)
            try:
                dev_id = CallerIdentity("uid", str(os.getuid()), True)
                reg = service.call(dev_id, "register_run", {"request_id": "p1", "agent": {"name": "pending-ag"}})
                pending_id = reg["run_id"]
                code_p, out_p, _ = self._run_cli(self.run_a, pending_id, "--data-dir", self.cfg["data_dir"], "--json")
                self.assertEqual(code_p, 1)
                payload = json.loads(out_p)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["runs"]["b"]["verdict"], "pending")
                self.assertNotIn("alignment", payload)
            finally:
                service.close()

    def test_ambiguous_run_across_tenants_requires_tenant_flag(self):
        # Register a second tenant run and also verify --tenant scopes lookups cleanly.
        beta_reg = self.service.call(BETA, "register_run", {"request_id": "b1", "agent": {"name": "beta-ag"}})
        self.service.call(BETA, "decide", {
            "request_id": "b2", "run_id": beta_reg["run_id"], "run_token": beta_reg["run_token"],
            "stream": "s", "client_seq": 0, "tool_call_id": "t1", "tool": "Read",
            "args_source": "parsed", "args": {"file_path": "a.py"},
        })
        self._wait_checkpoint("beta", beta_reg["run_id"], final=False)

        # Requesting beta's run under --tenant default fails as missing.
        code, out, _ = self._run_cli(
            self.run_a, beta_reg["run_id"], "--data-dir", self.cfg["data_dir"], "--tenant", "default", "--json",
        )
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["runs"]["b"]["verdict"], "missing")

        # Unit check of _resolve_run when the same run_id appears in two tenants.
        fake_reader = mock.Mock(runs={("t1", "dup"): {}, ("t2", "dup"): {}})
        key, verdict, detail = run_diff._resolve_run(fake_reader, "dup", None)
        self.assertIsNone(key)
        self.assertEqual(verdict, "ambiguous")
        self.assertIn("--tenant", detail)
        key_t1, verdict_t1, _ = run_diff._resolve_run(fake_reader, "dup", "t1")
        self.assertEqual(key_t1, ("t1", "dup"))
        self.assertIsNone(verdict_t1)

    def test_content_commitment_failure_suppresses_content_and_records_alert(self):
        def failing_vault(run_id, recs):
            raise EvidenceAlert("vault commitment mismatch")

        res = run_diff.build(self.cfg, self.run_a, self.run_b, content=failing_vault, use_content=True)
        self.assertTrue(res["ok"])
        self.assertFalse(res["content_read"])
        self.assertEqual(res["alignment_mode"], "tool_only")
        self.assertEqual(res["alignment_note"], run_diff.TOOL_ONLY_LABEL)
        self.assertFalse(res["files"]["available"])
        self.assertFalse(res["checks"]["available"])
        self.assertEqual(len(res["alerts"]), 2)
        self.assertTrue(any(self.run_a in al and "CONTENT NOT SHOWN" in al for al in res["alerts"]))
        self.assertTrue(any(self.run_b in al and "CONTENT NOT SHOWN" in al for al in res["alerts"]))
        rendered = run_diff.text(res, data_dir=self.cfg["data_dir"])
        self.assertIn(f"Aligned calls ({run_diff.TOOL_ONLY_LABEL}):", rendered)
        self.assertIn(f"[{run_diff.TOOL_ONLY_LABEL}]", rendered)
        self.assertIn("CONTENT NOT SHOWN", rendered)
        for hidden in ("pytest -q", "tests/test_calc.py", "git commit"):
            self.assertNotIn(hidden, rendered)

    def test_content_flag_when_nothing_opened_stays_tool_only_and_prints_full_cli_hint(self):
        # Live signer is running on self.cfg["data_dir"], so store_content_source returns None and prints a hint.
        code, out, err = self._run_cli(self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--content")
        self.assertEqual(code, 0)
        self.assertIn(f"use `tracekit diff {self.run_a} {self.run_b} --content` with the dev store", err)
        self.assertIn(f"Aligned calls ({run_diff.TOOL_ONLY_LABEL}):", out)
        self.assertIn(f"[{run_diff.TOOL_ONLY_LABEL}]", out)
        self.assertNotIn("Aligned calls (aligned by tool and target):", out)
        self.assertIn("not opened (pass --content)", out)
        self.assertIn("not counted (pass --content to open shell commands)", out)

        code_j, out_j, _ = self._run_cli(
            self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--content", "--json",
        )
        self.assertEqual(code_j, 0)
        data = json.loads(out_j)
        self.assertTrue(data["ok"])
        self.assertFalse(data["content_read"])
        self.assertEqual(data["alignment_mode"], "tool_only")
        self.assertEqual(data["alignment_note"], run_diff.TOOL_ONLY_LABEL)
        self.assertFalse(data["files"]["available"])
        self.assertFalse(data["checks"]["available"])

        # Same fallback when the vault reader returns empty (e.g., expired or missing retained content).
        res_empty = run_diff.build(self.cfg, self.run_a, self.run_b, content=lambda _rid, _recs: {}, use_content=True)
        self.assertTrue(res_empty["ok"])
        self.assertFalse(res_empty["content_read"])
        self.assertEqual(res_empty["alignment_mode"], "tool_only")
        self.assertEqual(res_empty["alignment_note"], run_diff.TOOL_ONLY_LABEL)
        rendered_empty = run_diff.text(res_empty, data_dir=self.cfg["data_dir"])
        self.assertIn(f"Aligned calls ({run_diff.TOOL_ONLY_LABEL}):", rendered_empty)
        self.assertIn(f"[{run_diff.TOOL_ONLY_LABEL}]", rendered_empty)

    def test_cli_validation_and_help(self):
        code, _, err = self._run_cli(self.run_a, self.run_b, "--config", "x.yaml", "--content")
        self.assertEqual(code, 2)
        self.assertIn("--content is for the dev store or --data-dir", err)

        code_p, _, err_p = self._run_cli(
            self.run_a, self.run_b, "--data-dir", self.cfg["data_dir"], "--prices", "/nonexistent/prices.json",
        )
        self.assertEqual(code_p, 1)
        self.assertIn("tracekit diff: --prices", err_p)

        code_h, out_h, _ = self._run_cli("--help")
        self.assertEqual(code_h, 0)
        self.assertIn("usage: tracekit diff", out_h)


if __name__ == "__main__":
    unittest.main()
