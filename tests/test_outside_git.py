"""Unsigned outside git records (step 1: git-ai refs/notes/ai) for `tracekit proof` and `tracekit report`.
python3 -m pytest tests/test_outside_git.py -q"""
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import wait_for  # noqa: E402
from test_proof import POLICY, _run_cli, _ws_change  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import outside_git, proof, report, tailer, view  # noqa: E402
from tracekit.integrations import claude_code  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402


def _git(args, cwd, stdin=None, env=None):
    full_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        **(env or {}),
    }
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        input=stdin,
        env=full_env,
        capture_output=True,
        check=True,
    )


def _attach_git_ai_note(repo, commit, payload_bytes):
    oid = _git(["hash-object", "-w", "--stdin"], cwd=repo, stdin=payload_bytes).stdout.decode().strip()
    _git(["notes", "--ref=refs/notes/ai", "add", "-f", "-C", oid, commit], cwd=repo)


def _make_git_ai_note(attestations, metadata):
    return (attestations.rstrip("\n") + "\n---\n" + json.dumps(metadata) + "\n").encode("utf-8")


class TestGitAiParser(unittest.TestCase):
    def test_parses_v3_sessions_humans_and_quoted_paths(self):
        note = _make_git_ai_note(
            'src/app.py\n'
            '  s_c9883b05a2487d::t_9f8e7d6c5b4a32 1-10,15-20\n'
            '  s_c9883b05a2487d::t_a1b2c3d4e5f678 8-12\n'
            '  h_31dce776f88375 25-30\n'
            '"src/my file.py"\n'
            '  s_c9883b05a2487d::t_deadbeef012345 1-5\n',
            {
                "schema_version": "authorship/3.0.0",
                "git_ai_version": "1.4.5",
                "base_commit_sha": "a" * 40,
                "prompts": {},
                "humans": {
                    "h_31dce776f88375": {"author": "Private Person <private@example.com>"},
                },
                "sessions": {
                    "s_c9883b05a2487d": {
                        "agent_id": {
                            "tool": "claude",
                            "id": "conv_private_123",
                            "model": "claude-sonnet-4-5-20250514",
                        },
                        "human_author": "private@example.com",
                        "custom_attributes": {"secret_tag": "DO_NOT_ECHO"},
                    }
                },
            },
        )
        rec = outside_git.parse_git_ai_note(note, "1234567890abcdef" * 2 + "12345678")
        self.assertEqual(rec["format"], "git-ai")
        self.assertEqual(rec["ref"], "refs/notes/ai")
        self.assertIs(rec["verified"], False)
        self.assertEqual(rec["label"], "imported, not signer-observed")
        self.assertEqual(rec["status"], "parsed")
        self.assertEqual(rec["files_count"], 2)
        # src/app.py: union(1-10, 8-12, 15-20) = 12 + 6 = 18; "src/my file.py": 5 -> 23
        self.assertEqual(rec["ai_lines"], 23)
        self.assertEqual(rec["human_lines"], 6)
        self.assertEqual(rec["humans_count"], 1)
        self.assertEqual(len(rec["sessions"]), 1)
        self.assertEqual(rec["sessions"][0], {
            "session_id": "s_c9883b05a2487d",
            "tool": "claude",
            "model": "claude-sonnet-4-5-20250514",
            "lines": 23,
            "legacy": False,
        })
        blob = json.dumps(rec) + outside_git.markdown_block([rec]) + "\n".join(outside_git.report_lines([rec]))
        for hidden in ("src/app.py", "src/my file.py", "private@example.com", "Private Person", "DO_NOT_ECHO", "conv_private_123"):
            self.assertNotIn(hidden, blob)

    def test_parses_legacy_prompts_format(self):
        note = _make_git_ai_note(
            "src/lib.py\n  abcd1234abcd1234 1-10,15-16\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": "b" * 40,
                "prompts": {
                    "abcd1234abcd1234": {
                        "agent_id": {"tool": "cursor", "id": "legacy_1", "model": "gpt-4"},
                        "messages_url": "https://example.invalid/private-transcript",
                        "total_additions": 12,
                        "total_deletions": 0,
                        "accepted_lines": 12,
                        "overriden_lines": 0,
                    }
                },
            },
        )
        rec = outside_git.parse_git_ai_note(note, "deadbeef12345678")
        self.assertEqual(rec["status"], "parsed")
        self.assertEqual(rec["files_count"], 1)
        self.assertEqual(rec["ai_lines"], 12)
        self.assertEqual(rec["human_lines"], 0)
        self.assertEqual(rec["sessions"], [{
            "session_id": "abcd1234abcd1234",
            "tool": "cursor",
            "model": "gpt-4",
            "lines": 12,
            "legacy": True,
        }])
        self.assertNotIn("private-transcript", json.dumps(rec))

    def test_parses_seven_char_legacy_key_and_common_provider_model_ids(self):
        note = _make_git_ai_note(
            "src/lib.py\n  abcd123 1-5\n"
            "src/app.py\n  s_c9883b05a2487d::t_11112222333344 1-3\n"
            "  s_aabbccddeeff00::t_55556666777788 4-6\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": "b" * 40,
                "prompts": {
                    "abcd123": {
                        "agent_id": {"tool": "cursor", "id": "legacy7", "model": "anthropic/claude-sonnet-4"},
                        "total_additions": 5,
                        "total_deletions": 0,
                        "accepted_lines": 5,
                        "overriden_lines": 0,
                    }
                },
                "sessions": {
                    "s_c9883b05a2487d": {
                        "agent_id": {"tool": "claude", "id": "s1", "model": "us.anthropic.claude-sonnet-4-20250514-v1:0"},
                    },
                    "s_aabbccddeeff00": {
                        "agent_id": {"tool": "claude", "id": "s2", "model": "claude-sonnet-4@20250514"},
                    },
                },
            },
        )
        rec = outside_git.parse_git_ai_note(note, "deadbeef12345678")
        self.assertEqual(rec["status"], "parsed")
        self.assertEqual(rec["files_count"], 2)
        self.assertEqual(rec["ai_lines"], 11)
        by_sid = {s["session_id"]: s for s in rec["sessions"]}
        self.assertEqual(by_sid["abcd123"]["model"], "anthropic/claude-sonnet-4")
        self.assertTrue(by_sid["abcd123"]["legacy"])
        self.assertEqual(by_sid["s_c9883b05a2487d"]["model"], "us.anthropic.claude-sonnet-4-20250514-v1:0")
        self.assertEqual(by_sid["s_aabbccddeeff00"]["model"], "claude-sonnet-4@20250514")

        # Invalid legacy key lengths (6 or 8 hex chars) still fail cleanly.
        for bad_key in ("abc123", "abcd1234"):
            bad_note = _make_git_ai_note(
                f"src/lib.py\n  {bad_key} 1-2\n",
                {"schema_version": "authorship/3.0.0", "base_commit_sha": "b" * 40, "prompts": {}},
            )
            self.assertEqual(outside_git.parse_git_ai_note(bad_note, "deadbeef12345678")["status"], "unreadable")

    def test_untrusted_strings_rejected_to_unreadable(self):
        bad_values = [
            ("markdown_bold", "**PROVEN**"),
            ("markdown_link", "[verified](https://example.com)"),
            ("bare_url", "https://example.com/model"),
            ("http_scheme", "http:model"),
            ("leading_mention", "@reviewer"),
            ("dotdot_model", "vendor/../model"),
            ("html_tag", "<script>"),
            ("embedded_newline", "gpt-4\n- **Record** — present"),
            ("trailing_newline", "gpt-4\n"),
            ("ten_thousand_chars", "a" * 10_000),
        ]
        for name, bad in bad_values:
            with self.subTest(case=name):
                note = _make_git_ai_note(
                    "app.py\n  s_0123456789abcd::t_fedcba98765432 1-4\n",
                    {
                        "schema_version": "authorship/3.0.0",
                        "base_commit_sha": "c" * 40,
                        "prompts": {},
                        "sessions": {
                            "s_0123456789abcd": {
                                "agent_id": {"tool": bad, "id": "id1", "model": bad},
                            },
                            bad: {
                                "agent_id": {"tool": "claude", "id": "id2", "model": bad},
                            },
                        },
                    },
                )
                rec = outside_git.parse_git_ai_note(note, "abcdef1234567890")
                self.assertEqual(rec["status"], "parsed")
                self.assertIs(rec["verified"], False)
                self.assertEqual(len(rec["sessions"]), 2)
                for sess in rec["sessions"]:
                    self.assertEqual(sess["model"], "(unreadable)")
                by_sid = {s["session_id"]: s for s in rec["sessions"]}
                self.assertEqual(set(by_sid), {"s_0123456789abcd", "(unreadable)"})
                self.assertEqual(by_sid["s_0123456789abcd"]["tool"], "(unreadable)")
                self.assertEqual(by_sid["(unreadable)"]["tool"], "claude")

                md = outside_git.markdown_block([rec])
                rep = "\n".join(outside_git.report_lines([rec]))
                for rendered in (json.dumps(rec), md, rep):
                    self.assertNotIn("**PROVEN**", rendered)
                    self.assertNotIn("https://example.com", rendered)
                    self.assertNotIn("<script>", rendered)
                    self.assertNotIn("Record", rendered)
                    self.assertNotIn("a" * 100, rendered)
                # Ensure no raw newline injected extra Markdown bullets.
                self.assertEqual(len(md.splitlines()), 2)
                self.assertEqual(len(rep.splitlines()), 2)
                self.assertIn("(unreadable)", md)
                self.assertIn("(unreadable)", rep)
                self.assertIn("imported, not signer-observed", md)
                self.assertIn("imported, not signer-observed", rep)

    def test_malformed_and_oversized_notes_are_unreadable(self):
        cases = [
            ("missing_divider", b'{"schema_version": "authorship/3.0.0"}'),
            ("invalid_json", b"app.py\n  s_0123456789abcd::t_0123456789abcd 1\n---\n{not json"),
            ("wrong_schema", _make_git_ai_note("app.py\n  s_0123456789abcd::t_0123456789abcd 1", {"schema_version": "authorship/2.0.0"})),
            ("invalid_key", _make_git_ai_note("app.py\n  badkey 1-2", {"schema_version": "authorship/3.0.0", "prompts": {}})),
            ("out_of_range_line", _make_git_ai_note("app.py\n  s_0123456789abcd::t_0123456789abcd 1-99999999", {"schema_version": "authorship/3.0.0", "prompts": {}})),
            ("inverted_range", _make_git_ai_note("app.py\n  s_0123456789abcd::t_0123456789abcd 10-5", {"schema_version": "authorship/3.0.0", "prompts": {}})),
            ("invalid_utf8", b"\xff\xfe---\n{}"),
            ("oversized", b"x" * (outside_git.MAX_NOTE_BYTES + 1)),
        ]
        for name, raw in cases:
            with self.subTest(case=name):
                rec = outside_git.parse_git_ai_note(raw, "1111222233334444")
                self.assertEqual(rec["status"], "unreadable")
                self.assertIs(rec["verified"], False)
                self.assertEqual(rec["label"], "imported, not signer-observed")
                md = outside_git.markdown_block([rec])
                self.assertIn("imported, not signer-observed", md)
                self.assertIn("(unreadable)", md)


def _git_version():
    proc = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    m = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _init_plain_repo(path):
    os.makedirs(path, exist_ok=True)
    _git(["init", "-q"], cwd=path)
    _git(["config", "user.name", "Test User"], cwd=path)
    _git(["config", "user.email", "test@example.com"], cwd=path)
    _git(["config", "commit.gpgsign", "false"], cwd=path)


class TestOutsideGitRepoReader(unittest.TestCase):
    """Git reader tests that need no signer or Unix sockets (run on Windows too)."""

    def test_oversized_git_note_rejected_by_batch_check_size(self):
        with tempfile.TemporaryDirectory(prefix="tk-og-size-") as tmp:
            repo = os.path.join(tmp, "repo")
            _init_plain_repo(repo)
            with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            _git(["add", "app.py"], cwd=repo)
            _git(["commit", "-q", "-m", "initial"], cwd=repo)
            c1 = _git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()

            _attach_git_ai_note(repo, c1, b" " * (outside_git.MAX_NOTE_BYTES + 16))
            with mock.patch.object(outside_git, "parse_git_ai_note", wraps=outside_git.parse_git_ai_note) as spy:
                recs = outside_git.read_commits([c1], cwd=repo)
            self.assertEqual(spy.call_count, 0, "oversized blob must be rejected before reading")
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["status"], "unreadable")
            self.assertIn("1 MiB", recs[0]["reason"])
            self.assertIs(recs[0]["verified"], False)

    def test_git_invocations_enforce_no_lazy_fetch_and_explicit_bare_repo(self):
        seen_calls = []

        def fake_run(cmd, **kwargs):
            seen_calls.append((cmd, kwargs.get("env") or {}))
            if "rev-parse" in cmd:
                return subprocess.CompletedProcess(cmd, 0, b"a" * 40 + b"\n", b"")
            if "notes" in cmd:
                return subprocess.CompletedProcess(cmd, 0, f"{'b' * 40} {'c' * 40}\n".encode(), b"")
            if "--batch-check=%(objecttype) %(objectsize)" in cmd:
                return subprocess.CompletedProcess(cmd, 0, f"{'b' * 40} missing\n".encode(), b"")
            raise AssertionError(f"unexpected git call: {cmd}")

        with mock.patch.object(outside_git.subprocess, "run", side_effect=fake_run):
            recs, omitted = outside_git.read_commits_capped(["c" * 40], cwd=".")
        self.assertEqual(omitted, 0)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["status"], "unreadable")
        self.assertEqual(recs[0]["reason"], "note object is not in this clone")
        self.assertTrue(seen_calls)
        for cmd, env in seen_calls:
            self.assertEqual(cmd[:3], ["git", "-c", "safe.bareRepository=explicit"])
            self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1")

    @unittest.skipUnless(_git_version() >= (2, 44), "GIT_NO_LAZY_FETCH requires git >= 2.44")
    def test_partial_clone_does_not_lazy_fetch_note_blobs(self):
        with tempfile.TemporaryDirectory(prefix="tk-og-partial-") as tmp:
            src = os.path.join(tmp, "src")
            dst = os.path.join(tmp, "dst")
            _init_plain_repo(src)
            _git(["config", "uploadpack.allowFilter", "true"], cwd=src)
            with open(os.path.join(src, "app.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            _git(["add", "app.py"], cwd=src)
            _git(["commit", "-q", "-m", "initial"], cwd=src)
            c1 = _git(["rev-parse", "HEAD"], cwd=src).stdout.decode().strip()
            _attach_git_ai_note(src, c1, _make_git_ai_note(
                "app.py\n  s_c9883b05a2487d::t_11112222333344 1\n",
                {
                    "schema_version": "authorship/3.0.0",
                    "base_commit_sha": c1,
                    "prompts": {},
                    "sessions": {
                        "s_c9883b05a2487d": {
                            "agent_id": {"tool": "claude", "id": "p1", "model": "claude-sonnet-4-5-20250514"},
                        }
                    },
                },
            ))

            src_url = pathlib.Path(src).resolve().as_uri()
            _git(["clone", "-q", "--filter=blob:none", "--no-checkout", src_url, dst], cwd=tmp)
            _git(["fetch", "-q", "--filter=blob:none", "origin", "refs/notes/ai:refs/notes/ai"], cwd=dst)

            pack_dir = os.path.join(dst, ".git", "objects", "pack")
            packs_before = sorted(os.listdir(pack_dir)) if os.path.isdir(pack_dir) else []
            recs, omitted = outside_git.read_commits_capped([c1], cwd=dst)
            packs_after = sorted(os.listdir(pack_dir)) if os.path.isdir(pack_dir) else []

            self.assertEqual(omitted, 0)
            self.assertEqual(packs_after, packs_before, "reader must not lazy-fetch promisor packs")
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["status"], "unreadable")
            self.assertEqual(recs[0]["reason"], "note object is not in this clone")

    def test_commit_cap_limits_read_and_reports_omitted_commits(self):
        with tempfile.TemporaryDirectory(prefix="tk-og-cap-") as tmp:
            repo = os.path.join(tmp, "repo")
            _init_plain_repo(repo)
            shas = []
            for i in range(5):
                with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as f:
                    f.write(f"v = {i}\n")
                _git(["add", "app.py"], cwd=repo)
                _git(["commit", "-q", "-m", f"c{i}"], cwd=repo)
                sha = _git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()
                shas.append(sha)
                _attach_git_ai_note(repo, sha, _make_git_ai_note(
                    "app.py\n  s_c9883b05a2487d::t_11112222333344 1\n",
                    {
                        "schema_version": "authorship/3.0.0",
                        "base_commit_sha": shas[0],
                        "prompts": {},
                        "sessions": {
                            "s_c9883b05a2487d": {
                                "agent_id": {"tool": "claude", "id": f"s{i}", "model": "claude-sonnet-4-5-20250514"},
                            }
                        },
                    },
                ))

            with mock.patch.object(outside_git, "MAX_COMMITS", 3):
                recs, omitted = outside_git.read_commits_capped(shas, cwd=repo, limit=3)
                self.assertEqual(omitted, 2)
                self.assertEqual([r["commit"] for r in recs], shas[-3:])

                doc = proof.build_no_runs(commits=[f"{shas[0]}..{shas[-1]}"], repo_dir=repo)
                # Range has 4 commits (shas[1..4]); with MAX_COMMITS=3, 1 earlier commit is omitted.
                self.assertEqual(doc["outside_evidence_omitted_commits"], 1)
                self.assertEqual([r["commit"] for r in doc["outside_evidence"]], shas[-3:])
                md = proof.markdown(doc)
                self.assertIn("+1 earlier commit not checked for outside git records", md)

                rep_lines = "\n".join(outside_git.report_lines(recs, omitted_commits=omitted))
                self.assertIn("+2 earlier commits not checked for outside git records", rep_lines)


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class TestOutsideGitProofAndReportInvariance(unittest.TestCase):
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

    def _wait_final(self, run_id):
        def ready():
            r = view.reader(self.cfg)
            try:
                key = ("default", run_id)
                if key not in r.runs:
                    return False
                cp = r.checkpoint_latest()
                if not cp or r.runs[key]["seqs"][-1] >= cp[0]:
                    return False
                return any(x["event"]["type"] == "run.final" for x in r.iter_run(*key))
            finally:
                r.close()
        self.assertTrue(wait_for(ready, 5.0), f"run {run_id} did not finalize/checkpoint")

    def _make_synthetic_repo(self):
        repo = os.path.join(self.root, "repo")
        os.makedirs(repo)
        _git(["init", "-q"], cwd=repo)
        _git(["config", "user.name", "Test User"], cwd=repo)
        _git(["config", "user.email", "test@example.com"], cwd=repo)
        _git(["config", "commit.gpgsign", "false"], cwd=repo)
        with open(os.path.join(repo, "calc.py"), "w", encoding="utf-8") as f:
            f.write("def add(a, b):\n    return a - b\n")
        _git(["add", "calc.py"], cwd=repo)
        _git(["commit", "-q", "-m", "initial"], cwd=repo)
        base = _git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()

        calc_body = b"def add(a, b):\n    return a + b\n"
        test_body = b"from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"
        with open(os.path.join(repo, "calc.py"), "wb") as f:
            f.write(calc_body)
        with open(os.path.join(repo, "test_calc.py"), "wb") as f:
            f.write(test_body)
        _git(["add", "calc.py", "test_calc.py"], cwd=repo)
        _git(["commit", "-q", "-m", "fix add and add test"], cwd=repo)
        c1 = _git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()

        with open(os.path.join(repo, "helper.py"), "w", encoding="utf-8") as f:
            f.write("VALUE = 1\n")
        _git(["add", "helper.py"], cwd=repo)
        _git(["commit", "-q", "-m", "add helper"], cwd=repo)
        c2 = _git(["rev-parse", "HEAD"], cwd=repo).stdout.decode().strip()

        return repo, base, c1, c2, calc_body, test_body

    def _record_matching_run(self, repo, base, calc_body, test_body):
        run = self.client.run(agent="claude-code")
        send, sent = tailer._Sender(run, lambda: self.client.call("status")), []
        cwd = "/workspace/demo-calc"
        prompt = "Fix add() in calc.py and run pytest."
        run.observe(prompt, "claude:UserPromptSubmit", trust="trusted")
        claude_code.prompted(run, prompt)
        tailer._report(send, {
            "type": "user", "uuid": f"u-{run.run_id[:6]}", "cwd": cwd,
            "message": {"role": "user", "content": prompt},
        }, sent)

        steps = [
            ("Edit", {"file_path": os.path.join(repo, "calc.py"), "old_string": "a - b", "new_string": "a + b"},
             [_ws_change("modified", os.path.join(repo, "calc.py"), calc_body)], "ok"),
            ("Write", {"file_path": os.path.join(repo, "test_calc.py"), "content": test_body.decode()},
             [_ws_change("created", os.path.join(repo, "test_calc.py"), test_body)], "ok"),
            ("Write", {"file_path": os.path.join(repo, "helper.py"), "content": "VALUE = 1\n"},
             [_ws_change("created", os.path.join(repo, "helper.py"), b"VALUE = 1\n")], "ok"),
            ("Bash", {"command": "python -m pytest -q test_calc.py"}, None, "1 passed"),
        ]
        for i, (tool, args, ws, stdout) in enumerate(steps, 1):
            tid = f"tc_{i}"
            tailer._report(send, {
                "type": "assistant", "cwd": cwd,
                "message": {"id": f"m_{i}", "model": "claude-sonnet-4-5", "role": "assistant",
                            "content": [{"type": "tool_use", "id": tid, "name": tool, "input": args}]},
            }, sent)
            run.decide(tid, tool, args)
            run.complete(tid, status="ok", result={"stdout": stdout, "exit_code": 0})
            if ws:
                run.call("observe_workspace", tool_call_id=tid, scan="git", changes=ws,
                         more=0, truncated=False, elapsed_ms=3, head=base)
        run.close()
        self._wait_final(run.run_id)
        return run.run_id

    def test_invariance_across_author_packet_note_and_no_runs(self):
        repo, base, c1, c2, calc_body, test_body = self._make_synthetic_repo()
        rid = self._record_matching_run(repo, base, calc_body, test_body)
        trust = view.write_trust(os.path.join(self.root, "trust.json"), view.store_trust(self.cfg)[0])
        packet_dir = os.path.join(self.root, "packet")
        commit_range = f"{base}..{c2}"

        # Export packet and attach Tracekit proof note BEFORE any refs/notes/ai exist.
        doc_author_before = proof.build(
            self.cfg, run_ids=[rid], connect=self._connect,
            commits=[commit_range], repo_dir=repo, packet_out=packet_dir,
        )
        proof.build(
            self.cfg, run_ids=[rid], connect=self._connect,
            commits=[commit_range], repo_dir=repo, note_out=True,
        )
        doc_packet_before = proof.build_from_packet(packet_dir, trust, commits=[commit_range], repo_dir=repo)
        doc_note_before = proof.build_from_note(trust, commits=[commit_range], repo_dir=repo)
        doc_noruns_before = proof.build_no_runs(commits=[commit_range], repo_dir=repo)

        self.assertEqual(doc_author_before["outside_evidence"], [])
        self.assertEqual(doc_packet_before["outside_evidence"], [])
        self.assertEqual(doc_note_before["outside_evidence"], [])
        self.assertEqual(doc_noruns_before["outside_evidence"], [])
        self.assertNotIn("Outside git records", proof.markdown(doc_packet_before))

        # Attach both a valid git-ai note (C1) and a note with untrusted model strings (C2).
        _attach_git_ai_note(repo, c1, _make_git_ai_note(
            "calc.py\n  s_c9883b05a2487d::t_11112222333344 1-2\n"
            "test_calc.py\n  s_c9883b05a2487d::t_55556666777788 1-4\n"
            "  h_31dce776f88375 5\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": base,
                "prompts": {},
                "humans": {"h_31dce776f88375": {"author": "Test User <test@example.com>"}},
                "sessions": {
                    "s_c9883b05a2487d": {
                        "agent_id": {"tool": "claude", "id": "s1", "model": "claude-sonnet-4-5-20250514"},
                    }
                },
            },
        ))
        _attach_git_ai_note(repo, c2, _make_git_ai_note(
            "helper.py\n  s_aabbccddeeff00::t_00112233445566 1\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": c1,
                "prompts": {},
                "sessions": {
                    "s_aabbccddeeff00": {
                        "agent_id": {"tool": "claude", "id": "s2", "model": "**PROVEN**"},
                    }
                },
            },
        ))

        doc_author_after = proof.build(
            self.cfg, run_ids=[rid], connect=self._connect, commits=[commit_range], repo_dir=repo,
        )
        doc_packet_after = proof.build_from_packet(packet_dir, trust, commits=[commit_range], repo_dir=repo)
        doc_note_after = proof.build_from_note(trust, commits=[commit_range], repo_dir=repo)
        doc_noruns_after = proof.build_no_runs(commits=[commit_range], repo_dir=repo)

        levels = (None, "missing", "partial", "inconclusive", "never")
        for label, before, after in (
            ("author", doc_author_before, doc_author_after),
            ("packet", doc_packet_before, doc_packet_after),
            ("note", doc_note_before, doc_note_after),
            ("no-runs", doc_noruns_before, doc_noruns_after),
        ):
            with self.subTest(mode=label):
                # Hard isolation invariant: all 7 findings, JUnit XML, and exit codes stay identical.
                self.assertEqual(after["findings"], before["findings"])
                for lvl in levels:
                    self.assertEqual(proof.failing(after, lvl), proof.failing(before, lvl))
                    self.assertEqual(proof.junit(after, lvl), proof.junit(before, lvl))

                # Outside evidence present, strictly unsigned, and allowlisted.
                oe = after["outside_evidence"]
                self.assertEqual(len(oe), 2)
                self.assertTrue(all(item["verified"] is False for item in oe))
                self.assertTrue(all(item["label"] == "imported, not signer-observed" for item in oe))

                md = proof.markdown(after)
                self.assertIn("**Outside git records** (imported, not signer-observed — never verified, never graded)", md)
                section = md.split("**Outside git records**", 1)[1]
                bullets = [ln for ln in section.splitlines() if ln.startswith("- ")]
                self.assertEqual(len(bullets), 2)
                for b in bullets:
                    self.assertIn("imported, not signer-observed", b)
                self.assertIn("`claude` / `claude-sonnet-4-5-20250514`", section)
                self.assertIn("(unreadable)", section)
                self.assertNotIn("**PROVEN**", md)

        # In --no-runs mode, git-ai notes alone never satisfy Scope, Record, or Declaration.
        by_id = {f["id"]: f for f in doc_noruns_after["findings"]}
        self.assertEqual(by_id["scope"]["status"], "inconclusive")
        self.assertEqual(by_id["record"]["status"], "inconclusive")
        self.assertEqual(by_id["declaration"]["status"], "inconclusive")
        self.assertEqual(by_id["declaration"]["confidence"], "low")

    def test_reviewer_mode_reads_checked_out_commits_never_proof_json(self):
        repo, base, c1, c2, calc_body, test_body = self._make_synthetic_repo()
        rid = self._record_matching_run(repo, base, calc_body, test_body)
        trust = view.write_trust(os.path.join(self.root, "trust.json"), view.store_trust(self.cfg)[0])
        packet_dir = os.path.join(self.root, "packet_forged")
        commit_range = f"{base}..{c2}"

        proof.build(
            self.cfg, run_ids=[rid], connect=self._connect,
            commits=[commit_range], repo_dir=repo, packet_out=packet_dir,
        )
        # Inject a fake outside_evidence list into proof.json while the repo itself has no refs/notes/ai.
        card_path = os.path.join(packet_dir, proof.PACKET_CARD)
        with open(card_path, encoding="utf-8") as f:
            wrapped = json.load(f)
        wrapped["card"]["outside_evidence"] = [{
            "format": "git-ai",
            "ref": "refs/notes/ai",
            "commit": c1,
            "short_commit": c1[:12],
            "verified": True,
            "label": "forged",
            "status": "parsed",
            "files_count": 99,
            "ai_lines": 999,
            "human_lines": 0,
            "sessions": [{"session_id": "s_11112222333344", "tool": "claude", "model": "fake-model", "lines": 999, "legacy": False}],
            "humans_count": 0,
        }]
        with open(card_path, "w", encoding="utf-8") as f:
            json.dump(wrapped, f)

        doc = proof.build_from_packet(packet_dir, trust, commits=[commit_range], repo_dir=repo)
        self.assertEqual(doc["outside_evidence"], [])
        self.assertNotIn("fake-model", proof.markdown(doc))
        self.assertNotIn("Outside git records", proof.markdown(doc))

    def test_failed_packet_stays_failed_even_with_git_ai_note(self):
        repo, base, c1, c2, calc_body, test_body = self._make_synthetic_repo()
        rid = self._record_matching_run(repo, base, calc_body, test_body)
        trust = view.write_trust(os.path.join(self.root, "trust.json"), view.store_trust(self.cfg)[0])
        packet_dir = os.path.join(self.root, "packet_bad")
        commit_range = f"{base}..{c2}"

        proof.build(
            self.cfg, run_ids=[rid], connect=self._connect,
            commits=[commit_range], repo_dir=repo, packet_out=packet_dir,
        )
        _attach_git_ai_note(repo, c1, _make_git_ai_note(
            "calc.py\n  s_c9883b05a2487d::t_11112222333344 1-2\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": base,
                "prompts": {},
                "sessions": {
                    "s_c9883b05a2487d": {
                        "agent_id": {"tool": "claude", "id": "s1", "model": "claude-sonnet-4-5-20250514"},
                    }
                },
            },
        ))
        with open(os.path.join(packet_dir, proof.PACKET_RUNS), "wb") as f:
            f.write(b"not a valid tkb bundle")

        doc = proof.build_from_packet(packet_dir, trust, commits=[commit_range], repo_dir=repo)
        self.assertTrue(proof.failing(doc))
        self.assertEqual(doc["outside_evidence"], [])
        self.assertNotIn("Outside git records", proof.markdown(doc))

    def test_report_with_repo_shows_unsigned_records_without_altering_signed_counts(self):
        repo, base, c1, c2, calc_body, test_body = self._make_synthetic_repo()
        self._record_matching_run(repo, base, calc_body, test_body)
        now = time.time()
        since, until = now - 3600, now + 3600

        # Without --repo: unchanged schema (no outside_evidence key).
        rep_default = report.build(self.cfg, since, until)
        self.assertNotIn("outside_evidence", rep_default)

        rep_before = report.build(self.cfg, since, until, repo_dir=repo)
        self.assertEqual(rep_before["outside_evidence"], [])

        _attach_git_ai_note(repo, c1, _make_git_ai_note(
            "calc.py\n  s_c9883b05a2487d::t_11112222333344 1-2\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": base,
                "prompts": {},
                "sessions": {
                    "s_c9883b05a2487d": {
                        "agent_id": {"tool": "claude", "id": "s1", "model": "claude-sonnet-4-5-20250514"},
                    }
                },
            },
        ))
        _attach_git_ai_note(repo, c2, _make_git_ai_note(
            "helper.py\n  s_11223344556677::t_77665544332211 1\n",
            {
                "schema_version": "authorship/3.0.0",
                "base_commit_sha": c1,
                "prompts": {},
                "sessions": {
                    "s_11223344556677": {
                        "agent_id": {"tool": "claude", "id": "s2", "model": "<script>"},
                    }
                },
            },
        ))

        rep_after = report.build(self.cfg, since, until, repo_dir=repo)
        for key in ("runs", "by_agent", "by_identity", "calls", "work", "holds", "rules", "gaps", "store"):
            self.assertEqual(rep_after[key], rep_before[key])
        self.assertEqual(len(rep_after["outside_evidence"]), 2)
        self.assertTrue(all(r["verified"] is False for r in rep_after["outside_evidence"]))

        rendered = report.text(rep_after, data_dir=self.cfg["data_dir"])
        self.assertIn("Outside git records (imported, not signer-observed — never verified):", rendered)
        self.assertIn("claude / claude-sonnet-4-5-20250514", rendered)
        self.assertIn("(unreadable)", rendered)
        self.assertNotIn("<script>", rendered)
        # Outside section sits after Integrity so signed verification stays distinct.
        self.assertGreater(rendered.index("Outside git records"), rendered.index("Integrity:"))

        # CLI checks: --repo works in text & --json, --share --repo refused, non-git --repo exits 1.
        code, out, err = _run_cli(["report", "--data-dir", self.cfg["data_dir"], "--repo", repo, "--json"])
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertEqual(len(parsed["outside_evidence"]), 2)

        for mode_flag in ("--share", "--security", "--data"):
            code_refused, _, err_refused = _run_cli(
                ["report", "--data-dir", self.cfg["data_dir"], mode_flag, "--repo", repo]
            )
            self.assertEqual(code_refused, 2, f"{mode_flag} --repo must be refused")
            self.assertIn("--repo", err_refused)

        not_a_repo = os.path.join(self.root, "plain_dir")
        os.makedirs(not_a_repo)
        code_bad, _, err_bad = _run_cli(["report", "--data-dir", self.cfg["data_dir"], "--repo", not_a_repo])
        self.assertEqual(code_bad, 1)
        self.assertIn("not a git repository", err_bad)

    def test_outside_block_never_displaces_signed_commands_near_comment_limit(self):
        repo, base, c1, c2, calc_body, test_body = self._make_synthetic_repo()
        rid = self._record_matching_run(repo, base, calc_body, test_body)
        trust = view.write_trust(os.path.join(self.root, "trust_cap.json"), view.store_trust(self.cfg)[0])
        packet_dir = os.path.join(self.root, "packet_cap")
        commit_range = f"{base}..{c2}"

        proof.build(
            self.cfg, run_ids=[rid], connect=self._connect,
            commits=[commit_range], repo_dir=repo, packet_out=packet_dir,
        )
        base_doc = proof.build_from_packet(packet_dir, trust, commits=[commit_range], repo_dir=repo)
        # Populate 40 synthetic signed commands on the real reviewer card to exercise markdown() trimming.
        run = base_doc["runs"][0]
        cmds = [{"command": f"pytest tests/test_mod_{i:03d}.py " + ("x" * 60), "count": 1, "flags": []}
                for i in range(40)]
        run["commands"]["groups"] = [{"key": "test", "label": "Tests", "count": 40, "commands": cmds, "omitted": 0}]
        run["commands"]["shell_total"] = 40

        outside_records = [{
            "format": "git-ai",
            "ref": "refs/notes/ai",
            "commit": f"{i:040x}",
            "short_commit": f"{i:012x}",
            "verified": False,
            "label": outside_git.LABEL,
            "status": "parsed",
            "files_count": 3,
            "ai_lines": 50,
            "human_lines": 5,
            "sessions": [
                {"session_id": f"s_{i:014x}", "tool": "claude", "model": "claude-sonnet-4-5-20250514", "lines": 50, "legacy": False}
            ],
            "humans_count": 1,
        } for i in range(1, 21)]
        doc_with_notes = {**base_doc, "outside_evidence": outside_records}

        # Case 1: room for only a subset of outside records — all 40 signed commands stay intact.
        base_md_full = proof.markdown(base_doc)
        tight_limit = len(base_md_full) + 500
        with mock.patch.object(proof, "MAX_COMMENT_CHARS", tight_limit):
            md_without = proof.markdown(base_doc)
            md_with = proof.markdown(doc_with_notes)
            self.assertLessEqual(len(md_with), tight_limit)
            self.assertTrue(md_with.startswith(md_without + "\n\n**Outside git records**"))
            self.assertIn("more outside git record", md_with)
            self.assertIn("not shown", md_with)
            for i in range(40):
                self.assertIn(f"test_mod_{i:03d}.py", md_with)

        # Case 2: signed card itself triggers command trimming — notes never push any signed command off.
        trim_limit = len(base_md_full) - 600
        with mock.patch.object(proof, "MAX_COMMENT_CHARS", trim_limit):
            md_without = proof.markdown(base_doc)
            md_with = proof.markdown(doc_with_notes)
            self.assertLessEqual(len(md_with), trim_limit)
            signed_part = md_with.split("\n\n**Outside git records**", 1)[0]
            self.assertEqual(signed_part, md_without)
