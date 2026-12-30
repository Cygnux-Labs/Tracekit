"""`tracekit status --repo`: which AI coding tools a repository has marks of, and which Tracekit recorded there (#1428).
python3 -m pytest tests/test_repo_status.py -q"""
import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import make_signer, patch_env, run_start, wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import cli, repo_status, report, view  # noqa: E402
from tracekit.format.canon import event_hash  # noqa: E402
from tracekit.sdk.client import Client, SignerUnavailable  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=repo,
                          capture_output=True, check=True, text=True).stdout.strip()


def make_repo(path, *marks):
    """A repository with one commit at `path`, holding `marks` (a name ending in a slash is a folder)."""
    os.makedirs(path)
    git(path, "init", "-q")
    git(path, "commit", "-q", "--allow-empty", "-m", "base")
    for m in marks:
        if m.endswith("/"):
            os.makedirs(os.path.join(path, m))
        else:
            open(os.path.join(path, m), "w").close()
    return path


class RepoCase(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tmpdir(self))
        patch_env(self, TRACEKIT_CLIENT_HOME=os.path.join(self.root, "client"))
        self.data = os.path.join(self.root, "data")
        for target, name, value in ((report.autospawn, "data_dir", lambda: self.data),
                                    (repo_status.client, "system_config", lambda: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.home = os.path.join(self.root, "signer")   # the v1 signer's
        os.makedirs(os.path.join(self.root, "client"))
        with open(os.path.join(self.root, "client", "config.json"), "w", encoding="utf-8") as f:
            json.dump({"mode": "dev", "signer_home": self.home}, f)

    def repo(self, *marks, name="app"):
        return make_repo(os.path.join(self.root, name), *marks)

    def v1(self, *runs):
        """Record a v1 run.start for each (run id, agent, cwd)."""
        signer = make_signer(self.home, mode="dev", witnesses=[])
        self.addCleanup(signer.ledger.close)
        for rid, agent, cwd in runs:
            e = run_start(rid)
            e["data"].update(agent={"name": agent, "version": None}, cwd=cwd)
            r = signer.handle({"op": "append", "cseq": 0, "event": e})
            self.assertTrue(r["ok"], r)

    def tools(self, doc):
        return {t["agent"]: (t["state"], t["runs"], t["no_cwd"]) for t in doc["tools"]}

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["status", *args])
        return code, out.getvalue(), err.getvalue()


class LedgerTest(RepoCase):
    """Runs of the v1 ledger, whose run.start signs the working directory."""

    def test_two_tools_marked_and_one_recorded(self):
        repo = self.repo(".cursor/", "AGENTS.md")
        self.v1(("c1", "cursor", repo), ("c2", "cursor", os.path.join(repo, "src")))
        code, out, _ = self.cli("--repo", repo)
        self.assertEqual(code, 0)
        self.assertIn("Cursor      present in the repo (.cursor/); 2 verified runs recorded here (matched by working "
                      "directory only)\n", out)
        self.assertIn("Codex       present in the repo (AGENTS.md, a shared convention, not proof of Codex); no "
                      "matching runs recorded\n", out)
        self.assertNotIn("Claude Code", out)
        self.assertIn("a hint of what someone set up and not proof that it ran", out)

    def test_a_repository_with_no_marks_says_so(self):
        self.v1(("c1", "cursor", self.repo()))
        doc = repo_status.build(os.path.join(self.root, "app"))
        self.assertEqual(doc["tools"], [])
        self.assertIn("no marks of Claude Code, Cursor, Codex at its top", repo_status.text(doc))

    def test_a_nested_repository_and_a_lookalike_prefix_are_not_this_one(self):
        repo = self.repo(".cursor/")
        nested, old = make_repo(os.path.join(repo, "vendor")), make_repo(os.path.join(self.root, "app-old"))
        plain = os.path.join(self.root, "app2")
        os.makedirs(plain)
        self.v1(("nested", "cursor", nested), ("old", "cursor", old), ("plain", "cursor", plain))
        self.assertEqual(self.tools(repo_status.build(repo)), {"cursor": ("none", 0, 0)})
        self.assertEqual(self.tools(repo_status.build(self.repo(".cursor/", name="b"))), {"cursor": ("none", 0, 0)})

    def test_a_run_that_started_in_a_folder_since_deleted_counts(self):
        repo = self.repo(".cursor/")
        self.v1(("c1", "cursor", os.path.join(repo, "gone", "deeper")))
        self.assertEqual(self.tools(repo_status.build(repo)), {"cursor": ("recorded", 1, 0)})

    @unittest.skipIf(os.name == "nt", "symlinks need a privilege on Windows")
    def test_links_are_compared_by_real_path(self):
        repo, other = self.repo(".cursor/"), self.repo(name="other")
        link = os.path.join(self.root, "tmp")   # as macOS's /tmp is /private/tmp
        os.symlink(self.root, link)
        os.symlink(other, os.path.join(repo, "out"))
        self.v1(("c1", "cursor", os.path.join(link, "app")), ("c2", "cursor", os.path.join(repo, "out")))
        for path in (repo, os.path.join(link, "app"), os.path.join(repo, ".cursor")):
            self.assertEqual(self.tools(repo_status.build(path)), {"cursor": ("recorded", 1, 0)}, path)

    def test_a_run_with_no_cwd_cant_be_told(self):
        repo = self.repo(".cursor/", "CLAUDE.md")
        self.v1(("c1", "cursor", None), ("c2", "claude-code", None), ("c3", "claude-code", repo))
        doc = repo_status.build(repo)
        self.assertEqual(self.tools(doc), {"cursor": ("unknown", 0, 1), "claude-code": ("recorded", 1, 1)})
        out = repo_status.text(doc)
        self.assertIn("can't tell: no attributable repo path (1 verified run with no working directory)", out)
        self.assertIn("1 verified run recorded here (matched by working directory only); can't tell for 1 more", out)

    def test_an_edited_ledger_leaves_its_runs_out_and_names_them(self):
        repo = self.repo(".cursor/")
        self.v1(("c1", "cursor", os.path.join(self.root, "elsewhere")))
        path = os.path.join(self.home, "ledger", "ledger.jsonl")
        with open(path, encoding="utf-8") as f:
            data = f.read()
        with open(path, "w", encoding="utf-8") as f:   # moved into the repository
            f.write(data.replace(json.dumps(os.path.join(self.root, "elsewhere")), json.dumps(repo)))
        code, out, _ = self.cli("--repo", repo)
        self.assertEqual(code, 1)
        self.assertIn("no matching runs recorded; 1 left out, not verified\n", out)
        self.assertIn("left out    1 run not verified: c1 (cursor, failed: the v1 ledger: seq 0: content edited)", out)

    def test_only_names_are_read_and_nothing_is_written(self):
        repo = self.repo(".cursor/", "CLAUDE.md")
        self.v1(("c1", "cursor", repo))

        def tree():
            return {p: (os.lstat(p).st_mtime_ns, os.lstat(p).st_size) for d, dirs, files in os.walk(self.root)
                    for p in (os.path.join(d, n) for n in dirs + files)}
        before, opened, real = tree(), [], open
        with mock.patch("builtins.open", lambda f, *a, **k: (opened.append(str(f)), real(f, *a, **k))[1]):
            repo_status.build(repo)
        self.assertEqual(tree(), before)
        self.assertEqual([f for f in opened if f.startswith(repo + os.sep)], [])

    def test_the_cli_prints_json_and_refuses_what_it_cant_answer(self):
        repo = self.repo("AGENTS.md")
        code, out, _ = self.cli("--repo", repo, "--json")
        doc = json.loads(out)
        self.assertEqual((code, doc["repository"], doc["read"]), (0, repo, []))
        self.assertEqual(doc["tools"][0]["marks"], [{"name": "AGENTS.md", "note": repo_status.SHARED["AGENTS.md"],
                                                     "docs": repo_status.MARKS["codex"][1]["AGENTS.md"]}])
        code, _, err = self.cli("--repo", self.root)
        self.assertEqual((code, "is not in a git work tree" in err), (2, True))
        self.assertEqual(self.cli("--content")[0], 2)

    def test_system_modes_records_arent_read_so_no_runs_isnt_said(self):
        repo = self.repo(".cursor/")
        with mock.patch.object(repo_status.client, "system_config", return_value={"signer": "x"}):
            doc = repo_status.build(repo)
        self.assertEqual(self.tools(doc), {"cursor": ("unknown", 0, 0)})
        self.assertIn("can't tell: system mode's signer keeps its records", repo_status.text(doc))


class StoreTest(RepoCase):
    """Runs of a real v2 signer (on loopback TCP, so it runs on every platform), whose records sign no working
    directory: only the HEAD a look saw, and a commitment to Claude Code's transcript lines, which hold one."""

    def setUp(self):
        super().setUp()
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        ep = os.path.join(self.root, "tcp.json")
        with mock.patch.object(svc, "_dev_identity", return_value="token:dev"):   # the TCP client's, on every OS
            content = svc.dev_content()
        cfg = {"data_dir": self.data, "tcp_endpoint": ep, "grace_s": 0, **content}
        self.service = svc.open_service(cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        with open(ep, encoding="utf-8") as f:
            published = json.load(f)

        def connect():
            return Client(f"tcp://127.0.0.1:{published['port']}", token=published["token"])
        self.client = connect()
        self.addCleanup(self.client.close)
        p = mock.patch.object(report, "running", connect)
        p.start()
        self.addCleanup(p.stop)

    def record(self, agent, head=None, cwd=None):
        """A run of `agent` whose look saw `head` and whose transcript's first line names `cwd`."""
        run = self.client.run(agent=agent)
        if cwd:
            body = {"transcript": "main", "entry": {"type": "user", "cwd": cwd, "message": {"role": "user",
                                                                                          "content": "hi"}}}
            run.call("model_event", provider="anthropic", model="unknown", phase="request", exchange_id="e1",
                     content_digest=event_hash(body), body=body)
        run.decide("w0", "Edit", {"file_path": "a.py", "old_string": "x", "new_string": "y"})
        run.complete("w0", status="ok", result={"ok": True})
        run.call("observe_workspace", tool_call_id="w0", scan="git", more=0, truncated=False, elapsed_ms=3,
                 changes=[{"op": "modified", "path": "a.py", "size": 1}], **({"head": head} if head else {}))
        run.close()

        def final():
            r = view.reader({"data_dir": self.data})
            try:
                cp, key = r.checkpoint_latest(), ("default", run.run_id)
                return key in r.runs and cp and r.runs[key]["seqs"][-1] < cp[0] and any(
                    x["event"]["type"] == "run.final" for x in r.iter_run(*key))
            finally:
                r.close()
        self.assertTrue(wait_for(final, 5.0))
        return run.run_id

    def accesses(self):
        r = view.reader({"data_dir": self.data})
        try:
            return sum(x["event"]["type"] == "content.accessed" for x in r.iter_range(0, sys.maxsize))
        finally:
            r.close()

    def test_a_head_alone_is_no_match(self):
        repo = self.repo(".cursor/", ".codex/")
        self.record("cursor", head=git(repo, "rev-parse", "HEAD"))
        self.record("codex", head="f" * 40)
        doc = repo_status.build(repo)
        self.assertEqual(self.tools(doc), {"cursor": ("unknown", 0, 1), "codex": ("unknown", 0, 1)})
        self.assertEqual([t["no_cwd_by_head"] for t in doc["tools"]], [1, 0])
        self.assertIn("1 saw a commit this repository has, as any clone of it would", repo_status.text(doc))

    def test_content_reads_claude_codes_folder_and_the_head_backs_it_up(self):
        repo = self.repo("CLAUDE.md")
        head = git(repo, "rev-parse", "HEAD")
        self.record("claude-code", head=head, cwd=repo)
        self.record("claude-code", head=head, cwd=os.path.join(self.root, "a-clone"))
        before = self.accesses()
        self.assertEqual(self.tools(repo_status.build(repo)), {"claude-code": ("unknown", 0, 2)})
        self.assertEqual(self.accesses(), before)   # without --content nothing is signed onto the store
        self.assertIn("not read    Claude Code's transcript lines", repo_status.text(repo_status.build(repo)))
        doc = repo_status.build(repo, content=True)
        self.assertEqual(self.tools(doc), {"claude-code": ("recorded", 1, 0)})   # the clone's run is the clone's
        self.assertIn("1 verified run recorded here (matched by working directory, 1 also by a signed HEAD)",
                      repo_status.text(doc))
        self.assertTrue(wait_for(lambda: self.accesses() == before + 2))

    def test_a_vault_that_opens_nothing_is_said_and_changes_no_other_tools_answer(self):
        repo = self.repo("CLAUDE.md", ".cursor/")
        self.record("claude-code", cwd=repo)
        with mock.patch.object(report, "running", side_effect=SignerUnavailable("no signer")):
            doc = repo_status.build(repo, content=True)
        self.assertEqual(self.tools(doc), {"claude-code": ("unknown", 0, 1), "cursor": ("none", 0, 0)})
        self.assertIn("the content vault didn't open them (unavailable: no signer)", repo_status.text(doc))

    @pytest.mark.unverified_bundles
    def test_a_run_with_an_edited_record_is_left_out_and_named(self):
        repo = self.repo(".cursor/")
        rid = self.record("cursor", head=git(repo, "rev-parse", "HEAD"))
        seg = os.path.join(self.data, "store", "records.jsonl")
        with open(seg, encoding="utf-8") as f:
            data = f.read()
        self.assertIn('"tool":"Edit"', data)
        with open(seg, "w", encoding="utf-8") as f:
            f.write(data.replace('"tool":"Edit"', '"tool":"Read"'))
        code, out, _ = self.cli("--repo", repo)
        self.assertEqual(code, 1)
        self.assertIn("no matching runs recorded; 1 left out, not verified", out)
        self.assertIn(f"left out    1 run not verified: {rid} (cursor, failed: record ", out)


if __name__ == "__main__":
    unittest.main()
