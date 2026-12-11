"""`tracekit since`: what changed in a repository since a verified run last looked at it (#1425).
python3 -m pytest tests/test_since.py -q"""
import contextlib
import hashlib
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
from factories import wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import cli, since, view  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.why.signed import EvidenceAlert  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false",
                           *args], cwd=repo, capture_output=True, check=True).stdout.decode().strip()


def put(repo, rel, data):
    with open(os.path.join(repo, rel), "wb") as f:
        f.write(data)


def change(op, rel, data=b""):
    return {"op": op, "path": rel, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}


class SinceTest(unittest.TestCase):
    """A real signer (on loopback TCP, so it runs on every platform), a real repository, and a run whose workspace
    looks say what it wrote there."""

    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        self.root = tmpdir(self)
        ep = os.path.join(self.root, "tcp.json")
        with mock.patch.object(svc, "_dev_identity", return_value="token:dev"):   # the TCP client's, on every OS
            content = svc.dev_content()
        self.cfg = {"data_dir": os.path.join(self.root, "data"), "tcp_endpoint": ep, "grace_s": 0, **content}
        self.service = svc.open_service(self.cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(self.cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        with open(ep, encoding="utf-8") as f:
            published = json.load(f)
        self.connect = lambda: Client(f"tcp://127.0.0.1:{published['port']}", token=published["token"])
        self.client = self.connect()
        self.addCleanup(self.client.close)
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-q")
        for rel in ("a.py", "b.py", "c.py"):
            put(self.repo, rel, b"base\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "base")
        self.head = git(self.repo, "rev-parse", "HEAD")

    def record(self, looks, reads=()):
        """A run that read `reads` and made one look per (changes, head) of `looks`; its id once a checkpoint covers it."""
        run = self.client.run(agent="claude-code")
        for i, rel in enumerate(reads):
            run.decide(f"r{i}", "Read", {"file_path": rel})
            run.complete(f"r{i}", status="ok", result={"content": "x"})
        for i, (changes, head) in enumerate(looks):
            run.decide(f"w{i}", "Edit", {"file_path": changes[0]["path"], "old_string": "x", "new_string": "y"})
            run.complete(f"w{i}", status="ok", result={"ok": True})
            run.call("observe_workspace", tool_call_id=f"w{i}", scan="git", changes=changes, more=0, truncated=False,
                     elapsed_ms=3, **({"head": head} if head else {}))
        run.close()

        def final():
            r = view.reader(self.cfg)
            try:
                cp, key = r.checkpoint_latest(), ("default", run.run_id)
                return key in r.runs and cp and r.runs[key]["seqs"][-1] < cp[0] and any(
                    x["event"]["type"] == "run.final" for x in r.iter_run(*key))
            finally:
                r.close()
        self.assertTrue(wait_for(final, 5.0))
        return run.run_id

    def build(self, rid, **kw):
        return since.build(self.cfg, rid, repo=self.repo, connect=self.connect, **kw)

    def files(self, doc):
        return [(f["path"], f["git"], f["run"], f["since"]) for f in doc["files"]]

    def test_a_file_the_run_wrote_and_a_person_edited_comes_first(self):
        rid = self.record([([change("modified", "a.py", b"run\n"), change("modified", "b.py", b"run\n")], self.head)],
                          reads=["c.py"])
        put(self.repo, "a.py", b"run\nby hand\n")   # the run's write, edited since
        put(self.repo, "b.py", b"run\n")             # as the run left it
        put(self.repo, "c.py", b"by hand\n")         # read by the run, changed by a person
        put(self.repo, "new.txt", b"x\n")
        doc = self.build(rid)
        self.assertTrue(doc["verified"])
        self.assertEqual(doc["head"], {"run": self.head, "now": self.head, "present": True, "dirty": True})
        self.assertEqual(doc["vault"], "ok")
        self.assertEqual(self.files(doc), [("a.py", "M", "wrote", "changed"), ("b.py", "M", "wrote", "unchanged"),
                                           ("c.py", "M", "none", "changed"), ("new.txt", "?", "none", "changed")])
        out = since.text(doc)
        self.assertIn("a.py     written by the run, differs from its last signed change of it", out)
        self.assertIn("c.py     not written by the run (reads not opened: --content)", out)
        self.assertEqual([f[:3] for f in self.files(self.build(rid, content=True))][2], ("c.py", "M", "read"))

    def test_a_commit_since_is_compared_by_content(self):
        rid = self.record([([change("modified", "a.py", b"run\n")], self.head)])
        put(self.repo, "a.py", b"run\n")
        git(self.repo, "commit", "-qam", "the run's work, committed by a person")
        self.assertEqual(self.files(self.build(rid)), [("a.py", "M", "wrote", "unchanged")])
        put(self.repo, "a.py", b"base\n")
        git(self.repo, "commit", "-qam", "reverted")
        self.assertEqual(self.files(self.build(rid)), [("a.py", None, "wrote", "changed")])   # back to the run's HEAD

    def test_a_file_the_run_committed_and_moved_past_is_as_its_last_head_has_it(self):
        h1 = self.head
        put(self.repo, "a.py", b"run\n")
        git(self.repo, "commit", "-qam", "the run's commit")
        put(self.repo, "a.py", b"later\n")
        git(self.repo, "commit", "-qam", "a later commit the run checked out")
        h3 = git(self.repo, "rev-parse", "HEAD")
        put(self.repo, "b.py", b"run\n")
        rid = self.record([([change("modified", "a.py", b"run\n")], h1), ([change("modified", "b.py", b"run\n")], h3)])
        self.assertEqual(self.files(self.build(rid)), [("b.py", "M", "wrote", "unchanged")])

    def test_a_run_with_no_head_is_unknown(self):
        rid = self.record([([change("modified", "a.py", b"run\n")], None)])
        doc = self.build(rid)
        self.assertEqual(doc["head"]["run"], None)
        self.assertNotIn("files", doc)
        self.assertIn("unknown. It recorded no repository HEAD", since.text(doc))

    def test_a_head_missing_from_the_repository_compares_only_what_the_run_wrote(self):
        rid = self.record([([change("modified", "a.py", b"run\n"), change("modified", "b.py", b"base\n")], "f" * 40)])
        doc = self.build(rid)
        self.assertFalse(doc["head"]["present"])
        self.assertEqual(self.files(doc), [("a.py", None, "wrote", "changed")])
        self.assertIn(f"HEAD {'f' * 12} isn't in this repository", since.text(doc))

    def test_without_the_vault_what_the_run_did_is_unknown(self):
        rid = self.record([([change("modified", "a.py", b"run\n")], self.head)])
        put(self.repo, "a.py", b"run\n")
        doc = since.build(self.cfg, rid, repo=self.repo, connect=None)
        self.assertEqual((doc["vault"], doc["opened"]), ("unavailable", 0))
        self.assertEqual(self.files(doc), [("a.py", "M", "unknown", "changed")])
        self.assertNotIn("Nothing the run wrote", since.text(doc))

    @pytest.mark.unverified_bundles
    def test_an_unverified_run_shows_nothing_from_it_and_says_how_to_verify(self):
        rid = self.record([([change("modified", "secret-name.py", b"run\n")], self.head)])
        seg = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(seg, encoding="utf-8") as f:
            lines = f.readlines()
        i = next(i for i, ln in enumerate(lines) if json.loads(ln)["event"].get("run_id") == rid and
                 json.loads(ln)["event"]["type"] == "policy.decision")
        rec = json.loads(lines[i])
        rec["event"]["data"]["tool"] = "Tampered"
        lines[i] = json.dumps(rec) + "\n"
        with open(seg, "w", encoding="utf-8") as f:
            f.writelines(lines)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["since", rid, "--repo", self.repo, "--data-dir", self.cfg["data_dir"]])
        self.assertEqual(code, 1)
        self.assertIn(f"Run {rid} failed verification", out.getvalue())
        self.assertIn("tracekit verify run.tkb --trust trust.json --detail", out.getvalue())
        self.assertNotIn("secret-name", out.getvalue())
        self.assertNotIn(".. Nothing", out.getvalue())

    def test_the_cli_prints_json(self):
        rid = self.record([([change("modified", "a.py", b"run\n")], self.head)])
        put(self.repo, "a.py", b"run\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["since", rid, "--repo", self.repo, "--data-dir", self.cfg["data_dir"], "--json"])
        self.assertEqual(code, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual((doc["verified"], doc["head"]["run"], doc["files"][0]["path"]), (True, self.head, "a.py"))

    def test_outside_a_repository_is_a_usage_error(self):
        with self.assertRaisesRegex(ValueError, "not in a git repository"):
            since.build(self.cfg, None, repo=self.root)

    def test_a_write_with_no_committed_digest_cant_be_told(self):
        rid = self.record([([{"op": "modified", "path": "a.py", "size": 4}], self.head)])
        put(self.repo, "a.py", b"run\n")
        self.assertEqual(self.files(self.build(rid)), [("a.py", "M", "wrote", "unknown")])

    def test_a_file_the_run_deleted_that_is_back_differs(self):
        rid = self.record([([change("deleted", "a.py")], self.head)])
        self.assertEqual(self.files(self.build(rid)), [("a.py", None, "wrote", "changed")])   # as HEAD has it

    def test_a_vault_answer_that_opens_no_commitment_leaves_the_run_unknown(self):
        rid = self.record([([change("modified", "a.py", b"run\n")], self.head)])
        put(self.repo, "a.py", b"run\n")
        with mock.patch("tracekit.proof.vault_content", side_effect=EvidenceAlert("the salt opens no commitment")):
            doc = self.build(rid)
        self.assertEqual((doc["vault"], doc["opened"]), ("alert", 0))
        self.assertEqual(self.files(doc), [("a.py", "M", "unknown", "changed")])
