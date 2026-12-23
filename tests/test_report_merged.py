"""`tracekit report --merged`: lines verified agent runs wrote that reached a branch, by review (issue #1349).
python3 -m pytest tests/test_report_merged.py -q"""
import contextlib
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import merged, report, view  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402

AUTHOR, ALICE = "dev-a", "alice"
EARLY = "e" * 40


def _review(who, state, commit, kind="User"):
    return {"user": {"login": who, "type": kind}, "state": state, "commit_id": commit}


def _pr(n, head, merge=None, author=AUTHOR, base="main"):
    return {"number": n, "user": {"login": author}, "head": {"sha": head}, "merged_at": "2026-12-20T00:00:00Z",
            "merge_commit_sha": merge, "base": {"ref": base}}


def _commitment(salt, data):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    return "hmac-sha256:" + hmac.new(bytes.fromhex(salt), digest.encode(), "sha256").hexdigest()


class Review(unittest.TestCase):
    """merged.review: only another person's latest approval of the merged head is a review."""

    def test_an_approval_of_the_merged_head_by_another_person_is_a_review(self):
        self.assertEqual(merged.review(_pr(1, "h" * 40), [_review(ALICE, "APPROVED", "h" * 40)])[0], "reviewed")

    def test_an_approval_of_an_earlier_commit_is_not_a_review_and_says_so(self):
        bucket, why, who = merged.review(_pr(1, "h" * 40), [_review(ALICE, "APPROVED", EARLY)])
        self.assertEqual((bucket, who), ("not_reviewed", [ALICE]))
        self.assertIn("approved an earlier commit (eeeeeee), not the merged head hhhhhhh", why)

    def test_the_authors_own_approval_and_a_bots_are_not_reviews(self):
        head = "h" * 40
        self.assertEqual(merged.review(_pr(1, head), [_review(AUTHOR, "APPROVED", head)])[:2],
                         ("not_reviewed", "approved only by its author"))
        for bot in (_review("ci", "APPROVED", head, kind="Bot"), _review("renovate[bot]", "APPROVED", head)):
            self.assertEqual(merged.review(_pr(1, head), [bot])[0], "not_reviewed")

    def test_the_latest_verdict_counts_and_a_comment_leaves_it_standing(self):
        head = "h" * 40
        dismissed = [_review(ALICE, "APPROVED", head), _review(ALICE, "DISMISSED", head)]
        self.assertEqual(merged.review(_pr(1, head), dismissed)[:2], ("not_reviewed", "merged with no approval"))
        commented = [_review(ALICE, "APPROVED", head), _review(ALICE, "COMMENTED", head)]
        self.assertEqual(merged.review(_pr(1, head), commented)[0], "reviewed")

    def test_a_pull_request_without_author_or_head_is_unknown(self):
        self.assertEqual(merged.review({"number": 1}, [])[0], "unknown")


class Place(unittest.TestCase):
    """merged.GitHub.place: which PR merged a commit, read in full or not at all."""

    def api(self, answers):
        calls = []

        def api(path):
            calls.append(path)
            got = answers[path]
            if isinstance(got, Exception):
                raise got
            return got
        api.calls = calls
        return api

    def test_a_commit_no_pull_request_merged_is_a_direct_push(self):
        gh = merged.GitHub("o/r", "main", self.api({"repos/o/r/commits/abc/pulls": []}))
        self.assertEqual(gh.place("abc")["bucket"], "not_reviewed")
        self.assertIn("pushed to main directly", gh.place("abc")["why"])

    def test_two_pull_requests_that_could_have_merged_it_are_unknown(self):
        gh = merged.GitHub("o/r", "main", self.api({"repos/o/r/commits/abc/pulls": [_pr(1, "a"), _pr(2, "b")]}))
        self.assertEqual(gh.place("abc")["bucket"], "unknown")

    def test_the_pr_whose_merge_commit_it_is_wins_and_its_reviews_are_read_once(self):
        head = "h" * 40
        api = self.api({"repos/o/r/commits/abc/pulls": [_pr(1, head, merge="abc"), _pr(2, "x", merge="zzz")],
                        "repos/o/r/pulls/1/reviews": [_review(ALICE, "APPROVED", head)]})
        gh = merged.GitHub("o/r", "main", api)
        self.assertEqual((gh.place("abc")["pr"], gh.place("abc")["bucket"]), (1, "reviewed"))
        self.assertEqual(api.calls.count("repos/o/r/pulls/1/reviews"), 1)

    def test_a_pr_merged_into_another_branch_does_not_count(self):
        gh = merged.GitHub("o/r", "main", self.api({"repos/o/r/commits/abc/pulls": [_pr(1, "h", base="dev")]}))
        self.assertEqual(gh.place("abc")["bucket"], "not_reviewed")

    def test_a_failed_page_makes_the_change_unknown_never_a_partial_answer(self):
        api = self.api({"repos/o/r/commits/abc/pulls": [_pr(1, "h", merge="abc")],
                        "repos/o/r/pulls/1/reviews": RuntimeError("HTTP 502 on page 2")})
        got = merged.GitHub("o/r", "main", api).place("abc")
        self.assertEqual(got["bucket"], "unknown")
        self.assertIn("HTTP 502 on page 2", got["why"])

    def test_gh_api_reads_every_page_and_a_failure_on_any_is_an_error(self):
        pages = json.dumps([[{"n": 1}], [{"n": 2}]])
        ok = subprocess.CompletedProcess([], 0, stdout=pages, stderr="")
        with mock.patch.object(merged.subprocess, "run", return_value=ok) as run:
            self.assertEqual(merged.gh_api("repos/o/r/pulls/1/reviews"), [{"n": 1}, {"n": 2}])
        self.assertIn("--paginate", run.call_args[0][0])
        self.assertIn("--slurp", run.call_args[0][0])
        bad = subprocess.CompletedProcess([], 1, stdout="", stderr="gh: To get started, run: gh auth login")
        with mock.patch.object(merged.subprocess, "run", return_value=bad):
            with self.assertRaisesRegex(RuntimeError, "gh auth login"):
                merged.gh_api("repos/o/r/pulls/1/reviews")

    def test_the_origin_remote_names_the_github_repository(self):
        for url in ("https://github.com/Cygnux-Labs/Tracekit.git", "git@github.com:Cygnux-Labs/Tracekit.git",
                    "https://github.com/Cygnux-Labs/Tracekit"):
            with mock.patch.object(merged, "_git", return_value=url.encode()):
                self.assertEqual(merged.slug("."), "Cygnux-Labs/Tracekit")
        with mock.patch.object(merged, "_git", return_value=b"https://gitlab.com/a/b.git"):
            self.assertIsNone(merged.slug("."))


class Repo:
    """A git repository a test commits to, with a fixed author and clock."""

    def __init__(self, root):
        self.dir, self.t = os.path.join(root, "repo"), 1_800_000_000
        os.makedirs(self.dir)
        self("init", "-q", "-b", "main")
        self("remote", "add", "origin", "https://github.com/o/r.git")

    def __call__(self, *args):
        self.t += 60
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t", "GIT_AUTHOR_DATE": f"{self.t} +0000",
               "GIT_COMMITTER_DATE": f"{self.t} +0000"}
        return subprocess.run(["git", *args], cwd=self.dir, env=env, check=True, capture_output=True,
                              text=True).stdout.strip()

    def write(self, rel, data):
        with open(os.path.join(self.dir, rel), "wb") as f:
            f.write(data)
        self("add", rel)
        return data

    def commit(self, msg):
        self("commit", "-q", "-m", msg)
        return self("rev-parse", "HEAD")

    def merge(self, branch):
        self("checkout", "-q", "main")
        self("merge", "-q", "--no-ff", branch, "-m", f"Merge {branch}")
        return self("rev-parse", "HEAD")


class Lines(unittest.TestCase):
    """merged.agent_lines: added lines in a version an agent left exactly."""

    def setUp(self):
        self.repo = Repo(tmpdir(self))
        self.repo.write("calc.py", b"def add(a, b):\n    return a - b\n")
        self.base = self.repo.commit("base")

    def change(self, data, salt="11" * 32, op="modified"):
        return {"op": op, "commit": _commitment(salt, data), "salt": salt}

    def test_lines_in_a_version_the_agent_left_count_and_a_persons_later_edit_does_not(self):
        agent = self.repo.write("calc.py", b"def add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n")
        self.repo.commit("agent")
        self.repo.write("calc.py", agent + b"# reviewed by hand\n")
        head = self.repo.commit("person")
        got, runs, unread = merged.agent_lines(self.repo.dir, self.base, head,
                                               {"calc.py": [("run-1", self.change(agent))]})
        # the agent's "return a + b", "", "" and "def sub(a, b):"; its "return a - b" was there already (git keeps it as
        # the old line), and the person's comment is not the agent's
        self.assertEqual((got, runs, unread), ({"calc.py": 4}, {"run-1"}, []))

    def test_a_version_no_agent_left_counts_nothing(self):
        self.repo.write("calc.py", b"def add(a, b):\n    return a + b\n")
        head = self.repo.commit("person")
        got, runs, _ = merged.agent_lines(self.repo.dir, self.base, head,
                                          {"calc.py": [("run-1", self.change(b"something else\n"))]})
        self.assertEqual((got, runs), ({}, set()))

    def test_a_wrong_salt_opens_nothing(self):
        agent = self.repo.write("calc.py", b"x = 1\n")
        head = self.repo.commit("agent")
        change = {**self.change(agent), "salt": "22" * 32}
        self.assertEqual(merged.agent_lines(self.repo.dir, self.base, head, {"calc.py": [("r", change)]})[0], {})

    def test_crlf_an_agent_wrote_on_windows_matches_the_lf_git_stored(self):
        stored = self.repo.write("calc.py", b"a = 1\nb = 2\n")
        head = self.repo.commit("agent")
        got = merged.agent_lines(self.repo.dir, self.base, head,
                                 {"calc.py": [("r", self.change(stored.replace(b"\n", b"\r\n")))]})[0]
        self.assertEqual(got, {"calc.py": 2})


class EndToEnd(unittest.TestCase):
    """report.build with --merged over a real signer store, a git repository and a faked GitHub: the issue's demo of
    a reviewed PR, a direct push, a PR approved only by its author, and one approved at an earlier commit."""

    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        self.root = tmpdir(self)
        self.cfg = {"data_dir": os.path.join(self.root, "data"), "socket": os.path.join(self.root, "s.sock"),
                    "grace_s": 0, **svc.dev_content()}
        self.service = svc.open_service(self.cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(self.cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.client = Client(self.cfg["socket"])
        self.addCleanup(self.client.close)
        self.repo = Repo(self.root)
        self.repo.t = int(time.time()) - 3000   # the demo's commits fall in the report's last hour

    def agent(self, files):
        """A verified run whose one Write left `files` ({rel: bytes}) on disk."""
        run = self.client.run(agent="claude-code")
        run.decide("tc_1", "Write", {"file_path": next(iter(files))})
        run.complete("tc_1", status="ok", result={"stdout": "ok"})
        run.call("observe_workspace", tool_call_id="tc_1", scan="git", more=0, truncated=False, elapsed_ms=1,
                 changes=[{"op": "modified", "path": rel, "size": len(data),
                           "digest": "sha256:" + hashlib.sha256(data).hexdigest()} for rel, data in files.items()])
        run.close()

        def final():
            r = view.reader(self.cfg)
            try:
                key, cp = ("default", run.run_id), r.checkpoint_latest()
                return key in r.runs and cp and r.runs[key]["seqs"][-1] < cp[0] and any(
                    x["event"]["type"] == "run.final" for x in r.iter_run(*key))
            finally:
                r.close()
        self.assertTrue(wait_for(final, 5.0))
        return run.run_id

    def demo(self):
        """Four changes on main, and GitHub's answers about them."""
        r = self.repo
        r.write("README.md", b"# demo\n")
        r.commit("base")
        r("checkout", "-q", "-b", "reviewed")
        a = r.write("calc.py", b"def add(a, b):\n    return a + b\n")
        head_a = r.commit("add")
        merge_a = r.merge("reviewed")
        b = r.write("util.py", b"def clamp(x, lo, hi):\n    return max(lo, min(x, hi))\n\nPI = 3.14\n")
        push_b = r.commit("pushed straight to main")
        r("checkout", "-q", "-b", "own")
        c = r.write("notes.py", b"NOTE = 'x'\n")
        head_c = r.commit("notes")
        merge_c = r.merge("own")
        r("checkout", "-q", "-b", "early")
        r.write("early.py", b"A = 1\n")
        early = r.commit("first look")
        d = r.write("early.py", b"A = 1\nB = 2\nC = 3\n")
        head_d = r.commit("after the approval")
        merge_d = r.merge("early")
        r.write("README.md", b"# demo\nwritten by a person\n")
        r.commit("person only")
        answers = {
            f"repos/o/r/commits/{merge_a}/pulls": [_pr(1, head_a, merge_a)],
            "repos/o/r/pulls/1/reviews": [_review(ALICE, "APPROVED", head_a)],
            f"repos/o/r/commits/{push_b}/pulls": [],
            f"repos/o/r/commits/{merge_c}/pulls": [_pr(3, head_c, merge_c)],
            "repos/o/r/pulls/3/reviews": [_review(AUTHOR, "APPROVED", head_c)],
            f"repos/o/r/commits/{merge_d}/pulls": [_pr(4, head_d, merge_d)],
            "repos/o/r/pulls/4/reviews": [_review(ALICE, "APPROVED", early)],
        }
        self.agent({"calc.py": a, "util.py": b})
        self.agent({"notes.py": c, "early.py": d})
        return answers, (merge_a, push_b, merge_c, merge_d)

    def build(self, api, content=True):
        source = view.dev_content_source("tracekit report", connect=lambda: Client(self.cfg["socket"]))
        self.addCleanup(source.close)
        return report.build(self.cfg, time.time() - 3600, time.time() + 60, content=source if content else None,
                            merged={"cwd": self.repo.dir, "branch": "main", "forge": "github", "api": api})

    def test_the_demo_splits_the_agents_merged_lines_by_review(self):
        answers, (merge_a, push_b, merge_c, merge_d) = self.demo()
        m = self.build(answers.__getitem__)["merged"]
        rows = {r["commit"]: r for r in m["changes"]}
        self.assertEqual(set(rows), {merge_a, push_b, merge_c, merge_d})   # the person-only commit is not listed
        self.assertEqual((rows[merge_a]["bucket"], rows[merge_a]["lines"], rows[merge_a]["pr"]), ("reviewed", 2, 1))
        self.assertEqual((rows[push_b]["bucket"], rows[push_b]["lines"]), ("not_reviewed", 4))
        self.assertEqual((rows[merge_c]["bucket"], rows[merge_c]["why"]), ("not_reviewed",
                                                                            "approved only by its author"))
        self.assertEqual((rows[merge_d]["bucket"], rows[merge_d]["lines"]), ("not_reviewed", 3))
        self.assertIn("approved an earlier commit", rows[merge_d]["why"])
        self.assertEqual(m["lines"], {"reviewed": 2, "not_reviewed": 8, "unknown": 0})
        out = "\n".join(merged.text(m))
        self.assertIn("Merged agent lines (main): 10 lines in 4 changes", out)
        self.assertNotIn("approved an earlier commit", out)   # why, and who approved, only with --content
        self.assertIn("approved an earlier commit", "\n".join(merged.text(m, content=True)))

    def test_without_github_every_line_is_unknown_never_reviewed(self):
        self.demo()

        def down(path):
            raise RuntimeError("gh: To get started with GitHub CLI, please run: gh auth login")
        m = self.build(down)["merged"]
        self.assertEqual(m["lines"], {"reviewed": 0, "not_reviewed": 0, "unknown": 10})
        self.assertTrue(all("gh auth login" in r["why"] for r in m["changes"]))

    def test_without_the_vault_nothing_is_counted_and_the_page_says_why(self):
        answers, _ = self.demo()
        m = self.build(answers.__getitem__, content=False)["merged"]
        self.assertEqual((m["changes"], m["runs"], m["runs_opened"]), ([], 2, 0))
        self.assertIn("2 verified runs had no workspace record that opened", "\n".join(merged.text(m)))


class Cli(unittest.TestCase):
    def run_report(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            report.main(list(argv))
        return e.exception.code, err.getvalue()

    def test_merged_is_refused_where_it_cannot_read_the_vault_or_has_no_page(self):
        self.assertIn("use the dev store or --data-dir", self.run_report("--merged", ".", "--config", "x.yaml")[1])
        self.assertIn("--merged is a section of the main report", self.run_report("--merged", ".", "--share")[1])
        self.assertIn("--branch and --forge go with --merged", self.run_report("--branch", "dev")[1])


if __name__ == "__main__":
    unittest.main()
