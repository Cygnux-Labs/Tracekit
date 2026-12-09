"""What an agent changed on disk around a tool call (ext workspace.effect, format 1.9.0): the signer's observe_workspace
RPC (the hook's report, committed to under a salt of its own), and the hook's own look at the folder before and after
a call (tracekit.integrations.claude_code and tracekit.workspace)."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import pytest

from factories import machine_scale, serial
from test_reviews import AGENT, ME, Signed
from tracekit import workspace
from tracekit.identity.base import CallerIdentity
from tracekit.signer import service as svc
from tracekit.signer.rpc_schema import RPCError
from tracekit.verify import v2

DIGEST = "sha256:" + "ab" * 32


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class Rpc(Signed):
    def decided(self, run, who=ME, tcid="tc-1", seq=0):
        """The call the hook reports on: observe_workspace takes only a call this client decided in the run."""
        return self.call(who, "decide", **run, stream="s", client_seq=seq, tool_call_id=tcid, tool="Bash",
                         args_source="parsed", args={"command": "ls"})

    def observe(self, run, who=ME, seq=1, **kw):
        if seq == 1:
            self.decided(run, who)
        return self.call(who, "observe_workspace", **run, stream="s", client_seq=seq, tool_call_id="tc-1", scan="git",
                         changes=[{"op": "created", "path": "a.txt", "size": 2, "digest": sha("x\n")}], **kw)

    def records(self, run):
        return [r["event"] for r in self.s.log.storage.iter_run("default", run["run_id"])
                if r["event"]["type"] == "ext"]

    def test_the_signer_writes_the_hooks_report_as_commitments(self):
        run = self.register(ME)
        self.observe(run, more=3, truncated=True, elapsed_ms=9)
        [e] = self.records(run)
        d = e["data"]
        self.assertEqual((e["source"], e["tool_call_id"], d["name"], d["source"], d["scan"], d["more"], d["truncated"],
                          d["elapsed_ms"]), ("signer", "tc-1", "workspace.effect", "hook", "git", 3, True, 9))
        [c] = d["changes"]
        self.assertEqual((c["op"], c["size"]), ("created", 2))
        label = f"ext:{d['salt_id']}"
        self.assertEqual(c["path_commitment"], self.s._commit(label, sha("a.txt")))
        self.assertEqual(c["digest_commitment"], self.s._commit(label, sha("x\n")))
        self.assertNotIn("a.txt", str(e))   # the path is not in the record, only its salted commitment

    def test_the_record_verifies_and_the_line_reads_it(self):
        run = self.register(ME)
        self.observe(run)
        self.call(ME, "close_run", **run)
        out, trust = self.export(run)
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)
        [line] = [c for c in rep.checks if c["check"] == "workspace effects"]
        self.assertEqual((line["status"], line["detail"].split(":")[0]), ("pass", "the hook saw 1 file(s) change "
                                                                         "around 1 call(s)"))

    def test_the_head_the_hook_saw_is_recorded_and_only_a_commit_or_initial_is_accepted(self):
        run = self.register(ME)
        self.observe(run, head="ab" * 20)
        self.call(ME, "close_run", **run)
        self.assertEqual(self.records(run)[0]["data"]["head"], "ab" * 20)
        out, trust = self.export(run)
        rep, code = v2.verify(out, trust)
        self.assertEqual((code, [c["status"] for c in rep.checks if c["check"] == "workspace effects"]), (0, ["pass"]))
        other = self.register(ME)
        self.observe(other, head="(initial)")
        self.assertEqual(self.records(other)[0]["data"]["head"], "(initial)")
        for bad in ("main", "AB" * 20, "ab" * 19, "ab" * 21, "(initial) ", "", 5):
            with self.subTest(head=bad):
                again = self.register(ME)
                with self.assertRaises(RPCError):
                    self.observe(again, head=bad)
        plain = self.register(ME)
        self.observe(plain)
        self.assertNotIn("head", self.records(plain)[0]["data"])   # optional: an older hook sends none

    def test_a_scan_with_no_digest_for_a_file_commits_the_path_only(self):
        run = self.register(ME)
        self.decided(run)
        self.call(ME, "observe_workspace", **run, stream="s", client_seq=1, tool_call_id="tc-1", scan="walk",
                  changes=[{"op": "deleted", "path": "a", "size": 0}])
        [c] = self.records(run)[0]["data"]["changes"]
        self.assertNotIn("digest_commitment", c)

    def test_the_caps_are_the_contracts(self):
        run = self.register(ME)
        self.decided(run)
        change = {"op": "created", "path": "a", "size": 1}
        for name, kw in (("201 changes", {"changes": [change] * 201}), ("an op the contract lacks",
                                                                        {"changes": [dict(change, op="renamed")]}),
                         ("a scan of another kind", {"scan": "inotify"}),
                         ("a path over 1024 characters", {"changes": [dict(change, path="x" * 1025)]})):
            with self.subTest(name):
                with self.assertRaises(RPCError) as cm:
                    self.call(ME, "observe_workspace", **run, stream="s", client_seq=1, tool_call_id="tc-1",
                              **{"scan": "git", "changes": [change], **kw})
                self.assertEqual(cm.exception.code, "invalid_request")
        self.call(ME, "observe_workspace", **run, stream="s", client_seq=1, tool_call_id="tc-1", scan="git",
                  changes=[change] * 200)

    def test_a_default_caller_may_call_it_and_a_named_one_only_when_granted(self):
        s = svc.SignerService(self.dir + "/named", grace_s=0, fsck_every_s=0, authorize={
            "token:hook": sorted(svc.DEFAULT_GRANTS - {"observe_workspace"}), "token:granted": sorted(svc.DEFAULT_GRANTS)})
        self.addCleanup(s.close)
        for who, ok in (("hook", False), ("granted", True)):
            ident = CallerIdentity("token", who, True)
            r = s.call(ident, "register_run", {"request_id": "r1", "agent": {"name": "a"}})
            if ok:
                s.call(ident, "decide", {"request_id": "r0", "run_id": r["run_id"], "run_token": r["run_token"],
                                         "stream": "s", "client_seq": 0, "tool_call_id": "t", "tool": "Bash",
                                         "args_source": "parsed", "args": {"command": "ls"}})
            req = {"request_id": "r2", "run_id": r["run_id"], "run_token": r["run_token"], "stream": "s",
                   "client_seq": 1, "tool_call_id": "t", "scan": "git", "changes": []}
            with self.subTest(who):
                if ok:
                    self.assertIn("run_seq", s.call(ident, "observe_workspace", req))
                else:
                    with self.assertRaises(RPCError) as cm:
                        s.call(ident, "observe_workspace", req)
                    self.assertEqual(cm.exception.code, "forbidden")

    def test_another_agents_run_is_not_reachable(self):
        run = self.register(ME)
        with self.assertRaises(RPCError):
            self.observe(run, who=AGENT)


def write(root, path, text):
    os.makedirs(os.path.dirname(os.path.join(root, path)) or root, exist_ok=True)
    with open(os.path.join(root, path), "w") as f:
        f.write(text)


class Look(unittest.TestCase):
    """tracekit.workspace: the folder before and after, in a git work tree and outside one."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def git_repo(self, files=("a.txt", "b.txt", "c.txt")):
        if not shutil.which("git"):
            self.skipTest("needs git")
        for f in files:
            write(self.root, f, f"{f}\n")
        write(self.root, ".gitignore", "build/\n")
        for cmd in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", self.root, *cmd], check=True, capture_output=True)

    def between(self, act, budget_s=5):
        """A cut a loaded runner's git meets: these tests are of what a look sees, the cut has tests of its own."""
        before = workspace.snapshot(self.root, budget_s)
        act()
        return workspace.changes(before, workspace.snapshot(self.root, budget_s))

    def ops(self, report):
        return {(c["op"], c["path"]): c for c in report["changes"]}

    def test_a_created_a_modified_and_a_deleted_file_with_the_digests_of_their_content(self):
        self.git_repo()

        def act():
            write(self.root, "new.txt", "x\n")
            write(self.root, "c.txt", "edited\n")
            os.remove(os.path.join(self.root, "b.txt"))
        report = self.between(act)
        self.assertEqual((report["scan"], report["more"], report["truncated"]), ("git", 0, False))
        got = self.ops(report)
        self.assertEqual(set(got), {("created", "new.txt"), ("modified", "c.txt"),
                                    ("deleted", "b.txt")})
        self.assertEqual((got[("created", "new.txt")]["digest"], got[("created", "new.txt")]["size"]),
                         (sha("x\n"), 2))
        self.assertEqual(got[("modified", "c.txt")]["digest"], sha("edited\n"))
        self.assertNotIn("digest", got[("deleted", "b.txt")])

    def test_a_look_in_a_repository_reports_the_head_it_saw_and_one_before_the_first_commit_is_initial(self):
        self.git_repo()
        head = subprocess.run(["git", "-C", self.root, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        report = self.between(lambda: write(self.root, "new.txt", "x\n"))
        self.assertEqual(report["head"], head)
        fresh = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, fresh, True)
        subprocess.run(["git", "-C", fresh, "init", "-q"], check=True, capture_output=True)
        before = workspace.snapshot(fresh, 5)
        write(fresh, "a.txt", "x\n")
        self.assertEqual(workspace.changes(before, workspace.snapshot(fresh, 5))["head"], "(initial)")

    def test_a_folder_outside_git_reports_no_head(self):
        before = workspace.snapshot(self.root, 5)
        write(self.root, "a.txt", "x\n")
        report = workspace.changes(before, workspace.snapshot(self.root, 5))
        self.assertEqual(report["scan"], "walk")
        self.assertNotIn("head", report)

    @serial   # git must finish within the 0.5 s the test waits: on a loaded parallel run it doesn't (12-03 gate)
    def test_a_look_is_cut_only_for_time_spent_waiting_on_it(self):
        """A look began before the hook's other work (the signer calls, its imports) is a finished look when the hook
        comes for it, however long that work took; git's 100 ms was counted from the start, so a first look in a busy
        hook came back cut ("the scan was cut short") on calls that changed nothing."""
        self.git_repo()
        finish = workspace.begin(self.root)
        time.sleep(0.5)   # the caller busy elsewhere, git long done
        got = finish(0.001)
        self.assertEqual((got["scan"], got["cut"]), ("git", False))
        self.assertIsNone(workspace.changes(got, workspace.snapshot(self.root)))

    def test_a_call_that_changes_nothing_is_no_report(self):
        self.git_repo()
        self.assertIsNone(self.between(lambda: None))

    def test_an_edit_between_two_calls_is_not_a_change_of_either(self):
        self.git_repo()
        self.assertIsNone(self.between(lambda: None))   # the first call, changing nothing
        write(self.root, "b.txt", "the person's edit\n")   # the person, between the two calls
        self.assertIsNone(self.between(lambda: None))   # the second call, changing nothing
        report = self.between(lambda: write(self.root, "b.txt", "the agent's edit\n"))
        self.assertEqual(set(self.ops(report)), {("modified", "b.txt")})

    def test_a_file_dirty_before_the_call_is_not_its_change_unless_the_call_changed_it_again(self):
        self.git_repo()
        write(self.root, "c.txt", "dirty\n")
        write(self.root, "u.txt", "untracked\n")
        self.assertIsNone(self.between(lambda: None))
        report = self.between(lambda: write(self.root, "c.txt", "dirty again\n"))
        self.assertEqual(set(self.ops(report)), {("modified", "c.txt")})

    def test_a_dirty_file_the_call_restored_is_a_change_and_one_it_committed_is_not(self):
        self.git_repo()
        write(self.root, "c.txt", "dirty\n")
        write(self.root, "u.txt", "untracked\n")
        report = self.between(lambda: subprocess.run(
            ["git", "-C", self.root, "checkout", "--", "c.txt"], check=True, capture_output=True))
        self.assertEqual(set(self.ops(report)), {("modified", "c.txt")})

        def commit():
            for cmd in (["add", "u.txt"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "u"]):
                subprocess.run(["git", "-C", self.root, *cmd], check=True, capture_output=True)
        self.assertIsNone(self.between(commit))

    def test_an_ignored_folder_the_call_made_is_seen_as_a_whole(self):
        self.git_repo()
        report = self.between(lambda: write(self.root, "build/out.bin", "o"))
        self.assertEqual(set(self.ops(report)), {("created", "build/")})
        self.assertNotIn("digest", report["changes"][0])

    def test_git_itself_is_never_looked_at_and_a_folder_outside_git_is_walked(self):
        write(self.root, "a.txt", "a\n")
        write(self.root, ".git/HEAD", "ref\n")   # a folder named .git, not a repository's here: still skipped
        report = self.between(lambda: (write(self.root, "b.txt", "b\n"), write(self.root, ".git/x", "y")))
        self.assertEqual((report["scan"], set(self.ops(report))), ("walk", {("created", "b.txt")}))

    def test_a_walk_sees_a_deletion_and_a_modification_too(self):
        write(self.root, "a.txt", "a\n")
        write(self.root, "d/b.txt", "b\n")
        report = self.between(lambda: (os.remove(os.path.join(self.root, "d/b.txt")), write(self.root, "a.txt", "aa\n")))
        self.assertEqual(set(self.ops(report)), {("deleted", "d/b.txt"), ("modified", "a.txt")})

    def test_the_report_lists_200_changes_and_counts_the_rest(self):
        self.git_repo()
        report = self.between(lambda: [write(self.root, f"n/{i}.txt", "x") for i in range(205)])
        self.assertEqual((len(report["changes"]), report["more"]), (200, 5))

    def test_a_file_over_the_size_cap_is_a_path_and_a_size_only(self):
        self.git_repo()
        with mock.patch.object(workspace, "FILE_CAP", 4):
            report = self.between(lambda: (write(self.root, "big.txt", "123456789"), write(self.root, "s.txt", "12")))
        got = self.ops(report)
        self.assertEqual((got[("created", "big.txt")]["size"], "digest" in got[("created", "big.txt")],
                          got[("created", "s.txt")]["digest"]), (9, False, sha("12")))

    def test_a_look_past_the_file_cap_says_truncated(self):
        for i in range(8):
            write(self.root, f"f{i}.txt", "x")
        with mock.patch.object(workspace, "MAX_ENTRIES", 5):
            report = self.between(lambda: write(self.root, "z.txt", "z"))
        self.assertTrue(report["truncated"])

    def test_a_look_that_runs_out_of_time_says_truncated(self):
        self.git_repo()
        before = workspace.snapshot(self.root)
        write(self.root, "n.txt", "x")
        with mock.patch.object(workspace, "_git", return_value=None):   # git did not answer in time
            report = workspace.changes(before, workspace.snapshot(self.root))
        self.assertEqual((report["scan"], report["changes"], report["truncated"]), ("walk", [], True))

    def test_the_content_of_a_file_is_hashed_never_kept(self):
        self.git_repo()
        report = self.between(lambda: write(self.root, ".env", "TOKEN=sekrit-value\n"))
        self.assertNotIn("sekrit", str(report))
        self.assertEqual(report["changes"][0]["digest"], sha("TOKEN=sekrit-value\n"))

    def test_a_repository_with_the_builtin_monitor_on_still_sees_its_changes(self):
        self.git_repo()
        subprocess.run(["git", "-C", self.root, "config", "core.fsmonitor", "true"], check=True, capture_output=True)
        report = self.between(lambda: write(self.root, "n.txt", "x\n"))
        self.assertEqual((report["scan"], set(self.ops(report))), ("git", {("created", "n.txt")}))

    def test_the_monitor_the_folder_asks_for_is_repeated_on_gits_command_line(self):
        self.git_repo()
        for value, on in (("true", True), ("/a/hook", False), ("false", False)):
            with self.subTest(value=value):
                subprocess.run(["git", "-C", self.root, "config", "core.fsmonitor", value], check=True,
                               capture_output=True)
                with mock.patch.object(workspace, "_git", return_value=None) as started:
                    workspace.begin(self.root)
                self.assertEqual(started.call_args.args[1], on)

    def test_a_monitor_this_git_cannot_use_still_gives_a_look(self):
        self.git_repo()
        subprocess.run(["git", "-C", self.root, "config", "core.fsmonitor", "true"], check=True, capture_output=True)
        real = workspace._git

        def git(cwd, fsmonitor, *args):
            if fsmonitor:   # a git that can't use the monitor here
                return subprocess.Popen(["git", "-C", cwd, "status", "--no-such-option"], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
            return real(cwd, fsmonitor, *args)
        with mock.patch.object(workspace, "_git", side_effect=git):
            # the second look runs on what is left of the look's budget after the failed one, so a slow machine's
            # own git start is no part of what is asserted: a budget of ten looks, scaled by how slow it is
            got = workspace.snapshot(self.root, budget_s=10 * workspace.BUDGET_S * machine_scale())
        self.assertEqual((got["scan"], got["cut"]), ("git", False))

    @pytest.mark.serial
    def test_a_look_at_a_work_tree_of_thousands_of_files_fits_its_budget(self):
        """The hook's cost per call (a look before and one after) on a 3,000-file repository: 12 ms a look on a laptop
        (27 ms at 10,000 files), counted with the process spawns. A look is one git status and little else (a few
        config reads, one file hashed: under 1 ms a look on a laptop), and starting git costs a runner more than its
        CPU score says, so the budget is a bare status of the same tree per look plus 4 ms a look."""
        self.git_repo([f"d{i // 100}/f{i}.txt" for i in range(3000)])
        workspace.snapshot(self.root)   # warm

        def bare_status():
            start = time.perf_counter()
            subprocess.run([*workspace.GIT, "-C", self.root, *workspace.STATUS], capture_output=True, check=True)
            return time.perf_counter() - start
        def look(n):
            start = time.perf_counter()
            before = workspace.snapshot(self.root)
            write(self.root, "d0/f0.txt", "edited " + "x" * n)   # a new size each time: seen without the clock's tick
            report = workspace.changes(before, workspace.snapshot(self.root))
            took = time.perf_counter() - start
            self.assertEqual((len(report["changes"]), report["truncated"]), (1, False))
            return took
        bare = min(bare_status() for _ in range(5))
        took = min(look(n) for n in range(10))   # the fastest of 10, as the bare status is the fastest of 5: a busy machine slows both
        self.assertLess(took, 2 * (bare + 0.004))


class Monitor(unittest.TestCase):
    """Which repositories keep git's built-in file system monitor on for the look: a boolean true in the folder's own
    config; a value that names a program, an include, or the environment's GIT_CONFIG_* leaves it off."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, ".git"))
        self.cfg("")

    def cfg(self, text, name="config"):
        with open(os.path.join(self.root, ".git", name), "w") as f:
            f.write(text)

    def test_a_boolean_true_is_the_builtin_monitor(self):
        for value in ("true", "TRUE", "Yes", "on", "1", '"true"', "true # on", "true;on"):
            with self.subTest(value=value):
                self.cfg(f"[core]\n\tfsmonitor = {value}\n")
                self.assertTrue(workspace._fsmonitor_on(self.root))

    def test_a_bare_key_is_git_boolean_true(self):
        self.cfg("[core]\n\tfsmonitor\n")
        self.assertTrue(workspace._fsmonitor_on(self.root))

    def test_false_and_a_value_that_names_a_program_leave_it_off(self):
        for text in ("[core]\n\tfsmonitor = false\n", "[core]\n\tfsmonitor = no\n", "[core]\n\tfsmonitor = 0\n",
                     "[core]\n\tfsmonitor = off\n", "[core]\n\tfsmonitor =\n",
                     "[core]\n\tfsmonitor = C:/tools/fsmonitor-hook.exe\n", "[core]\n\tfsmonitor = ../run-me\n",
                     "[other]\n\tfsmonitor = true\n", '[core "x"]\n\tfsmonitor = true\n'):
            with self.subTest(text=text):
                self.cfg(text)
                self.assertFalse(workspace._fsmonitor_on(self.root))

    def test_the_last_value_wins_and_the_section_name_is_case_insensitive(self):
        self.cfg("[CORE]\n\tFsmonitor = True\n\tfsmonitor = false\n\tfsmonitor = TRUE\n")
        self.assertTrue(workspace._fsmonitor_on(self.root))
        self.cfg("[core]\n\tfsmonitor = true\n[core]\n\tfsmonitor = no\n")
        self.assertFalse(workspace._fsmonitor_on(self.root))

    def test_an_include_is_not_followed(self):
        write(self.root, "inc.cfg", "[core]\n\tfsmonitor = true\n")
        self.cfg("[include]\n\tpath = ../inc.cfg\n")
        self.assertFalse(workspace._fsmonitor_on(self.root))

    def test_a_linked_worktree_reads_the_common_config_and_its_own_override(self):
        if not shutil.which("git"):
            self.skipTest("needs git")
        repo = os.path.join(self.root, "repo")
        os.makedirs(repo)
        write(repo, "f.txt", "f\n")
        for cmd in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", repo, *cmd], check=True, capture_output=True)
        wt = os.path.join(self.root, "wt")
        subprocess.run(["git", "-C", repo, "worktree", "add", "-q", wt], check=True, capture_output=True)
        subprocess.run(["git", "-C", repo, "config", "core.fsmonitor", "true"], check=True, capture_output=True)
        self.assertTrue(workspace._fsmonitor_on(wt))
        subprocess.run(["git", "-C", repo, "config", "extensions.worktreeConfig", "true"], check=True,
                       capture_output=True)
        subprocess.run(["git", "-C", wt, "config", "--worktree", "core.fsmonitor", "false"], check=True,
                       capture_output=True)
        self.assertFalse(workspace._fsmonitor_on(wt))
