"""The resident hook helper (tracekit/integrations/hook_helper.py, hook_client.py): the hook command `tracekit init --dev
--v2` writes on macOS and Linux runs the thin client. Through the helper a call prints, and exits with, what the hook's
own process does; a client with no helper, a stale one or the switch off runs the hook itself, and says why.

The commands here are the ones init writes, built by install._hook_command from this tree: setUp checks the tree is the
one under test, so a worktree's tests don't run another checkout's code (run them with PYTHONPATH set to the worktree)."""
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tracekit import doctor, install
from tracekit.integrations import hook_client, hook_helper
from tracekit.sdk import autospawn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLIENT = os.path.join(ROOT, "tracekit", "integrations", "hook_client.py")
RANDOM = ((re.compile(r"apr-[0-9a-f]{32}"), "APPROVAL"), (re.compile(r"expires \d\d:\d\d \w+"), "expires TIME"))
START = ("import sys; sys.path.insert(0, sys.argv[1]); "
         "from tracekit.integrations.hook_helper import serve; serve()")


def same(text):
    for pattern, name in RANDOM:
        text = pattern.sub(name, text)
    return text


def wait(until, what, seconds=30):
    end = time.time() + seconds
    while not until():
        assert time.time() < end, what
        time.sleep(0.05)


def children(pid):
    return subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()


@unittest.skipUnless(install.HELPER_PLATFORM, "the helper is for macOS and Linux")
class Helper(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.assertEqual(os.path.realpath(install.ROOT), os.path.realpath(ROOT), "not this tree's code")
        self.dir = tempfile.mkdtemp(dir="/tmp")   # short path: macOS caps socket paths at 104 bytes
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        os.makedirs(self.run_dir, 0o700)
        env = mock.patch.dict(os.environ, {
            "TRACEKIT_RUNTIME_DIR": self.run_dir, "TRACEKIT_DEV_IDLE": "60", "PYTHONPATH": ROOT,
            "HOME": os.path.join(self.dir, "home"), "XDG_DATA_HOME": os.path.join(self.dir, "data"),
            "TRACEKIT_NOTIFY": "0", "TRACEKIT_VIEW_LINKS": "0", "TRACEKIT_HOOK_HELPER_IDLE": "120"})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_SIGNER", "TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", hook_client.ON):
            os.environ.pop(k, None)
        self.addCleanup(autospawn.down)
        self.addCleanup(hook_helper.stop, self.run_dir)
        self.cwd = os.path.join(self.dir, "cwd")
        os.makedirs(self.cwd)
        self.transcript = os.path.join(self.dir, "t.jsonl")
        open(self.transcript, "w").close()
        self.sock = os.path.join(self.run_dir, hook_client.SOCK)
        self.note = os.path.join(self.run_dir, hook_client.FALLBACK_NOTE)

    def run_command(self, stdin, args=(), pre=True, **env):
        """The command init writes, in a shell as the harness runs it: (status, stdout, stderr)."""
        command = install._hook_command(install.V2_HOOK, args=tuple(args), pre=pre)
        proc = subprocess.run(command, shell=True, cwd=self.cwd, input=stdin, capture_output=True,
                              env={**os.environ, **env})
        return proc.returncode, same(proc.stdout.decode()), same(proc.stderr.decode())

    def call(self, payload, args=(), pre=True, **env):
        return self.run_command(json.dumps(payload).encode(), args, pre, **env)

    def start_helper(self, **env):
        subprocess.Popen([sys.executable, "-I", "-c", START, ROOT], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, env={**os.environ, **env})
        wait(lambda: os.path.exists(self.sock), "the helper did not start")

    def both(self, payload, args=(), pre=True):
        """The same call as the hook's own process (the switch off) and through the helper, in two sessions of one signer."""
        def fill(session):
            return {**payload, "session_id": session, "transcript_path": self.transcript, "cwd": self.cwd}
        mine = self.call(fill("real"), args, pre, **{hook_client.ON: "0"})
        self.assertFalse(os.path.exists(self.note), "the switch off says nothing")
        theirs = self.call(fill("help"), args, pre)
        self.assertFalse(os.path.exists(self.note), "it did not go through the helper")
        self.assertEqual(theirs, mine, payload)
        return mine

    def test_the_payloads_of_the_hook_tests_come_out_as_their_own_process_prints_them(self):
        self.start_helper()
        seen = {}
        steps = [
            ("session", {"hook_event_name": "SessionStart", "source": "startup"}, False),
            ("read pre", {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"},
                          "tool_use_id": "r1"}, True),
            ("read post", {"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"},
                           "tool_use_id": "r1", "tool_response": {"stdout": "ok"}}, False),
            ("bash pre", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                          "tool_use_id": "b1"}, True),
            ("bash post", {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                           "tool_use_id": "b1", "tool_response": {"stdout": "ok"}}, False),
            ("hold", {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                      "tool_input": {"command": "git push origin main"}, "tool_use_id": "h1"}, True),
            ("block", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "pkill tracekitd"},
                       "tool_use_id": "k1"}, True),
            ("secret pre", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env"},
                            "tool_use_id": "s1"}, True),
            ("secret post", {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env"},
                             "tool_use_id": "s1", "tool_response": {"stdout": "API_KEY=abc123def456ghi\n"}}, False),
            ("stop", {"hook_event_name": "Stop"}, False),
        ]
        for name, payload, pre in steps:
            seen[name] = self.both(payload, (payload["hook_event_name"],), pre)
        self.assertEqual(seen["bash pre"][0], 0)
        self.assertEqual(seen["block"][0], 2)
        self.assertIn("BLOCKED", seen["block"][2])

    def test_recorded_payloads_of_every_harness_come_out_as_their_own_process_prints_them(self):
        """The hook must take any payload the same way in both: the recorded ones of tests/data/harness/, whatever
        harness's shape they are in, with no event on the command line (the payload names it, or none)."""
        self.start_helper()
        cases = []
        for path in sorted(glob.glob(os.path.join(ROOT, "tests", "data", "harness", "*.json"))):
            with open(path) as f:
                recorded = [c["payload"] for c in json.load(f) if isinstance(c, dict) and isinstance(c.get("payload"), dict)]
            cases += [(os.path.basename(path), p) for p in recorded[:3]]
        self.assertGreater(len(cases), 40)
        for name, payload in cases:
            with self.subTest(name, payload=str(payload)[:120]):
                self.both(payload, (), True)

    def test_stdin_that_is_not_json_or_not_utf8_is_the_same_in_both(self):
        self.start_helper()
        for raw in (b"", b"not json", b"[1, 2]", b'{"hook_event_name": "PreToolUse", "tool_name": "B\xff"}'):
            mine = self.run_command(raw, ("PreToolUse",), True, **{hook_client.ON: "0"})
            self.assertEqual(self.run_command(raw, ("PreToolUse",), True), mine, raw)
        self.assertFalse(os.path.exists(self.note))

    def test_a_client_with_no_helper_runs_the_hook_and_says_why(self):
        start = {"hook_event_name": "SessionStart", "session_id": "a", "source": "startup"}
        code, out, err = self.call(start, ("SessionStart",), False)
        self.assertEqual((code, out), (0, ""), err)
        with open(self.note) as f:
            self.assertRegex(f.read(), r"^\d+ no helper answered .*started one for the next call\n$")
        wait(lambda: os.path.exists(self.sock), "the call did not start a helper for the next")
        os.unlink(self.note)
        self.assertEqual(self.call({**start, "session_id": "b"}, ("SessionStart",), False)[:2], (0, ""))
        self.assertFalse(os.path.exists(self.note), "the second call went through the helper")

    def test_the_switch_off_starts_no_helper_and_runs_the_hook(self):
        start = {"hook_event_name": "SessionStart", "session_id": "a", "source": "startup"}
        self.assertEqual(self.call(start, ("SessionStart",), False, **{hook_client.ON: "0"})[:2], (0, ""))
        mine = {hook_client.SOCK, hook_client.STARTED, hook_client.LOG, hook_client.FALLBACK_NOTE}
        self.assertEqual(set(os.listdir(self.run_dir)) & mine, set())

    def test_a_decision_is_never_kept_between_calls(self):
        """The same call is decided by the signer each time: with the signer out of reach (the call's own environment)
        it is blocked, and with it back it is allowed again, through one helper."""
        self.start_helper()
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                   "session_id": "d", "transcript_path": self.transcript, "cwd": self.cwd}

        def ask(**env):
            return self.call({**payload, "tool_use_id": f"u{time.time_ns()}"}, ("PreToolUse",), True, **env)[0]
        self.assertEqual(ask(), 0)
        self.assertEqual(ask(TRACEKIT_SIGNER=os.path.join(self.dir, "no-signer.sock")), 2)
        self.assertEqual(ask(), 0)
        self.assertFalse(os.path.exists(self.note))

    def test_a_stale_helper_is_never_answered_by_and_ends(self):
        self.start_helper()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (b"", b"/", b"", b"{}", b"18", b"another",
                                                                        b"utf-8"))))
        self.assertEqual(hook_client.read(conn, 1), b"S")
        wait(lambda: not os.path.exists(self.sock), "it did not end", 10)   # so the next call starts a current one
        wait(lambda: hook_helper.pid(self.run_dir) is None, "it still holds its lock", 10)

    def test_a_client_told_the_helper_is_stale_runs_the_hook_itself(self):
        self.start_helper()
        with mock.patch.object(hook_client, "stamp", return_value=b"another"):
            with self.assertRaises(hook_client.Fallback) as stale:
                hook_client.attempt(self.run_dir, ["SessionStart"], b"{}")
        self.assertIn("not this Tracekit's", str(stale.exception))

    def test_a_helper_whose_loaded_file_changed_is_stale(self):
        path = os.path.join(self.dir, "m.py")
        with open(path, "w") as f:
            f.write("x = 1\n")
        st = os.stat(path)
        with mock.patch.object(hook_helper, "_loaded", {path: (st.st_mtime_ns, st.st_size)}):
            self.assertFalse(hook_helper.modified())
            with open(path, "a") as f:   # in place: the folder's modification time stays
                f.write("y = 2\n")
            self.assertTrue(hook_helper.modified())
            os.unlink(path)
            self.assertTrue(hook_helper.modified())

    def test_only_this_user_is_answered(self):
        a, b = socket.socketpair()
        self.assertTrue(hook_helper.ours(a))
        with mock.patch.object(hook_helper, "peer_uid", return_value=os.getuid() + 1):
            self.assertFalse(hook_helper.ours(a))
        a.close()
        b.close()
        self.start_helper()
        self.assertEqual(os.stat(self.sock).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.run_dir).st_mode & 0o777, 0o700)

    def test_a_runtime_dir_others_can_reach_is_not_used(self):
        self.assertEqual(hook_client.runtime_dir(), self.run_dir)
        os.chmod(self.run_dir, 0o750)
        self.assertIsNone(hook_client.runtime_dir())
        os.chmod(self.run_dir, 0o700)

    def test_a_peer_gets_no_answer_unless_it_speaks_the_protocol(self):
        self.start_helper()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(conn.recv(10), b"")

    def raw(self, payload, env, go):
        """A connection that sends its request and reads the helper's yes: -> (socket, helper pid)."""
        body = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "g", "cwd": self.cwd,
                           "tool_use_id": "h", "transcript_path": self.transcript, **payload}).encode()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (
            b"PreToolUse", self.cwd.encode(), b"\0".join(f"{k}={v}".encode() for k, v in env.items()), body, b"18",
            hook_client.stamp(), b"utf-8"))))
        self.assertEqual(hook_client.read(conn, 1), b"A")
        if go:
            conn.sendall(b"G")
        return conn

    def test_a_client_that_goes_away_ends_its_call(self):
        """The harness's hook timeout kills the client; the call it started must not run on."""
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        conn = self.raw({"tool_input": {"command": "git push origin main"}},
                        {**os.environ, "TRACEKIT_APPROVAL_WAIT": "60"}, True)
        wait(lambda: children(helper), "the call did not start")
        time.sleep(1)
        self.assertTrue(children(helper), "the held call ended by itself")
        conn.close()
        wait(lambda: not children(helper), "the call went on with no client", 10)

    def test_a_held_calls_waiting_line_reaches_the_client_while_the_call_waits(self):
        """The person reads the approval id from the hook's stderr while the call is held, so output is streamed."""
        self.start_helper()
        conn = self.raw({"tool_input": {"command": "git push origin main"}},
                        {**os.environ, "TRACEKIT_APPROVAL_WAIT": "60"}, True)
        conn.settimeout(30)
        kind = hook_client.read(conn, 1)
        data = hook_client.read(conn, int.from_bytes(hook_client.read(conn, 4), "big"))
        self.assertEqual(kind, b"e")
        self.assertIn(b"waiting for approval", data)
        conn.close()

    def test_a_call_the_client_never_said_go_to_is_not_run(self):
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        conn = self.raw({"tool_input": {"command": "git push origin main"}},
                        {**os.environ, "TRACEKIT_APPROVAL_WAIT": "60"}, False)
        time.sleep(1)
        self.assertEqual(len(children(helper)), 1, "the child waits for the go")
        conn.close()   # gave up before "go": the hook is run by the client's own fallback
        wait(lambda: not children(helper), "the child did not end", 5)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "signer.sock")), "the call reached a signer")

    def test_it_ends_after_its_idle_time_and_leaves_no_socket(self):
        self.start_helper(TRACEKIT_HOOK_HELPER_IDLE="1")
        wait(lambda: not os.path.exists(self.sock), "it did not end", 10)
        wait(lambda: hook_helper.pid(self.run_dir) is None, "it still holds its lock", 10)

    def doctor_row(self):
        rows = []
        doctor._hook_helper(lambda *row, **kw: rows.append(row))
        return rows[0]

    def test_tracekit_down_stops_it_and_doctor_reports_it(self):
        self.start_helper()
        self.assertIn("the resident hook helper runs (pid", self.doctor_row()[2])
        helper = hook_helper.pid(self.run_dir)
        self.assertEqual(hook_helper.stop(self.run_dir), helper)
        self.assertFalse(os.path.exists(self.sock))
        self.assertIn("no resident hook helper runs", self.doctor_row()[2])
        os.environ[hook_client.ON] = "0"
        self.assertIn("is off", self.doctor_row()[2])

    def test_doctor_says_when_the_helper_cannot_start(self):
        with open(os.path.join(self.run_dir, hook_client.LOG), "w") as f:
            f.write("Traceback\nImportError: no module named x\n")
        row = self.doctor_row()
        self.assertFalse(row[1])
        self.assertIn("did not start (ImportError: no module named x)", row[2])


class Command(unittest.TestCase):
    """What `tracekit init --dev --v2` writes."""

    def test_the_claude_code_hook_runs_the_client_with_todays_hook_as_its_fallback(self):
        with mock.patch.object(install, "HELPER_PLATFORM", True):
            cmd = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=True)
        self.assertIn(f"-S -E {CLIENT} PreToolUse -- ", cmd)
        self.assertEqual(install._cmd_version(cmd), "v2")   # init and uninstall still know it as theirs
        self.assertEqual(doctor._probe_target(doctor._hook_argv(cmd))[0], sys.executable)   # D-VERSIONS probes the fallback

    def test_windows_system_mode_and_the_other_agents_keep_todays_hook(self):
        with mock.patch.object(install, "HELPER_PLATFORM", False):
            self.assertNotIn("hook_client", install._hook_command(install.V2_HOOK, args=("Stop",)))
        with mock.patch.object(install, "HELPER_PLATFORM", True):
            system = install._hook_command(install.V2_HOOK, args=("Stop",), python="/opt/tracekit/bin/python")
            other = install._hook_command("tracekit.integrations.harness_hooks", "entry", ("cursor", "x"))
        self.assertNotIn("hook_client", system)
        self.assertNotIn("hook_client", other)


if __name__ == "__main__":
    unittest.main()
