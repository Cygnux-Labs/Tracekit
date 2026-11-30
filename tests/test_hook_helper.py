"""PROTOTYPE of the resident hook helper (tracekit/integrations/hook_helper.py, hook_client.py; off unless
TRACEKIT_HOOK_HELPER=1): through the helper, a hook call prints, and exits with, what its own process does, for the
payloads of tests/test_hook_v2.py; a client with no helper, or a stale one, runs the hook itself."""
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tracekit import install
from tracekit.integrations import hook_client
from tracekit.sdk import autospawn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLIENT = os.path.join(ROOT, "tracekit", "integrations", "hook_client.py")
# the client as a command, whose fallback is a status of its own: a call that did not go through the helper is seen
NO_FALLBACK = ("import sys; sys.path.insert(0, sys.argv[1]); import hook_client; "
               "hook_client.fallback = lambda *a: 99; sys.exit(hook_client.main(sys.argv[2:3]))")
RANDOM = ((re.compile(r"apr-[0-9a-f]{32}"), "APPROVAL"), (re.compile(r"expires \d\d:\d\d \w+"), "expires TIME"))


def same(text):
    for pattern, name in RANDOM:
        text = pattern.sub(name, text)
    return text


@unittest.skipUnless(os.name == "posix", "POSIX sockets and shells")
class Helper(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")   # short path: macOS caps socket paths at 104 bytes
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {
            "TRACEKIT_RUNTIME_DIR": os.path.join(self.dir, "run"), "TRACEKIT_DEV_IDLE": "60", "PYTHONPATH": ROOT,
            "HOME": os.path.join(self.dir, "home"), "XDG_DATA_HOME": os.path.join(self.dir, "data"),
            "TRACEKIT_NOTIFY": "0", "TRACEKIT_VIEW_LINKS": "0", hook_client.ON: "1", "TRACEKIT_HOOK_HELPER_IDLE": "120"})
        env.start()
        self.addCleanup(env.stop)
        for k in ("TRACEKIT_SIGNER", "TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY"):
            os.environ.pop(k, None)
        self.addCleanup(autospawn.down)
        self.addCleanup(self.stop_helper)
        self.cwd = os.path.join(self.dir, "cwd")
        os.makedirs(self.cwd)
        self.transcript = os.path.join(self.dir, "t.jsonl")
        open(self.transcript, "w").close()
        self.sock = os.path.join(self.dir, "run", hook_client.SOCK)

    def stop_helper(self):
        lock = os.path.join(self.dir, "run", "hook-helper.lock")
        if os.path.exists(lock):
            pids = subprocess.run(["lsof", "-t", lock], capture_output=True, text=True).stdout.split()
            for pid in pids:
                os.kill(int(pid), signal.SIGTERM)

    def command(self, helper, args, pre):
        if helper:
            return install._blocking(f"{shlex.quote(sys.executable)} -S -E -c {shlex.quote(NO_FALLBACK)} "
                                     f"{shlex.quote(os.path.dirname(CLIENT))} {' '.join(args)}", pre=pre)
        return install._hook_command(install.V2_HOOK, args=tuple(args), pre=pre)

    def call(self, helper, payload, args=(), pre=True):
        proc = subprocess.run(self.command(helper, args, pre), shell=True, cwd=self.cwd, input=json.dumps(payload).encode(),
                              capture_output=True, env=dict(os.environ))
        return proc.returncode, same(proc.stdout.decode()), same(proc.stderr.decode())

    def start_helper(self):
        subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                          "from tracekit.integrations.hook_helper import serve; serve()", ROOT],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        end = time.time() + 30
        while not os.path.exists(self.sock):
            self.assertLess(time.time(), end, "the helper did not start")
            time.sleep(0.05)

    def both(self, payload, args=(), pre=True):
        """The same call as its own process and through the helper, as two sessions of the one signer."""
        mine = self.call(False, {**payload, "session_id": "real", "transcript_path": self.transcript, "cwd": self.cwd},
                         args, pre)
        theirs = self.call(True, {**payload, "session_id": "help", "transcript_path": self.transcript, "cwd": self.cwd},
                           args, pre)
        self.assertNotEqual(theirs[0], 99, "it did not go through the helper")
        self.assertEqual(theirs, mine, payload)
        return mine

    def test_the_payloads_of_the_hook_tests_come_out_as_their_own_process_prints_them(self):
        self.start_helper()
        seen = {}
        steps = [
            ("session", {"hook_event_name": "SessionStart", "source": "startup"}, (), False),
            ("read pre", {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"},
                          "tool_use_id": "r1"}, (), True),
            ("read post", {"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"},
                           "tool_use_id": "r1", "tool_response": {"stdout": "ok"}}, (), False),
            ("bash pre", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                          "tool_use_id": "b1"}, (), True),
            ("bash post", {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                           "tool_use_id": "b1", "tool_response": {"stdout": "ok"}}, (), False),
            ("hold", {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                      "tool_input": {"command": "git push origin main"}, "tool_use_id": "h1"}, (), True),
            ("block", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "pkill tracekitd"},
                       "tool_use_id": "k1"}, (), True),
            ("secret pre", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env"},
                            "tool_use_id": "s1"}, (), True),
            ("secret post", {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env"},
                             "tool_use_id": "s1", "tool_response": {"stdout": "API_KEY=abc123def456ghi\n"}}, (), False),
            ("stop", {"hook_event_name": "Stop"}, ("Stop",), False),
        ]
        for name, payload, args, pre in steps:
            seen[name] = self.both(payload, args, pre)
        print(json.dumps({k: [v[0], v[1][:90], v[2][:90]] for k, v in seen.items()}, indent=1))
        self.assertEqual(seen["bash pre"][0], 0)
        self.assertEqual(seen["block"][0], 2)

    def test_a_client_with_no_helper_runs_the_hook_itself(self):
        code, out, err = self.call(False, {"hook_event_name": "SessionStart", "session_id": "a", "source": "startup"})
        self.assertEqual(code, 0, err)
        proc = subprocess.run([sys.executable, "-S", "-E", CLIENT], input=json.dumps(
            {"hook_event_name": "SessionStart", "session_id": "b", "source": "startup"}).encode(), capture_output=True,
            cwd=self.cwd, env=dict(os.environ))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"")
        end = time.time() + 30   # the call started one for the next
        while not os.path.exists(self.sock):
            self.assertLess(time.time(), end)
            time.sleep(0.05)

    def test_a_stale_helper_is_never_answered_by(self):
        self.start_helper()
        with mock.patch.object(hook_client, "stamp", return_value=b"another"):
            conn = hook_client._socket.socket(hook_client._socket.AF_UNIX, hook_client._socket.SOCK_STREAM)
            conn.connect(self.sock)
            conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (b"", b"/", b"", b"{}", b"18", b"another"))))
            self.assertEqual(hook_client.read(conn, 1), b"S")
        end = time.time() + 10   # and it ends, so the next call starts a current one
        while os.path.exists(self.sock):
            self.assertLess(time.time(), end)
            time.sleep(0.05)

    def test_a_peer_gets_no_answer_unless_it_speaks_the_protocol(self):
        self.start_helper()
        conn = hook_client._socket.socket(hook_client._socket.AF_UNIX, hook_client._socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(conn.recv(10), b"")


if __name__ == "__main__":
    unittest.main()
