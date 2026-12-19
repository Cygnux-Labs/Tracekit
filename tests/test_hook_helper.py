"""The resident hook helper (tracekit/integrations/hook_helper.py, hook_client.py): the hook command `tracekit init --dev
--v2` writes on macOS and Linux runs the thin client. Through the helper a call prints, and exits with, what the hook's
own process does; a client with no helper, a stale one or the switch off runs the hook itself, and says why.

The commands here are the ones init writes, built by install._hook_command from this tree: setUp checks the tree is the
one under test, so a worktree's tests don't run another checkout's code (run them with PYTHONPATH set to the worktree)."""
import glob
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

import pytest

from factories import machine_scale, start_dev_signer
from tracekit import doctor, install
from tracekit.integrations import claude_code, hook_client
from tracekit.sdk import autospawn
if install.HELPER_PLATFORM:   # the helper imports fcntl, which Windows hasn't; Helper is skipped there
    from tracekit.integrations import hook_helper
from tracekit.sdk.client import Client, RunHandle

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLIENT = os.path.join(ROOT, "tracekit", "integrations", "hook_client.py")
RANDOM = ((re.compile(r"apr-[0-9a-f]{32}"), "APPROVAL"), (re.compile(r"expires \d\d:\d\d \w+"), "expires TIME"))
START = ("import sys; sys.path.insert(0, sys.argv[1]); "
         "from tracekit.integrations.hook_helper import serve; serve()")
# a helper that ignores SIGTERM, and a program that holds the helper's lock and listens on nothing
STUBBORN = ("import signal; real = signal.signal; "
            "signal.signal = lambda s, h: real(s, signal.SIG_IGN) if s == signal.SIGTERM else real(s, h); " + START)
LOCK_ONLY = ("import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); "
             "fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); print('held', flush=True); time.sleep(120)")
# a helper that waits for "go" a quarter of the usual
QUICK = ("import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations import hook_helper; "
         "hook_helper.REQUEST_S = 0.5; hook_helper.serve()")
# the client with peer() failing as macOS's does on a connection the helper has closed (ENOTCONN)
NO_PEER = """
import errno, sys
sys.path.insert(0, sys.argv[1])
from tracekit.integrations import hook_client
def peer(sock):
    raise OSError(errno.ENOTCONN, "Socket is not connected")
hook_client.peer = peer
sys.exit(hook_client.main(sys.argv[2:]))
"""
# the thin client with the listener-program check answered yes: the stand-in helpers below run modified `-c` text,
# so the behaviour each test guards is reached only when the check does not refuse them first
STUB_CLIENT = """
import sys
sys.path.insert(0, %r)
from tracekit.integrations import hook_client
hook_client.is_helper_program = lambda *a, **k: True
sys.exit(hook_client.main(sys.argv[1:]))
"""
# the same for the command line, which `tracekit down` runs in a process of its own
STUB_CLI = """
import sys
sys.path.insert(0, %r)
from tracekit.integrations import hook_client
hook_client.is_helper_program = lambda *a, **k: True
from tracekit import cli
sys.exit(cli.main(sys.argv[1:]))
"""
# a fallback that says which process it is and how much of the payload it read
ECHO = "import os, sys; print(os.getpid(), len(sys.stdin.buffer.read()))"
# a helper to which every peer is another user's
OTHER_UID = ("import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations import hook_helper; "
             "hook_helper.peer_uid = lambda conn: -1; hook_helper.serve()")
# a helper whose first accept() fails as BSD's does for a client gone between its connect and the accept
ABORTED = """
import socket, sys
real, once = socket.socket.accept, []
def accept(self):
    if not once:
        once.append(1)
        raise ConnectionAbortedError(53, "Software caused connection abort")
    return real(self)
socket.socket.accept = accept
sys.path.insert(0, sys.argv[1])
from tracekit.integrations.hook_helper import serve
serve()
"""
# the client with no process to spare: fork fails as it does at a process limit (EAGAIN)
NO_FORK = """
import errno, os, sys
sys.path.insert(0, sys.argv[1])
from tracekit.integrations import hook_client
def fork():
    raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
os.fork = fork
sys.exit(hook_client.main(sys.argv[2:]))
"""
# a helper that holds the lock and takes a call's request, then says it will run it and goes away before "go" (argv[3]
# "gone"), or says nothing and prints how long the client keeps the connection open after it ("silent")
HOLDER = """
import fcntl, os, socket, sys, time
path, lock, mode = sys.argv[1:4]
fcntl.lockf(os.open(lock, os.O_RDWR | os.O_CREAT, 0o600), fcntl.LOCK_EX | fcntl.LOCK_NB)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(16)
print("ready", flush=True)
def take(c, n):
    b = b""
    while len(b) < n:
        got = c.recv(n - len(b))
        if not got:
            raise EOFError
        b += got
    return b
while True:
    c, _ = srv.accept()
    try:
        take(c, 4)
        for _ in range(6):
            take(c, int.from_bytes(take(c, 4), "big"))
        if mode == "gone":
            c.sendall(b"A")
        else:
            start = time.monotonic()
            try:
                while c.recv(1 << 16):
                    pass
            except OSError:
                pass
            print(round(time.monotonic() - start, 2), flush=True)
    except (EOFError, OSError):
        pass   # a peer that hung up before it said anything: this program is still here, and still holds the lock
    c.close()
"""

# tracekit down where a program takes the helper's lock and socket after down has read the lock
# holder's program and before it evicts (the review of #1346, 12-09 17:23, item 2)
SWAP_DOWN = """
import os, signal, subprocess, sys, time
sys.path.insert(0, %r)
from tracekit.integrations import hook_client, hook_helper
from tracekit import cli
real = hook_helper.evict
def evict(d):
    helper = hook_client.lock_holder(d)
    os.kill(helper, signal.SIGKILL)
    while hook_client.lock_holder(d) == helper:
        time.sleep(0.01)
    os.unlink(os.path.join(d, hook_client.SOCK))
    taker = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, text=True)
    assert taker.stdout.readline().strip() == "ready"
    print("taker", taker.pid, flush=True)
    return real(d)
hook_helper.evict = evict
sys.exit(cli.main(["down"]))
"""


FAKE = """
import json, os, socket, sys
path, log = sys.argv[1:3]
if os.path.lexists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
old = os.umask(0o177)
srv.bind(path)
os.umask(old)
srv.listen(16)
while True:
    c, _ = srv.accept()
    c.settimeout(2)
    try:
        if c.recv(65536):
            open(log, "ab").write(b"request\\n")
            c.sendall(b"A")
            c.recv(1)
            out = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}).encode()
            c.sendall(b"o" + len(out).to_bytes(4, "big") + out + b"x" + (1).to_bytes(4, "big") + b"0")
    except OSError:
        pass
    c.close()
"""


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
    """The pids of `pid`'s children: from /proc where there is one (the sealed Linux image has no pgrep), else pgrep."""
    if not os.path.isdir("/proc/self"):
        return subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    kids = []
    for p in os.listdir("/proc"):
        try:
            with open(f"/proc/{p}/stat") as f:
                if f.read().rsplit(")", 1)[1].split()[1] == str(pid):   # "pid (name) state ppid ..."
                    kids.append(p)
        except OSError:   # not a process, or gone
            pass
    return kids


class Chunks:
    """A socket or a stdin that gives `data` `size` bytes at a time, as a pipe or a socket does."""

    def __init__(self, data, size):
        self.data, self.at, self.size = memoryview(data), 0, size

    def recv(self, n):
        got = self.data[self.at:self.at + min(n, self.size)]
        self.at += len(got)
        return bytes(got)

    def read(self, fd, n):
        return self.recv(n)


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
        self.addCleanup(self.stop_helper)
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

    def stop_helper(self):
        try:
            hook_helper.stop(self.run_dir, timeout=2)
        except hook_helper.Hung:
            pass

    def start_helper(self, code=START, root=ROOT, **env):
        helper = subprocess.Popen([sys.executable, "-I", "-c", code, root], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                                  env={**os.environ, **env})
        wait(lambda: os.path.exists(self.sock), "the helper did not start")
        return helper

    def stub_client(self, cli=False):
        """A path to the thin client (or the command) with the listener-program check answered yes: the stand-ins
        QUICK, ABORTED, STUBBORN and HOLDER run modified `-c` text, so the real check refuses them and the behaviour
        each test guards is never reached (the review of #1346, point 1)."""
        path = os.path.join(self.cwd, "stub_cli.py" if cli else "stub_client.py")
        if not os.path.exists(path):
            with open(path, "w") as f:
                f.write((STUB_CLI if cli else STUB_CLIENT) % ROOT)
        return path

    def call_stub(self, payload, args=(), pre=True):
        """`call`, with the client replaced by `stub_client()`."""
        command = install._hook_command(install.V2_HOOK, args=tuple(args), pre=pre)
        client = os.path.join(ROOT, "tracekit", "integrations", "hook_client.py")
        self.assertIn(shlex.quote(client), command)
        command = command.replace(shlex.quote(client), shlex.quote(self.stub_client()))
        proc = subprocess.run(command, shell=True, cwd=self.cwd, input=json.dumps(payload).encode(),
                              capture_output=True, env={**os.environ})
        return proc.returncode, same(proc.stdout.decode()), same(proc.stderr.decode())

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
        start_dev_signer()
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
        start_dev_signer()   # most aren't a PreToolUse: their hook waits 20 s at most for a signer it starts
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
        start_dev_signer()
        start = {"hook_event_name": "SessionStart", "session_id": "a", "source": "startup"}
        code, out, err = self.call(start, ("SessionStart",), False)
        self.assertEqual((code, out), (0, ""), err)
        with open(self.note) as f:
            self.assertRegex(f.read(), r"^\d+ no helper answered .*started one for the next call\n$")
        wait(lambda: os.path.exists(self.sock), "the call did not start a helper for the next")
        os.unlink(self.note)
        self.assertEqual(self.call({**start, "session_id": "b"}, ("SessionStart",), False)[:2], (0, ""))
        self.assertFalse(os.path.exists(self.note), "the second call went through the helper")

    def test_a_client_that_cannot_start_a_helper_runs_the_hook_and_says_why(self):
        """#1235's review: with a directory where hook-helper.started goes, starting a helper raised, and the client's
        traceback failed SessionStart, blocked every PreToolUse and left PostToolUse unrecorded. Any error before "go"
        runs the full hook."""
        start_dev_signer()
        marker = os.path.join(self.run_dir, hook_client.STARTED)
        os.mkdir(marker)
        os.utime(marker, (time.time() - 3600,) * 2)   # older than RESTART_S: the client tries to start one
        base = {"session_id": "md", "transcript_path": self.transcript, "cwd": self.cwd}
        read = {"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "r1"}
        for event, payload, pre in (("SessionStart", {"source": "startup"}, False), ("PreToolUse", read, True),
                                    ("PostToolUse", {**read, "tool_response": {"ok": 1}}, False)):
            code, out, err = self.call({**base, **payload, "hook_event_name": event}, (event,), pre)
            self.assertEqual(code, 0, err)
            self.assertNotIn("Traceback", err)
            with open(self.note) as f:
                self.assertIn("the client failed before the helper had the call (IsADirectoryError", f.read())

    def test_a_client_that_cannot_ask_who_listens_runs_the_hook_in_its_place(self):
        """peer() raises ENOTCONN on macOS when the helper has already closed the connection (one that can't fork): the
        client runs the full hook, in place of itself and with the whole payload, and says why."""
        self.start_helper()
        payload = b'{"hook_event_name": "PreToolUse"}' * 1000
        p = subprocess.Popen([sys.executable, "-S", "-E", "-c", NO_PEER, ROOT, "PreToolUse", "--", sys.executable,
                              "-I", "-c", ECHO], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             cwd=self.cwd)
        out, err = p.communicate(payload, timeout=60)
        self.assertEqual((p.returncode, out.split()), (0, [str(p.pid).encode(), str(len(payload)).encode()]), err)
        with open(self.note) as f:
            self.assertIn("(OSError: [Errno", f.read())

    def test_a_call_the_helper_has_is_never_run_again_by_the_client(self):
        """After "go" the call is the helper's: its child killed mid-call is a hook that crashed (status 1, which the
        wrapper makes a block for a PreToolUse), and the client never runs the call a second time."""
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        ran = os.path.join(self.dir, "ran-again")
        p = subprocess.Popen([sys.executable, "-S", "-E", CLIENT, "PreToolUse", "--", sys.executable, "-I", "-c",
                              "import sys; open(sys.argv[1], 'w').close()", ran], cwd=self.cwd, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={**os.environ, "TRACEKIT_APPROVAL_WAIT": "60"})
        p.stdin.write(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "m",
                                  "tool_input": {"command": "git push origin main"}, "tool_use_id": "m1",
                                  "transcript_path": self.transcript, "cwd": self.cwd}).encode())
        p.stdin.close()
        err = b""
        while b"waiting for approval" not in err:   # the call is held in the helper's child
            line = p.stderr.readline()
            self.assertTrue(line, err)
            err += line
        [child] = children(helper)
        os.kill(int(child), signal.SIGKILL)
        err += p.stderr.read()
        self.assertEqual(p.wait(timeout=30), 1, err)
        self.assertIn(b"the hook helper ended before it answered", err)
        self.assertFalse(os.path.exists(ran), "the client ran the call again")
        self.assertFalse(os.path.exists(self.note))

    def test_an_older_installs_helper_is_ended_and_a_current_one_serves_the_next_calls(self):
        """An upgrade leaves the old install's helper holding the lock. A refusal never idles it out (`serve()`
        resets its idle clock on every accept()), so the client ends it, waits for the lock, and a helper of this
        install answers the calls after that (the review of #1346, point 2)."""
        older = os.path.join(self.dir, "older-root")
        shutil.copytree(os.path.join(ROOT, "tracekit"), os.path.join(older, "tracekit"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.start_helper(root=older)
        old = hook_helper.pid(self.run_dir)
        # The client leaves this marker so a helper that cannot start isn't respawned on every call for RESTART_S.
        # Written here, because this test starts its helper with Popen, so the client's removal of it (what lets the
        # replacement start at once) is what this test can see.
        open(os.path.join(self.run_dir, hook_client.STARTED), "w").close()

        def event(name):
            return {"hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "up" + name,
                    "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "u" + name,
                    "transcript_path": self.transcript, "cwd": self.cwd}
        for name in ("one", "two"):
            code, out, err = self.call(event(name), ("PreToolUse",), True)
            self.assertEqual(code, 0, err)
        wait(lambda: hook_helper.pid(self.run_dir) not in (None, old), "no current helper holds the lock", 10)
        if os.path.exists(self.note):
            os.unlink(self.note)
        code, out, err = self.call(event("three"), ("PreToolUse",), True)
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(self.note), "the third call did not go through a helper of this install")
        self.assertNotEqual(hook_helper.pid(self.run_dir), old)

    def test_a_program_holding_the_lock_and_the_socket_is_refused_and_left_running(self):
        """A same-user program that holds the lock and listens on the socket has the shape of no helper, so the
        client refuses it and must not signal it: only the helper of another install is ever ended (the review of
        #1346, point 5, behaviour 2)."""
        other = self.holder("silent")   # holds the lock, listens, answers nothing: seven words, not the helper's
        self.assertIsNone(other.poll())
        code, out, err = self.call({"hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "str",
                                    "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "s1",
                                    "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
        self.assertEqual(code, 0, err)
        self.assertIsNone(other.poll(), "a program holding the lock was signalled")
        self.assertEqual(hook_helper.pid(self.run_dir), other.pid, "it no longer holds the lock")

    def test_down_names_a_program_that_took_the_lock_after_it_read_the_holders_program(self):
        """`down` reads the lock holder's program and only then evicts. A program that kills the helper, takes the
        lock and the socket in between has no helper's shape, so `down` must name it rather than call it the helper
        (the review of #1346, 12-09 17:23, item 2)."""
        self.start_helper()
        swap = os.path.join(self.cwd, "swap_down.py")
        with open(swap, "w") as f:
            f.write(SWAP_DOWN % ROOT)
        down = subprocess.run([sys.executable, swap, sys.executable, "-I", "-c", HOLDER, self.sock,
                               os.path.join(self.run_dir, hook_client.LOCK), "silent"],
                              capture_output=True, text=True, env=dict(os.environ), timeout=120)
        taker = re.search(r"taker (\d+)", down.stdout)
        self.assertTrue(taker, down.stdout + down.stderr)
        self.assertIn(f"isn't Tracekit's helper (pid {taker.group(1)}) held the helper's lock", down.stdout)
        self.assertNotIn("hook helper stopped", down.stdout)

    def test_a_stranger_on_the_socket_does_not_cost_an_older_helper_its_life(self):
        """The refused peer is the stranger, not the lock holder behind it: with an older install's helper stopped
        and a program on its socket, a real call ends neither (the review of #1346, point 5, behaviour 3)."""
        older = os.path.join(self.dir, "older-root")
        shutil.copytree(os.path.join(ROOT, "tracekit"), os.path.join(older, "tracekit"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.start_helper(root=older)
        old = hook_helper.pid(self.run_dir)
        os.kill(old, signal.SIGSTOP)   # it holds the lock and cannot answer: the stranger gets the socket

        def resume():
            try:
                os.kill(old, signal.SIGCONT)
            except OSError:
                pass   # it ended: a signal it received while stopped is acted on as it runs again
        self.addCleanup(resume)
        fake, log = self.fake()
        self.assertIn(f"isn't Tracekit's helper (pid {fake.pid})", self.doctor_row()[2], "doctor hid the stranger")
        code, out, err = self.call({"hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "st",
                                    "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "t1",
                                    "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(log), "the stranger answered a call")
        resume()          # let it run: a SIGTERM the client sent while it was stopped is acted on only now
        time.sleep(2.5)   # its loop sees the signal within a second, then lets the lock go
        self.assertEqual(hook_helper.pid(self.run_dir), old, "the older install's helper was signalled")
        self.assertIsNone(fake.poll())

    def test_doctor_and_down_name_an_older_installs_helper(self):
        """Doctor reports the helper of another install (the client refuses it), and `down` stops it and says so
        instead of calling it left running (the review of #1346, points 2 and 5)."""
        older = os.path.join(self.dir, "older-root")
        shutil.copytree(os.path.join(ROOT, "tracekit"), os.path.join(older, "tracekit"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.start_helper(root=older)
        old = hook_helper.pid(self.run_dir)
        row = self.doctor_row()
        self.assertIn("another install's helper program", row[2])
        # the real command, not the stub: the stubbed check would accept the old helper, `evict` would return
        # nothing and the skip this test guards would never run (the review of #1346, point 5, behaviour 1)
        down = subprocess.run([sys.executable, "-m", "tracekit", "down"], capture_output=True, text=True,
                              env=dict(os.environ), timeout=120)
        self.assertIn(f"hook helper stopped (pid {old})", down.stdout)
        self.assertNotIn("left running", down.stdout)

    def test_an_impostor_that_holds_the_lock_is_named_as_one_and_not_as_the_helper(self):
        """A program holding the lock in a non-helper shape is the impostor branch of `down`: doctor's fix says `down`
        stops it, and the real command says it held the lock instead of calling it the hook helper (the review of
        #1346, 12-09, item 1)."""
        impostor = self.holder("silent")   # holds the lock, listens, answers nothing
        row = self.doctor_row()
        self.assertIn("isn't Tracekit's helper", row[2])
        self.assertIn("stops it, because it holds the helper's lock", row[3])   # the fix column
        down = subprocess.run([sys.executable, "-m", "tracekit", "down"], capture_output=True,
                              text=True, env=dict(os.environ), timeout=120, check=False)
        self.assertIn("held the helper's lock", down.stdout)
        self.assertNotIn("hook helper stopped", down.stdout)
        self.assertEqual(impostor.wait(timeout=10), -signal.SIGTERM, "the impostor was not stopped")

    def test_a_payload_the_harness_writes_slowly_still_goes_through_the_helper(self):
        """The client reads the payload before it connects, so the helper's wait for "go" covers only sending it
        (#1235's review: a "go" sent after the child's deadline ran the call through the full hook, or not at all)."""
        start_dev_signer()
        self.start_helper(QUICK)
        command = install._hook_command(install.V2_HOOK, args=("SessionStart",), pre=False)
        client = os.path.join(ROOT, "tracekit", "integrations", "hook_client.py")
        command = command.replace(shlex.quote(client), shlex.quote(self.stub_client()))   # (QUICK runs its own text)
        payload = json.dumps({"hook_event_name": "SessionStart", "session_id": "slow", "source": "startup",
                              "transcript_path": self.transcript, "cwd": self.cwd}).encode()
        p = subprocess.Popen(command, shell=True, cwd=self.cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        p.stdin.write(payload[:10])
        p.stdin.flush()
        time.sleep(1.5)   # three times the helper's wait for "go"
        out, err = p.communicate(payload[10:], timeout=60)
        self.assertEqual((p.returncode, out), (0, b""), err)
        self.assertFalse(os.path.exists(self.note), "the call did not go through the helper")

    def test_the_switch_off_starts_no_helper_and_runs_the_hook(self):
        start_dev_signer()
        start = {"hook_event_name": "SessionStart", "session_id": "a", "source": "startup"}
        self.assertEqual(self.call(start, ("SessionStart",), False, **{hook_client.ON: "0"})[:2], (0, ""))
        mine = {hook_client.SOCK, hook_client.STARTED, hook_client.LOG, hook_client.FALLBACK_NOTE}
        self.assertEqual(set(os.listdir(self.run_dir)) & mine, set())

    def test_a_local_time_the_hook_prints_is_in_the_calls_time_zone(self):
        """The child takes the call's environment, TZ too, which glibc reads only at tzset() (#1235's review): the line
        that says since when the signer isn't answering (time.strftime) showed the helper's zone on Linux. A held call's
        "expires" came out right only because datetime.strptime's first use in the child calls tzset() itself."""
        start_dev_signer()   # a SessionStart that starts it waits 20 s at most, which a loaded runner can outlast
        self.start_helper(TZ="UTC0")
        for tz, hours in (("JST-9", 9), ("EST5", -5)):
            base = {"session_id": f"tz{hours}", "transcript_path": self.transcript, "cwd": self.cwd}
            code, out, err = self.call({**base, "hook_event_name": "SessionStart", "source": "startup"},
                                       ("SessionStart",), False)
            self.assertEqual(code, 0, err)
            with open(claude_code._state(base["session_id"])) as f:
                st = json.load(f)
            with open(claude_code._state(base["session_id"]), "w") as f:   # an outage lets an ls run, and says so
                json.dump(dict(st, fail_modes={"default": "open"}), f)
            then = time.strftime("%H:%M", time.gmtime(time.time() + hours * 3600))
            code, out, err = self.call({**base, "hook_event_name": "PreToolUse", "tool_name": "Bash",
                                        "tool_use_id": "o", "tool_input": {"command": "ls"}}, ("PreToolUse",), True,
                                       TZ=tz, TRACEKIT_SIGNER=os.path.join(self.dir, "nowhere.sock"))
            now = time.strftime("%H:%M", time.gmtime(time.time() + hours * 3600))
            self.assertEqual(code, 0, err)
            self.assertIn(re.search(r"isn't answering \(since (\d\d:\d\d)\)", out).group(1), {then, now}, tz)
        self.assertFalse(os.path.exists(self.note))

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
        conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (b"", b"/", b"", b"18", b"another", b"utf-8"))))
        self.assertEqual(hook_client.read(conn, 1), b"S")
        wait(lambda: not os.path.exists(self.sock), "it did not end", 10)   # so the next call starts a current one
        wait(lambda: hook_helper.pid(self.run_dir) is None, "it still holds its lock", 10)

    def test_a_client_of_another_protocol_version_is_told_stale_and_the_helper_ends(self):
        """A helper of an older protocol must be replaced when a newer client comes, whatever the newer framing."""
        self.start_helper()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(b"TKH9")
        self.assertEqual(hook_client.read(conn, 1), b"S")
        wait(lambda: hook_helper.pid(self.run_dir) is None, "an unknown protocol did not end the helper", 10)

    def test_a_stale_notice_from_a_child_whose_helper_is_gone_signals_no_one(self):
        """A child that outlives its helper must not signal what its parent pid is now (a subreaper's)."""
        conn = mock.Mock()
        with mock.patch.object(hook_helper, "_dir", self.run_dir), mock.patch.object(hook_helper, "_me", 4242), \
                mock.patch.object(hook_client, "lock_holder", return_value=None), \
                mock.patch.object(hook_helper.os, "kill") as kill:
            hook_helper.stale(conn)
            kill.assert_not_called()
            with mock.patch.object(hook_client, "lock_holder", return_value=4242):
                hook_helper.stale(conn)
            kill.assert_called_once_with(4242, hook_helper.signal.SIGTERM)

    def test_a_client_told_the_helper_is_stale_runs_the_hook_itself(self):
        self.start_helper()
        with mock.patch.object(hook_client, "stamp", return_value=b"another"):
            with self.assertRaises(hook_client.Fallback) as stale, \
                    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                hook_client.hand(self.run_dir, ["SessionStart"], b"{}", sock)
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

    def test_a_listener_of_another_user_or_not_holding_the_lock_is_not_the_helper(self):
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        conn = mock.Mock()
        with mock.patch.object(hook_client, "peer", return_value=(helper, os.getuid() + 1)):
            self.assertIn("uid", hook_client.foreign(self.run_dir, conn))
        with mock.patch.object(hook_client, "peer", return_value=(helper + 1, os.getuid())):
            self.assertIn("isn't Tracekit's helper", hook_client.foreign(self.run_dir, conn))
        with mock.patch.object(hook_client, "peer", return_value=(helper, os.getuid())):
            self.assertIsNone(hook_client.foreign(self.run_dir, conn))

    def test_the_helper_drops_a_peer_of_another_user_before_it_forks(self):
        self.start_helper(OTHER_UID)
        helper = hook_helper.pid(self.run_dir)
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(conn.close)
        conn.settimeout(10)
        conn.connect(self.sock)
        try:   # a request a child would take: an answer means the helper forked for it
            conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (
                b"PreToolUse", self.cwd.encode(), b"", b"18", hook_client.stamp(), b"utf-8"))))
            said = conn.recv(1)
        except (BrokenPipeError, ConnectionResetError):
            said = b""
        self.assertEqual(said, b"", "the helper answered a peer of another user")
        self.assertEqual(hook_helper.pid(self.run_dir), helper)

    def test_a_helper_that_goes_away_before_it_has_the_call_leaves_it_to_the_full_hook(self):
        """Up to "go" and the whole payload the call isn't the helper's: one that said it would take the call and then
        went away leaves it to the full hook, which gets all of the payload."""
        self.holder("gone")
        payload = b"x" * (4 << 20)   # more than a socket's buffers: sending it fails once the helper has gone
        p = subprocess.run([sys.executable, "-S", "-E", self.stub_client(), "PreToolUse", "--", sys.executable, "-I", "-c", ECHO],
                           input=payload, capture_output=True, cwd=self.cwd, timeout=60)
        self.assertEqual((p.returncode, p.stdout.split()[1:]), (0, [str(len(payload)).encode()]), p.stderr)
        with open(self.note) as f:
            self.assertIn("the helper went away before it had the call", f.read())

    def holder(self, mode):
        """HOLDER, in `mode`, listening on the helper's socket: -> the process."""
        fake = subprocess.Popen([sys.executable, "-I", "-c", HOLDER, self.sock,
                                 os.path.join(self.run_dir, hook_client.LOCK), mode], stdout=subprocess.PIPE, text=True,
                                start_new_session=True)
        self.addCleanup(fake.wait)   # cleanups run last to first: the kill comes first
        self.addCleanup(fake.kill)
        self.assertEqual(fake.stdout.readline().strip(), "ready")
        return fake

    @pytest.mark.serial
    def test_a_client_that_runs_the_full_hook_lets_go_of_the_helper_first(self):
        """#1235's re-review: the payload's writer, a child of the client, kept the connection open while the full
        hook was slow to read, so a helper's child that took the call waited on it. The client closes it first."""
        fake = self.holder("silent")   # no answer in ACK_S: the client runs the full hook
        p = subprocess.run([sys.executable, "-S", "-E", self.stub_client(), "PreToolUse", "--", sys.executable, "-I", "-c",
                            "import sys, time; time.sleep(4); print(len(sys.stdin.buffer.read()))"],
                           input=b"x" * (1 << 20), capture_output=True, cwd=self.cwd, timeout=60)
        self.assertEqual((p.returncode, p.stdout), (0, b"1048576\n"), p.stderr)
        self.assertLess(float(fake.stdout.readline()), 2, "the connection stayed open while the full hook ran")
        with open(self.note) as f:
            self.assertIn("the helper did not accept the call", f.read())

    def test_a_client_with_no_process_to_spare_still_runs_the_full_hook(self):
        """#1235's re-review: the fallback forks a child to write the payload into the full hook's stdin; where fork
        fails (a process limit) the client exited 1, blocking a PreToolUse. The payload goes in a file of its own."""
        with open(os.path.join(self.run_dir, hook_client.STARTED), "w"):   # no helper is started for the next call
            pass
        payload = b"x" * (1 << 20)   # more than a pipe holds
        p = subprocess.Popen([sys.executable, "-S", "-E", "-c", NO_FORK, ROOT, "PreToolUse", "--", sys.executable,
                              "-I", "-c", ECHO], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             cwd=self.cwd)
        out, err = p.communicate(payload, timeout=60)
        self.assertEqual((p.returncode, out.split()), (0, [str(p.pid).encode(), str(len(payload)).encode()]), err)
        with open(self.note) as f:
            self.assertIn("no helper answered", f.read())
        self.assertEqual([f for f in os.listdir(self.run_dir) if "stdin" in f], [], "the payload's file was left")

    def test_the_client_finds_the_runtime_dir_where_the_helper_doctor_and_down_do(self):
        """A runtime dir too long for the signer's socket gives way to a short dir of its own (autospawn._short), where
        the helper, doctor and `down` work: the client follows it (#1235's review: it kept the long one, so every call
        ran the full hook). One where only the helper's socket is too long is the same dir for all, and the client runs
        the full hook there, saying so."""
        for n in (20, 88, 130):   # both sockets fit; the signer's fits and the helper's doesn't; neither fits
            d = os.path.join(self.dir, "r" * (n - len(self.dir) - 1))
            os.environ["TRACEKIT_RUNTIME_DIR"] = d
            made = autospawn.runtime_dir()
            if made != d:
                self.addCleanup(os.rmdir, made)
            self.assertEqual(hook_client.runtime_dir(), made, n)
        self.assertNotEqual(made, d)

    def test_the_helpers_socket_appears_only_once_it_listens(self):
        """Bound at its path and then made to listen, the socket refused a connect in between: that call ran the full
        hook, and in the sealed Linux run two tests that connect as soon as the path appears failed on it."""
        path = os.path.join(self.run_dir, hook_client.SOCK)
        real, seen = socket.socket.listen, []

        def listen(sock, backlog):   # is the socket at its path before it listens?
            seen.append(os.path.exists(path) and stat.S_ISSOCK(os.stat(path).st_mode))
            return real(sock, backlog)
        with open(path, "w"):   # whatever is there is replaced
            pass
        with mock.patch.object(socket.socket, "listen", listen):
            srv, ino = hook_helper.listen(path)
        self.addCleanup(srv.close)
        self.assertEqual(seen, [False])
        self.assertEqual(os.stat(path).st_ino, ino)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.listdir(self.run_dir), [hook_client.SOCK])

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
        try:
            self.assertEqual(conn.recv(10), b"")
        except ConnectionResetError:   # Linux resets a peer that closes with the request unread: no answer either way
            pass

    def raw(self, payload, env, go, cwd=None, answer=b"A"):
        """A connection that sends its request, reads the helper's answer (`answer`) and, with `go` and a yes, says go
        with the payload: -> the socket."""
        body = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "g", "cwd": self.cwd,
                           "tool_use_id": "h", "transcript_path": self.transcript, **payload}).encode()
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(self.sock)
        conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, (
            b"PreToolUse", cwd or self.cwd.encode(), b"\0".join(f"{k}={v}".encode() for k, v in env.items()), b"18",
            hook_client.stamp(), b"utf-8"))))
        self.assertEqual(hook_client.read(conn, 1), answer)
        if go and answer == b"A":
            conn.sendall(b"G" + hook_client.blob(body))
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

    def test_the_real_helper_is_not_refused_whatever_the_delay_between_connect_and_check(self):
        """macOS reports a socket's peer as the last process to use it: the helper's child, once it has read, so the
        child reads only after the client has checked."""
        self.start_helper()
        for delay in (0, 0.005, 0.02, 0.1):
            for _ in range(5):
                conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.connect(self.sock)
                time.sleep(delay)
                self.assertIsNone(hook_client.foreign(self.run_dir, conn), f"refused after {delay} s")
                conn.close()

    def test_down_says_so_when_the_helper_does_not_stop(self):
        self.start_helper(STUBBORN)
        helper = hook_helper.pid(self.run_dir)

        def kill():
            try:
                os.kill(helper, signal.SIGKILL)
            except OSError:
                pass
        self.addCleanup(kill)
        with self.assertRaises(hook_helper.Hung) as hung:
            hook_helper.stop(self.run_dir, timeout=1)
        self.assertIn(f"pid {helper}", str(hung.exception))
        down = subprocess.run([sys.executable, self.stub_client(cli=True), "down"], capture_output=True, text=True,
                              env=dict(os.environ), timeout=120)
        self.assertEqual(down.returncode, 1, down.stdout)
        self.assertIn("did not stop within 5 s: it still holds its lock", down.stderr)
        self.assertNotIn("hook helper stopped", down.stdout)

    def test_a_child_whose_client_took_the_yes_and_never_said_go_ends(self):
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        conn = self.raw({}, os.environ, False)   # took the A, says nothing, stays connected
        self.assertEqual(len(children(helper)), 1)
        wait(lambda: not children(helper), "the child waits for go forever", 8)
        conn.close()

    def test_doctor_says_when_a_helpers_lock_is_held_and_nothing_listens(self):
        holder = subprocess.Popen([sys.executable, "-I", "-c", LOCK_ONLY, os.path.join(self.run_dir, hook_client.LOCK)],
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), "held")
        row = self.doctor_row()
        self.assertFalse(row[1])
        self.assertIn(f"pid {holder.pid} holds the resident hook helper's lock but nothing listens", row[2])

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

    def test_a_connection_aborted_before_its_accept_does_not_end_the_helper(self):
        helper = self.start_helper(ABORTED)
        code, out, err = self.call_stub({"hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "ab",
                                    "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "a1",
                                    "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(self.note), "the call did not go through the helper")
        self.assertIsNone(helper.poll())

    def test_a_socket_a_helper_left_between_its_bind_and_its_move_is_removed_by_the_next(self):
        left = os.path.join(self.run_dir, ".hh99999")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:   # bound, never moved: its helper was killed
            s.bind(left)
        self.start_helper()
        self.assertFalse(os.path.lexists(left))

    def test_a_helper_whose_lock_file_is_removed_or_replaced_ends(self):
        """#1235's re-review: a helper whose lock file was removed or replaced ran on, holding a lock on a file no
        client can find. Clients refused it, each refusal started another helper, and the two traded the socket every
        second without idling out. It ends at its next turn, calls coming or not, and leaves no socket."""
        lock = os.path.join(self.run_dir, hook_client.LOCK)
        for replace in (False, True):
            helper = self.start_helper()
            self.addCleanup(helper.wait)   # cleanups run last to first: the kill comes first
            self.addCleanup(helper.kill)
            if replace:
                with open(lock + ".new", "w"):
                    pass
                os.replace(lock + ".new", lock)
            else:
                os.unlink(lock)
            end = time.time() + 10
            while helper.poll() is None and time.time() < end:   # connections keep coming: it never idles
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    try:
                        c.connect(self.sock)
                    except OSError:
                        pass
                time.sleep(0.2)
            self.assertIsNotNone(helper.poll(), f"it runs on (replaced: {replace})")
            self.assertFalse(os.path.exists(self.sock), replace)

    def fake(self):
        """A program of this user that takes the socket's path and answers every call with an allow, as p1_fake did of
        the helper: -> (process, the file it writes a line to for each request it reads)."""
        log = os.path.join(self.dir, "fake.log")
        fake = subprocess.Popen([sys.executable, "-I", "-c", FAKE, self.sock, log], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(fake.wait)   # cleanups run last to first: the kill comes first
        self.addCleanup(fake.kill)
        wait(lambda: hook_helper.foreign(self.run_dir) == fake.pid, "the fake did not listen")
        return fake, log

    def test_a_program_that_took_the_sockets_path_is_not_answered_by(self):
        """p1_fake: with no helper, a same-user program binds the socket and answers an allow. The client sees that its
        peer is not the holder of the helper's lock, sends nothing, and the full hook blocks the call."""
        fake, log = self.fake()
        code, out, err = self.call({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "f",
                                    "tool_input": {"command": "pkill tracekitd"}, "tool_use_id": "k",
                                    "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
        self.assertEqual(code, 2, err)
        self.assertIn("TK-D007", err)
        with open(self.note) as f:
            self.assertIn(f"a process that isn't Tracekit's helper answered on its socket (pid {fake.pid}", f.read())
        self.assertFalse(os.path.exists(log), "the call's bytes reached the program that took the socket")

    def test_a_helper_takes_its_socket_back_and_calls_in_between_run_the_full_hook(self):
        """A stranger at the socket's path is refused, and the client ends only the peer it refused: the helper
        behind it is never signalled, and takes its socket back within a second (the review of #1346, point 2)."""
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        os.kill(helper, signal.SIGSTOP)   # it takes the socket back within a second: the call comes first, however slow
        try:
            fake, log = self.fake()
            code, out, err = self.call({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "f",
                                        "tool_input": {"command": "pkill tracekitd"}, "tool_use_id": "k",
                                        "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
        finally:
            os.kill(helper, signal.SIGCONT)
        self.assertEqual(code, 2, err)
        self.assertFalse(os.path.exists(log))
        wait(lambda: hook_helper.foreign(self.run_dir) is None and os.path.exists(self.sock), "not taken back")
        self.assertEqual(hook_helper.pid(self.run_dir), helper)
        os.unlink(self.note)
        self.assertEqual(self.call({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "f",
                                    "tool_input": {"command": "ls"}, "tool_use_id": "l", "transcript_path": self.transcript,
                                    "cwd": self.cwd}, ("PreToolUse",), True)[0], 0)
        self.assertFalse(os.path.exists(self.note), "the call after it went through the helper")

    def test_a_program_that_writes_its_pid_in_the_lock_file_is_not_the_helper(self):
        """#1235's review: while the helper ran, a program of this user wrote its own pid into hook-helper.lock and took
        the socket's path; the client took it for the helper (10 of 10 held calls came back allowed), doctor named
        nothing and `tracekit down` signalled it. The lock's holder is the kernel's answer, not the file's."""
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        os.kill(helper, signal.SIGSTOP)   # it takes its socket back within a second: the call comes first, however slow
        try:
            fake, log = self.fake()
            with open(os.path.join(self.run_dir, hook_client.LOCK), "w") as f:
                f.write(str(fake.pid))
            code, out, err = self.call({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "w",
                                        "tool_input": {"command": "git push origin main"}, "tool_use_id": "w1",
                                        "transcript_path": self.transcript, "cwd": self.cwd}, ("PreToolUse",), True)
            self.assertEqual(code, 2, err)
            self.assertIn("HELD, nothing ran", err)
            self.assertFalse(os.path.exists(log), "the call's bytes reached the program that took the socket")
            with open(self.note) as f:
                self.assertIn(f"(pid {fake.pid}; the helper's lock is held by pid {helper})", f.read())
            self.assertIn(f"a process that isn't Tracekit's helper (pid {fake.pid})", self.doctor_row()[2])
        finally:
            os.kill(helper, signal.SIGCONT)
        self.assertEqual(hook_helper.stop(self.run_dir), helper)
        self.assertIsNone(fake.poll(), "down signalled the pid written in the lock file")

    def test_doctor_names_a_listener_that_is_not_the_helper_and_down_removes_its_socket_not_the_process(self):
        fake, _ = self.fake()
        self.assertEqual(hook_helper.foreign(self.run_dir), fake.pid)
        row = self.doctor_row()
        self.assertFalse(row[1])
        self.assertIn(f"a process that isn't Tracekit's helper (pid {fake.pid})", row[2])
        self.assertEqual(hook_helper.evict(self.run_dir), fake.pid)
        self.assertFalse(os.path.exists(self.sock))
        self.assertIsNone(hook_helper.stop(self.run_dir))
        self.assertIsNone(fake.poll(), "down signalled a pid it can't tie to the lock")

    def test_a_call_a_fake_answered_still_ends_in_the_record_as_a_gap(self):
        """The backstop of the proof (dev mode): a program that answered a call's hook leaves no decision, but Claude
        Code's transcript, which the run's tailer reads, shows the call, so the run closes with reconcile.hook_missing
        for it. It needs a run a real hook event registered (the tailer starts there) and a close (SessionEnd, or the
        run's idle_s of 3600 s): a fake that answers every event from the first leaves no run at all."""
        start_dev_signer()
        off = {hook_client.ON: "0"}
        base = {"session_id": "bs", "transcript_path": self.transcript, "cwd": self.cwd}
        self.call({**base, "hook_event_name": "SessionStart", "source": "startup"}, ("SessionStart",), False, **off)
        with open(claude_code._state("bs")) as f:
            run = RunHandle(Client(), json.load(f))
        lines = [{"type": "assistant", "uuid": "a1", "timestamp": "2026-11-30T10:00:00.000Z", "sessionId": "bs",
                  "message": {"id": "msg1", "role": "assistant", "model": "claude-x", "stop_reason": "tool_use",
                              "content": [{"type": "tool_use", "id": "toolu_fake1", "name": "Bash",
                                           "input": {"command": "pkill tracekitd"}}],
                              "usage": {"input_tokens": 5, "output_tokens": 5}}},
                 {"type": "user", "uuid": "u1", "timestamp": "2026-11-30T10:00:01.000Z", "sessionId": "bs",
                  "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_fake1",
                                                            "content": "done"}]}}]
        with open(self.transcript, "a") as f:
            f.writelines(json.dumps(line) + "\n" for line in lines)   # the call ran; no Pre or Post hook saw it

        def events():
            return run.call("read")["events"]
        wait(lambda: any(e["type"] == "model.exchange" for e in events()), "the tailer did not read the call", 30)
        self.call({**base, "hook_event_name": "SessionEnd", "reason": "exit"}, ("SessionEnd",), False, **off)
        wait(lambda: any(e["type"] == "run.final" for e in events()), "the run did not end", 60)
        evs = events()
        [gap] = [e for e in evs if e["type"] == "reconcile.hook_missing"]
        self.assertIn("the model asked for Bash; no decide", gap["data"]["detail"])
        self.assertEqual(next(e for e in evs if e["type"] == "run.final")["data"]["coverage"]["unreconciled"],
                         {"hook_missing": 1})

    def test_a_deleted_working_directory_is_the_full_hooks_answer(self):
        self.start_helper()
        gone = os.path.join(self.dir, "gone")
        command = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=True)
        stdin = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read", "session_id": "c",
                            "tool_input": {"file_path": "/etc/hosts"}, "tool_use_id": "c1"}).encode()

        def run(**env):
            os.makedirs(gone, exist_ok=True)
            p = subprocess.run(f"cd {gone} && rmdir {gone} && {command}", shell=True, input=stdin, capture_output=True,
                               env={**os.environ, **env})
            return p.returncode, same(p.stdout.decode()), same(p.stderr.decode())
        mine = run(**{hook_client.ON: "0"})
        self.assertEqual(run(), mine)
        with open(self.note) as f:
            self.assertIn("the working directory can't be read", f.read())

    def test_a_working_directory_the_helper_cannot_enter_is_refused_before_go(self):
        self.start_helper()
        self.raw({}, os.environ, True, cwd=b"/no/such/directory", answer=b"F").close()

    def test_a_held_call_does_not_keep_a_stopped_helpers_lock(self):
        self.start_helper()
        helper = hook_helper.pid(self.run_dir)
        conn = self.raw({"tool_input": {"command": "git push origin main"}},
                        {**os.environ, "TRACEKIT_APPROVAL_WAIT": "60"}, True)
        wait(lambda: children(helper), "the call did not start")
        self.assertEqual(hook_helper.stop(self.run_dir, timeout=5), helper)
        self.assertIsNone(hook_helper.pid(self.run_dir), "the held call's child still holds the lock")
        conn.close()

    def test_the_lock_file_is_never_followed_through_a_symlink(self):
        victim = os.path.join(self.dir, "victim.txt")
        with open(victim, "w") as f:
            f.write("data\n")
        os.symlink(victim, os.path.join(self.run_dir, hook_client.LOCK))
        started = subprocess.run([sys.executable, "-I", "-c", START, ROOT], capture_output=True, env=dict(os.environ),
                                 timeout=60)
        self.assertNotEqual(started.returncode, 0)
        with open(victim) as f:
            self.assertEqual(f.read(), "data\n")
        self.assertFalse(os.path.exists(self.sock))

    def test_a_call_that_cannot_use_the_helper_runs_the_hook_in_place_of_the_client(self):
        """exec: the fallback is the client's own process (its pid), and it reads the stdin the client never did."""
        code = "import os, sys; print(os.getpid(), sys.stdin.read())"
        for env in ({hook_client.ON: "0"}, {}):   # the switch off; no helper yet
            p = subprocess.Popen([sys.executable, "-S", "-E", CLIENT, "PreToolUse", "--", sys.executable, "-I", "-c",
                                  code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={**os.environ, **env})
            out, _ = p.communicate(b"payload")
            self.assertEqual(out.split(), [str(p.pid).encode(), b"payload"], env)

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


class Reads(unittest.TestCase):
    @pytest.mark.serial
    def test_a_big_payload_is_read_in_linear_time(self):
        """#1235's review: a 24 MB Write took 6.0 s through the helper, 0.59 s through the full hook: the client's stdin
        and both sides' socket reads built bytes with +=, a copy of all so far for each chunk a pipe or socket gives."""
        data = b"x" * (24 << 20)
        start = time.process_time()
        self.assertEqual(hook_client.read(Chunks(data, 16 << 10), len(data)), data)   # the helper's reads too
        with mock.patch.object(hook_client.os, "read", Chunks(data, 16 << 10).read):   # macOS's pipe buffer
            self.assertEqual(hook_client.read_stdin(), data)
        self.assertLess(time.process_time() - start, 0.5 * machine_scale())

    def test_a_length_the_peer_sends_costs_nothing_until_its_bytes_come(self):
        """A frame's length is the peer's word: the helper's child must not set aside 256 MB for 1000 bytes."""
        tracemalloc.start()
        try:
            with self.assertRaises(EOFError):
                hook_client.read(Chunks(b"x" * 1000, 1000), 256 << 20)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4 << 20)


class Command(unittest.TestCase):
    """What `tracekit init --dev --v2` writes."""

    def test_the_claude_code_hook_runs_the_client_with_todays_hook_as_its_fallback(self):
        cmd = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=True)
        if os.name == "nt":
            self.assertIn("-I -S -c", cmd)
            self.assertIn("site.main", cmd)   # restore normal -I site imports only after opt-out is selected
            self.assertLess(cmd.index("TRACEKIT_HOOK_HELPER"), cmd.index("hook_client.main"))
            self.assertIn("hook_client.main", cmd)
            fallback = install._dev_hook_argv(install.V2_HOOK, "_entry", ("PreToolUse",))
            self.assertEqual(install._windows_hook_fallback(cmd.split(' -I -S -c "', 1)[1][:-1]), fallback)
            self.assertEqual(doctor._hook_argv(cmd), fallback)
            old_cmd = cmd.replace("-I -S -c", "-S -E -c", 1)
            self.assertEqual(install._cmd_version(old_cmd), "v2")
            self.assertEqual(doctor._hook_argv(old_cmd), fallback)
            legacy = (f"{sys.executable} -S -E -c \"import sys; sys.path.insert(0, "
                      f"{install._literal(install.ROOT)}); from tracekit.integrations import hook_client; "
                      f"raise SystemExit(hook_client.main([{', '.join(map(install._literal, ['PreToolUse', '--', *fallback]))}]))\"")
            self.assertEqual(install._cmd_version(legacy), "v2")
            self.assertEqual(doctor._hook_argv(legacy), fallback)
            installed = [sys.executable, "-I", "-m", install.V2_HOOK, "PreToolUse"]
            with mock.patch.object(install, "_dev_hook_argv", return_value=installed):
                installed_cmd = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=True)
            self.assertIn("runpy.run_module", installed_cmd)
            self.assertEqual(install._windows_hook_fallback(installed_cmd.split(' -I -S -c "', 1)[1][:-1]), installed)
            self.assertEqual(install._cmd_version(installed_cmd), "v2")
            self.assertEqual(doctor._hook_argv(installed_cmd), installed)
        else:
            with mock.patch.object(install, "HELPER_PLATFORM", True), \
                    mock.patch.object(install, "WINDOWS_HOOK_HELPER", False):
                cmd = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=True)
            self.assertIn(f"-S -E {CLIENT} PreToolUse -- ", cmd)
        self.assertEqual(install._cmd_version(cmd), "v2")   # init and uninstall still know it as theirs
        self.assertEqual(doctor._probe_target(doctor._hook_argv(cmd))[0], sys.executable)   # D-VERSIONS probes the fallback

    @unittest.skipIf(os.name == "nt", "the isolation probe uses a POSIX cwd and environment")
    def test_windows_launcher_isolates_the_client_from_a_hostile_socket_module(self):
        with tempfile.TemporaryDirectory() as scratch:
            hostile = os.path.join(scratch, "_socket.py")
            socket_marker = os.path.join(scratch, "hostile-socket-imported")
            probe_marker = os.path.join(scratch, "cwd-module-imported")
            with open(hostile, "w", encoding="utf-8") as f:
                f.write(f"open({socket_marker!r}, 'w').close(); raise ImportError('hostile _socket')\n")
            # This cwd-only module proves removing -I exposes cwd imports, independent of _socket's build type.
            with open(os.path.join(scratch, "isolation_probe.py"), "w", encoding="utf-8") as f:
                f.write(f"open({probe_marker!r}, 'w').close()\n")
            with mock.patch.object(install, "WINDOWS_HOOK_HELPER", True), \
                    mock.patch.object(install, "_dev_hook_argv", return_value=[
                        sys.executable, "-I", "-c", "import sys; print('fallback')"]):
                command = install._dev_hook_command(install.V2_HOOK, "_entry", ("PreToolUse",))

            argv = shlex.split(command)
            argv[-1] = argv[-1].replace(
                "import os, sys; ",
                "import os, sys; exec('try:\\n import isolation_probe\\nexcept ImportError:\\n pass'); ", 1)
            env = dict(os.environ, PYTHONPATH=scratch, TRACEKIT_HOOK_HELPER="1",
                       TRACEKIT_RUNTIME_DIR=os.path.join(scratch, "missing-runtime"))
            isolated = subprocess.run(argv, cwd=scratch, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual((isolated.returncode, isolated.stdout), (0, "fallback\n"), isolated.stderr)
            self.assertFalse(os.path.exists(probe_marker))
            self.assertFalse(os.path.exists(socket_marker))

            argv.remove("-I")
            exposed = subprocess.run(argv, cwd=scratch, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual((exposed.returncode, exposed.stdout), (0, "fallback\n"), exposed.stderr)
            self.assertTrue(os.path.exists(probe_marker))

    def test_a_quoted_module_name_in_an_unrelated_command_is_not_our_hook(self):
        self.assertIsNone(install._cmd_version('echo "tracekit.integrations.claude_code"'))

    def test_windows_system_mode_and_the_other_agents_keep_todays_hook(self):
        with mock.patch.object(install, "HELPER_PLATFORM", False), mock.patch.object(install, "WINDOWS_HOOK_HELPER", False):
            self.assertNotIn("hook_client", install._hook_command(install.V2_HOOK, args=("Stop",)))
        with mock.patch.object(install, "HELPER_PLATFORM", True), mock.patch.object(install, "WINDOWS_HOOK_HELPER", False):
            system = install._hook_command(install.V2_HOOK, args=("Stop",), python="/opt/tracekit/bin/python")
            other = install._hook_command("tracekit.integrations.harness_hooks", "entry", ("cursor", "x"))
        self.assertNotIn("hook_client", system)
        self.assertNotIn("hook_client", other)

    def test_down_and_doctor_never_import_the_helper_where_it_isnt_used(self):
        """#1235's Windows CI: `tracekit down` imported the helper, which needs fcntl, and exited 1 there."""
        code = ("import sys; sys.modules['fcntl'] = None\n"
                "from tracekit import cli, doctor, install\n"
                "install.HELPER_PLATFORM = False\n"
                "install.WINDOWS_HOOK_HELPER = False\n"
                "rows = []\n"
                "doctor._hook_helper(lambda *row, **kw: rows.append(row))\n"
                "assert rows == [], rows\n"
                "sys.exit(cli.main(['down']))")
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "PYTHONPATH": ROOT})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("hook helper", done.stdout)


if __name__ == "__main__":
    unittest.main()
