"""Native Windows coverage through the command written by init."""
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import pytest

from factories import machine_scale, start_dev_signer
from tracekit import install
from tracekit.integrations import hook_client
from tracekit.integrations import hook_windows_protocol as protocol
from tracekit.sdk import autospawn
from test_hook_helper import same

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")


if sys.platform == "win32":
    from tracekit.integrations import hook_windows_pipe as pipe


@pytest.mark.serial
@unittest.skipUnless(sys.platform == "win32", "requires native Win32 named pipes")
class WindowsHelper(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="tk1234-")
        self.addCleanup(self.clean_scratch, scratch)
        self.base = Path(scratch.name)
        self.cwd = self.base / "demo & caf\u00e9"
        self.cwd.mkdir()
        self.transcript = self.base / "demo.jsonl"
        self.transcript.touch()
        self.run_dir = self.base / "run"
        self.note = self.run_dir / hook_client.FALLBACK_NOTE
        env = mock.patch.dict(os.environ, {
            "LOCALAPPDATA": str(self.base), "USERPROFILE": str(self.base), "HOME": str(self.base),
            "CLAUDE_CONFIG_DIR": str(self.base / "claude"), "TRACEKIT_RUNTIME_DIR": str(self.run_dir),
            "TRACEKIT_NOTIFY": "0", "TRACEKIT_VIEW_LINKS": "0", "PYTHONPATH": str(ROOT),
        })
        env.start()
        self.addCleanup(env.stop)
        for name in ("TRACEKIT_SIGNER", "TRACEKIT_FAIL_CLOSED", "TRACEKIT_POLICY", hook_client.ON):
            os.environ.pop(name, None)
        self.timeout = 30 * machine_scale()
        self.addCleanup(autospawn.down)
        self.addCleanup(self.stop)
        init = self.cli("init", "--dev", "--v2", "--no-witness")
        self.assertEqual(init.returncode, 0, init.stderr)
        path = self.base / "claude" / "settings.json"
        hooks = json.loads(path.read_text(encoding="utf-8"))["hooks"]
        self.commands = {event: hooks[event][0]["hooks"][0]["command"] for event in EVENTS}
        for command in self.commands.values():
            self.assertIn("hook_client", command)

    def clean_scratch(self, scratch):
        end = time.monotonic() + self.timeout
        while True:
            try:
                scratch.cleanup()
                return
            except PermissionError:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.05)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "tracekit", *args], cwd=self.cwd, capture_output=True,
                              timeout=self.timeout)

    def start(self):
        # The initial enabled invocation falls back and starts the broker for later calls.
        raw = b"invalid json"
        want = self.run_hook("PreToolUse", raw, **{hook_client.ON: "0"})
        self.assertEqual(self.run_hook("PreToolUse", raw), want)
        end = time.monotonic() + self.timeout
        while True:
            self.note.unlink(missing_ok=True)
            result = self.run_hook("PreToolUse", raw)
            if not self.note.exists() and pipe.lock_exists(self.run_dir):
                self.assertEqual(result, want)
                break
            self.assertLess(time.monotonic(), end, "helper did not start serving")
            time.sleep(0.05)

    def stop(self):
        if self.run_dir.exists():
            pipe.stop(self.run_dir, self.timeout)

    def run_hook(self, event, raw, **extra):
        cmd = self.commands[event]
        proc = subprocess.run(f'cmd.exe /d /s /c "{cmd}"', input=raw, capture_output=True,
                              cwd=self.cwd, env={**os.environ, **extra}, timeout=self.timeout)
        return proc.returncode, proc.stdout, proc.stderr

    def both(self, event, payload, *, normalize_dynamic=False, **extra):
        def raw(session):
            return json.dumps({**payload, "session_id": session, "transcript_path": str(self.transcript),
                               "cwd": str(self.cwd)}).encode()
        full = self.run_hook(event, raw("direct"), **extra, **{hook_client.ON: "0"})
        warm = self.run_hook(event, raw("warmed"), **extra)
        self.assertFalse(self.note.exists(), self.note.read_text() if self.note.exists() else "")
        if normalize_dynamic:
            normalize = lambda result: (result[0], same(result[1].decode()), same(result[2].decode()))
            self.assertEqual(normalize(warm), normalize(full))
        else:
            self.assertEqual(warm, full)
        return full

    def test_installed_hook_has_exact_pre_post_and_invalid_stdin_parity(self):
        start_dev_signer()
        self.start()
        self.assertEqual(self.both("SessionStart", {"source": "startup"})[0], 0)
        demo_file = self.cwd / "demo.txt"
        demo_file.write_text("demo\n", encoding="utf-8")
        for index, (tool, tool_input) in enumerate([
            ("Read", {"file_path": str(demo_file)}),
            ("Bash", {"command": "ls"}),
            ("Bash", {"command": "ls"}),
        ]):
            payload = {"tool_name": tool, "tool_input": tool_input, "tool_use_id": f"tool-{index}"}
            self.assertEqual(self.both("PreToolUse", payload, TZ="UTC0")[0], 0)
            self.assertEqual(self.both("PostToolUse", {**payload, "tool_response": {"stdout": "demo\n"}})[0], 0)
        blocked = {"tool_name": "Bash", "tool_input": {"command": "pkill tracekitd"}, "tool_use_id": "deny"}
        code, _, stderr = self.both("PreToolUse", blocked)
        self.assertEqual(code, 2)
        self.assertIn(b"BLOCKED", stderr)
        for raw in (b"", b"not json", b"[1, 2]", b'{"tool_name": "B\xff"}', b"x" * (2 << 20)):
            with self.subTest(size=len(raw)):
                self.assertEqual(self.run_hook("PreToolUse", raw),
                                 self.run_hook("PreToolUse", raw, **{hook_client.ON: "0"}))
                self.assertFalse(self.note.exists())

    def test_startup_marker_failure_runs_original_hook_once(self):
        self.run_dir.mkdir(exist_ok=True)
        marker = self.run_dir / hook_client.STARTED
        marker.mkdir()
        os.utime(marker, (time.time() - 3600,) * 2)
        raw = b"invalid\r\njson\xff"
        expected = self.run_hook("PreToolUse", raw, **{hook_client.ON: "0"})
        self.assertEqual(self.run_hook("PreToolUse", raw), expected)
        self.assertTrue(self.note.exists())
        self.assertFalse(pipe.lock_exists(self.run_dir))

    def test_recorded_harness_payloads_have_byte_parity(self):
        start_dev_signer()
        self.start()
        self.commands["recorded"] = install._hook_command(install.V2_HOOK)
        cases = []
        for path in sorted((ROOT / "tests" / "data" / "harness").glob("*.json")):
            records = json.loads(path.read_text(encoding="utf-8"))
            payloads = [record["payload"] for record in records
                        if isinstance(record, dict) and isinstance(record.get("payload"), dict)]
            cases.extend((path.name, payload) for payload in payloads[:3])
        self.assertGreater(len(cases), 40)
        for name, payload in cases:
            with self.subTest(name=name):
                self.both("recorded", payload, normalize_dynamic=True)

    def test_slow_stdin_is_read_before_connecting(self):
        self.start()
        cmd = self.commands["PreToolUse"]
        with subprocess.Popen(f'cmd.exe /d /s /c "{cmd}"', cwd=self.cwd, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as slow:
            time.sleep(2 * hook_client.ACK_S * machine_scale())
            out, err = slow.communicate(b"invalid json", timeout=self.timeout)
        self.assertEqual((slow.returncode, out, err),
                         self.run_hook("PreToolUse", b"invalid json", **{hook_client.ON: "0"}))
        self.assertFalse(self.note.exists())

    def verified_connection(self):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                return pipe.verified_connection(self.run_dir)[0]
            except OSError as exc:
                if exc.winerror != pipe.ERROR_PIPE_BUSY or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
    def send_header(self, conn, stamp):
        env = "\0".join(f"{k}={v}" for k, v in os.environ.items()).encode("utf-8", "surrogatepass")
        header = (b"PreToolUse", str(self.cwd).encode("utf-8"), env, b"0", stamp, b"utf-8")
        conn.settimeout(self.timeout)
        conn.sendall(hook_client.MAGIC + b"".join(map(hook_client.blob, header)))

    def test_stale_helper_releases_the_lifetime_lock_and_allows_restart(self):
        self.start()
        with self.verified_connection() as conn:
            self.send_header(conn, b"other version")
            self.assertEqual(protocol.read_exact(conn, 1), b"S")
        deadline = time.monotonic() + self.timeout
        while pipe.lock_exists(self.run_dir):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertFalse((self.run_dir / hook_client.STARTED).exists())
        self.start()

    def test_partial_handoff_has_no_reply_and_down_cancels_pending_read(self):
        self.start()
        with self.verified_connection() as conn:
            self.send_header(conn, hook_client.stamp())
            self.assertEqual(protocol.read_exact(conn, 1), b"A")
            conn.sendall(b"G" + (100).to_bytes(4, "big") + b"invalid")
            conn.settimeout(0.05 * machine_scale())
            with self.assertRaises(TimeoutError):
                conn.recv(1)
            self.assertEqual(self.cli("down").returncode, 0)
            self.assertFalse(pipe.lock_exists(self.run_dir))

    def test_down_during_held_call_returns_blocked_without_running_fallback(self):
        start_dev_signer()
        self.start()
        ran = self.base / "fallback-ran"
        cmd = [sys.executable, "-S", "-E", str(Path(hook_client.__file__)), "PreToolUse", "--",
               sys.executable, "-I", "-c", "from pathlib import Path; import sys; Path(sys.argv[1]).touch()", str(ran)]
        payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "held",
                              "tool_input": {"command": "git push origin main"}, "tool_use_id": "hold",
                              "transcript_path": str(self.transcript), "cwd": str(self.cwd)}).encode()
        with subprocess.Popen(cmd, cwd=self.cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={**os.environ, "TRACEKIT_APPROVAL_WAIT": "120"}) as held:
            held.stdin.write(payload)
            held.stdin.close()
            lines = queue.Queue()
            def read_stderr():
                for line in held.stderr:
                    lines.put(line)
                lines.put(b"")

            reader = threading.Thread(target=read_stderr, daemon=True)
            reader.start()
            try:
                deadline = time.monotonic() + self.timeout
                seen = bytearray()
                while True:
                    line = lines.get(timeout=max(0, deadline - time.monotonic()))
                    note = self.note.read_text() if self.note.exists() else ""
                    self.assertTrue(line, (bytes(seen), note, ran.exists()))
                    seen.extend(line)
                    if b"waiting for approval" in line:
                        break
                approval_id = line.decode("utf-8", "replace").split()[4]
                with subprocess.Popen([sys.executable, "-m", "tracekit", "down"], cwd=self.cwd,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as down:
                    try:
                        time.sleep(0.1 * machine_scale())
                        rejected = self.cli("approvals", "reject", approval_id)
                        self.assertEqual(rejected.returncode, 0, rejected.stderr)
                        _, down_err = down.communicate(timeout=self.timeout)
                        self.assertEqual(down.returncode, 0, down_err)
                        self.assertEqual(held.wait(self.timeout), 2)
                        while True:
                            line = lines.get(timeout=self.timeout)
                            if not line:
                                break
                            seen.extend(line)
                        self.assertIn(b"NOT APPROVED, nothing ran", seen)
                    finally:
                        if down.poll() is None:
                            down.kill()
                            down.communicate(timeout=self.timeout)
                self.assertFalse(ran.exists())
                self.assertFalse(self.note.exists())
                self.assertFalse(pipe.lock_exists(self.run_dir))
            finally:
                if held.poll() is None:
                    held.kill()
                    held.wait(self.timeout)
                reader.join(self.timeout)

    def test_down_releases_verified_helper_and_signer(self):
        start_dev_signer()
        self.start()
        state, pid, _ = pipe.probe(self.run_dir)
        self.assertEqual(state, "verified")
        self.assertIsNotNone(pid)
        down = self.cli("down")
        self.assertEqual(down.returncode, 0, down.stderr)
        self.assertEqual(pipe.probe(self.run_dir)[0], "absent")
