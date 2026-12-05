"""Portable client-boundary tests for the Windows named-pipe handoff."""
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from factories import machine_scale
from tracekit.integrations import hook_client, hook_windows_protocol


class WindowsClient(unittest.TestCase):
    fallback_argv = ["python", "-I", "-c", "import sys; sys.exit(17)"]

    def test_connection_failures_start_helper_and_fallback_once_with_original_bytes(self):
        for reason, winerror, should_start in (("missing", 2, True), ("busy", 231, False),
                                               ("pid mismatch", None, False), ("SID mismatch", None, False),
                                               ("server exited", None, False)):
            with self.subTest(reason=reason):
                error = OSError(reason)
                if winerror is not None:
                    error.winerror = winerror
                failed_pipe = types.SimpleNamespace(
                    verified_connection=mock.Mock(side_effect=error), ERROR_FILE_NOT_FOUND=2)
                integrations = sys.modules["tracekit.integrations"]
                msvcrt = types.SimpleNamespace(setmode=mock.Mock())
                with mock.patch.dict(os.environ, {hook_client.ON: "1"}), \
                        mock.patch.object(hook_client, "runtime_dir", return_value="C:/runtime"), \
                        mock.patch.object(hook_client, "read_stdin", return_value=b"\x00\xff\r\n"), \
                        mock.patch.object(hook_client, "start_helper") as start, \
                        mock.patch.object(hook_client, "note") as note, \
                        mock.patch.object(hook_client, "_windows_fallback", return_value=17) as fallback, \
                        mock.patch.dict(sys.modules, {"msvcrt": msvcrt}), \
                        mock.patch.object(integrations, "hook_windows_pipe", failed_pipe, create=True):
                    result = hook_client._windows_main(["PreToolUse", "--", *self.fallback_argv])

                self.assertEqual(result, 17)
                failed_pipe.verified_connection.assert_called_once_with("C:/runtime")
                if should_start:
                    start.assert_called_once_with("C:/runtime")
                else:
                    start.assert_not_called()
                note.assert_called_once()
                fallback.assert_called_once_with(b"\x00\xff\r\n", self.fallback_argv)

    def test_stdin_is_saved_before_runtime_lookup_failure(self):
        order = []
        runtime_error = PermissionError()
        with mock.patch.dict(os.environ, {hook_client.ON: "1"}), \
                mock.patch.dict(sys.modules, {"msvcrt": types.SimpleNamespace(setmode=lambda *_: None)}), \
                mock.patch.object(hook_client, "read_stdin", side_effect=lambda: order.append("stdin") or b"payload"), \
                mock.patch.object(hook_client, "runtime_dir", side_effect=lambda: order.append("runtime") or (_ for _ in ()).throw(runtime_error)), \
                mock.patch.object(hook_client, "write"), \
                mock.patch.object(hook_client, "_windows_fallback", return_value=17) as fallback:
            result = hook_client._windows_main(["PreToolUse", "--", *self.fallback_argv])

        self.assertEqual(result, 17)
        self.assertEqual(order, ["stdin", "runtime"])
        fallback.assert_called_once_with(b"payload", self.fallback_argv)

    def test_lost_pretooluse_reply_returns_blocked_status(self):
        integrations = sys.modules["tracekit.integrations"]
        for event, expected in (("PreToolUse", 2), ("PostToolUse", 1)):
            with self.subTest(event=event):
                with mock.patch.dict(os.environ, {hook_client.ON: "1"}), \
                        mock.patch.dict(sys.modules, {"msvcrt": types.SimpleNamespace(setmode=lambda *_: None)}), \
                        mock.patch.object(hook_client, "read_stdin", return_value=b"payload"), \
                        mock.patch.object(hook_client, "runtime_dir", return_value="C:/runtime"), \
                        mock.patch.object(integrations, "hook_windows_pipe", types.SimpleNamespace(), create=True), \
                        mock.patch.object(hook_windows_protocol, "dispatch", side_effect=lambda *callbacks: callbacks[6]()):
                    result = hook_client._windows_main([event, "--", *self.fallback_argv])
                self.assertEqual(result, expected)

    def test_lost_pretooluse_reply_stays_blocked_when_stderr_is_closed(self):
        integrations = sys.modules["tracekit.integrations"]
        with mock.patch.dict(os.environ, {hook_client.ON: "1"}), \
                mock.patch.dict(sys.modules, {"msvcrt": types.SimpleNamespace(setmode=lambda *_: None)}), \
                mock.patch.object(hook_client, "read_stdin", return_value=b"payload"), \
                mock.patch.object(hook_client, "runtime_dir", return_value="C:/runtime"), \
                mock.patch.object(integrations, "hook_windows_pipe", types.SimpleNamespace(), create=True), \
                mock.patch.object(hook_client, "write", side_effect=ValueError("closed stderr")), \
                mock.patch.object(hook_windows_protocol, "dispatch", side_effect=lambda *callbacks: callbacks[6]()):
            result = hook_client._windows_main(["PreToolUse", "--", *self.fallback_argv])

        self.assertEqual(result, 2)

    def test_fallback_import_error_returns_failure(self):
        with mock.patch.dict(sys.modules, {"subprocess": None}), \
                mock.patch.object(hook_client, "write") as write:
            result = hook_client._windows_fallback(None, self.fallback_argv)

        self.assertEqual(result, 1)
        write.assert_called_once()

    def test_opt_out_runs_real_fallback_with_binary_stdin(self):
        script = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                              "tracekit", "integrations", "hook_client.py")
        command = [sys.executable, "-I", "-c",
                   "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
        result = subprocess.run([sys.executable, "-S", "-E", script, "PreToolUse", "--", *command],
                                input=b"\x00\xff\r\n", capture_output=True, check=False,
                                env=dict(os.environ, **{hook_client.ON: "0"}), timeout=15 * machine_scale())
        self.assertEqual((result.returncode, result.stdout), (0, b"\x00\xff\r\n"), result.stderr)

    @unittest.skipUnless(os.name == "nt", "Windows runtime path")
    def test_runtime_directory_resolves_without_importing_site_packages(self):
        script = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                              "tracekit", "integrations", "hook_client.py")
        with tempfile.TemporaryDirectory() as scratch:
            code = "import runpy,sys; print(runpy.run_path(sys.argv[1])['runtime_dir']())"
            result = subprocess.run([sys.executable, "-S", "-E", "-c", code, script], capture_output=True,
                                    text=True, check=False,
                                    env=dict(os.environ, TRACEKIT_RUNTIME_DIR=scratch), timeout=15 * machine_scale())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.path.realpath(result.stdout.strip()), os.path.realpath(scratch))

    def test_opt_out_runs_original_command_without_start_or_note(self):
        with mock.patch.dict(os.environ, {hook_client.ON: "0"}), \
                mock.patch.dict(sys.modules, {"msvcrt": types.SimpleNamespace(setmode=lambda *_: None)}), \
                mock.patch.object(hook_client, "runtime_dir") as runtime, \
                mock.patch.object(hook_client, "start_helper") as start, \
                mock.patch.object(hook_client, "note") as note, \
                mock.patch.object(hook_client, "_windows_fallback", return_value=17) as fallback:
            result = hook_client._windows_main(["PreToolUse", "--", *self.fallback_argv])

        self.assertEqual(result, 17)
        runtime.assert_not_called()
        start.assert_not_called()
        note.assert_not_called()
        fallback.assert_called_once_with(None, self.fallback_argv)


if __name__ == "__main__":
    unittest.main()
