"""Windows named-pipe helper integration with doctor and `tracekit down`."""
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock


@unittest.skipUnless(os.name == "nt", "Windows named-pipe helper")
class WindowsHelperCommands(unittest.TestCase):
    def setUp(self):
        from tracekit.integrations import hook_windows_pipe
        self.pipe = hook_windows_pipe
        self.runtime = tempfile.mkdtemp(prefix="tracekit-helper-cli-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.runtime, ignore_errors=True))

    def doctor_row(self, state, pid=None, reason=""):
        from tracekit import doctor
        rows = []
        with mock.patch("tracekit.sdk.autospawn.runtime_dir", return_value=self.runtime), \
             mock.patch.object(self.pipe, "probe", return_value=(state, pid, reason)), \
             mock.patch.dict(os.environ, {"TRACEKIT_HOOK_HELPER": "1"}):
            doctor._hook_helper(lambda *row, **kw: rows.append((row, kw)))
        return rows[0]

    def test_doctor_reports_verified_pipe_and_unverified_listener(self):
        row, _ = self.doctor_row("verified", 123)
        self.assertTrue(row[1])
        self.assertIn("verified Windows named pipes", row[2])
        row, kw = self.doctor_row("unverified", 456, "request PID differs from lock PID")
        self.assertFalse(row[1])
        self.assertEqual(kw["bad"], "fail")
        self.assertIn("will not signal or remove an unverified endpoint", row[3])

    def run_down(self, stop):
        from tracekit import cli
        out, err = io.StringIO(), io.StringIO()
        stop_mock = mock.patch.object(self.pipe, "stop", side_effect=stop) if isinstance(stop, BaseException) else \
            mock.patch.object(self.pipe, "stop", return_value=stop)
        with mock.patch("tracekit.sdk.autospawn.runtime_dir", return_value=self.runtime), \
             mock.patch("tracekit.sdk.autospawn.down", return_value=None) as down, \
             stop_mock, \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["down"])
        return code, out.getvalue(), err.getvalue(), down

    def test_down_stops_only_verified_helper_and_continues_signer_shutdown(self):
        code, out, err, down = self.run_down(123)
        self.assertEqual(code, 0, err)
        self.assertIn("hook helper stopped (pid 123)", out)
        down.assert_called_once_with()

    def test_down_reports_unverified_and_leaves_signer_shutdown_operational(self):
        error = self.pipe.UnverifiedListener("unverified listener (pid 456)")
        code, out, err, down = self.run_down(error)
        self.assertEqual(code, 1)
        self.assertIn("no unverified process was signalled", err)
        self.assertIn("no dev signer running", out)
        down.assert_called_once_with()

    def test_down_timeout_says_an_accepted_hook_may_still_be_finishing(self):
        error = self.pipe.Hung("the hook helper (pid 123) still holds its lock after 5 s")
        code, _, err, down = self.run_down(error)
        self.assertEqual(code, 1)
        self.assertIn("an accepted hook call may still be finishing", err)
        self.assertIn("signer shutdown continues", err)
        down.assert_called_once_with()
