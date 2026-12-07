"""Native Windows regression tests for the #1234 pipe primitives."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

import pytest

import ctypes as C
import subprocess
import threading
import time
from unittest import mock

from factories import machine_scale


if sys.platform == "win32":
    from tracekit.integrations import hook_windows_pipe as pipe


@pytest.mark.serial
@unittest.skipUnless(sys.platform == "win32", "requires native Win32 named pipes")
class NativePipe(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.d = scratch.name
        self.timeout = 5 * machine_scale()

    def pair(self):
        lock, request = pipe.create_listener_pair(self.d)
        self.addCleanup(lock.close)
        self.addCleanup(request.close)
        return lock, request

    def test_pair_is_same_process_and_data_round_trips(self):
        lock, request = self.pair()
        with pipe.verified_connection(self.d)[0] as client:
            request.accept(self.timeout)
            self.assertEqual(pipe.pid(client), os.getpid())
            client.settimeout(self.timeout)
            request.settimeout(self.timeout)
            client.sendall(b"abc\0\xff")
            self.assertEqual(request.recv(5), b"abc\0\xff")
            request.sendall(b"A")
            self.assertEqual(client.recv(1), b"A")
        # Lifetime lock is still held after the verification handle closes.
        with self.assertRaises(OSError):
            pipe.create_listener_pair(self.d)
        lock.disconnect()
        request.disconnect()
        for server in (lock, request):
            thread = threading.Thread(target=server.accept, args=(self.timeout,))
            thread.start()
            self.addCleanup(thread.join)
        end = time.monotonic() + self.timeout
        while True:
            try:
                client = pipe.verified_connection(self.d)[0]
                break
            except OSError as exc:
                if exc.winerror != pipe.ERROR_PIPE_BUSY or time.monotonic() >= end:
                    raise
                time.sleep(0.01)
        with client:
            self.assertEqual(pipe.pid(client), os.getpid())

    def test_flush_waits_for_client_to_read_written_status(self):
        _, request = self.pair()
        with pipe.verified_connection(self.d)[0] as client:
            request.accept(self.timeout)
            request.write_frame(b"x\x00\x00\x00\x011", self.timeout)
            flushed = threading.Event()
            thread = threading.Thread(target=lambda: (request.flush(), flushed.set()))
            thread.start()
            try:
                time.sleep(0.05)
                self.assertFalse(flushed.is_set(), "flush returned before the client read the status")
                self.assertEqual(client.recv(8), b"x\x00\x00\x00\x011")
                self.assertTrue(flushed.wait(self.timeout))
            finally:
                thread.join(self.timeout)
            self.assertFalse(thread.is_alive())

    def test_descriptor_is_protected_and_only_token_user(self):
        sid = pipe.current_sid()
        lock, request = self.pair()
        get_security = pipe.api(pipe.A, "GetSecurityInfo", pipe.W.DWORD, pipe.W.HANDLE,
                                pipe.W.DWORD, pipe.W.DWORD, pipe.PVOID, pipe.PVOID,
                                C.POINTER(pipe.PVOID), pipe.PVOID, C.POINTER(pipe.PVOID))
        get_control = pipe.api(pipe.A, "GetSecurityDescriptorControl", pipe.W.BOOL, pipe.PVOID,
                               C.POINTER(pipe.W.WORD), pipe.PDWORD)
        get_ace = pipe.api(pipe.A, "GetAce", pipe.W.BOOL, pipe.PVOID, pipe.W.DWORD, C.POINTER(pipe.PVOID))
        inherit = pipe.api(pipe.K, "GetHandleInformation", pipe.W.BOOL, pipe.W.HANDLE, pipe.PDWORD)
        for server in (lock, request):
            acl, sd = pipe.PVOID(), pipe.PVOID()
            self.assertEqual(get_security(server.handle, 6, 4, None, None, C.byref(acl), None, C.byref(sd)), 0)
            self.addCleanup(pipe.local_free, sd)
            control, revision = pipe.W.WORD(), pipe.W.DWORD()
            pipe.checked(get_control(sd, C.byref(control), C.byref(revision)))
            self.assertTrue(control.value & 0x1000)  # SE_DACL_PROTECTED
            self.assertTrue(acl.value)
            header = C.string_at(acl, 8)
            self.assertEqual(int.from_bytes(header[4:6], "little"), 1)  # AceCount
            ace = pipe.PVOID()
            pipe.checked(get_ace(acl, 0, C.byref(ace)))
            self.assertEqual(C.string_at(ace, 2), b"\0\0")  # ACCESS_ALLOWED_ACE, no flags
            actual = pipe.PVOID()
            pipe.checked(pipe.sid_string(ace.value + 8, C.byref(actual)))  # ACCESS_ALLOWED_ACE.SidStart
            self.addCleanup(pipe.local_free, actual)
            self.assertEqual(C.wstring_at(actual), sid)
            flags = pipe.W.DWORD()
            pipe.checked(inherit(server.handle, C.byref(flags)))
            self.assertFalse(flags.value & 1)  # HANDLE_FLAG_INHERIT

    def test_a_different_token_user_sid_is_denied_on_a_real_pipe(self):
        foreign = "S-1-5-18"  # LocalSystem
        if pipe.current_sid() == foreign:
            self.skipTest("test already runs as LocalSystem")
        lock_name, request_name = pipe.names(self.d)
        sd = pipe.security_descriptor(foreign)
        try:
            for name in (lock_name, request_name):
                with pipe.new_pipe(name, sd, first=True):
                    with self.assertRaises(OSError) as error:
                        pipe.open_pipe(name)
                    self.assertEqual(error.exception.winerror, 5)  # ERROR_ACCESS_DENIED
        finally:
            pipe.local_free(sd)

    def test_lock_failure_never_opens_request(self):
        with mock.patch.object(pipe, "new_pipe", side_effect=OSError("lock failed")) as create:
            with self.assertRaises(OSError):
                pipe.create_listener_pair(self.d)
        self.assertEqual(create.call_count, 1)
        self.assertEqual(create.call_args.args[0], pipe.names(self.d)[0])
        self.assertTrue(create.call_args.kwargs["first"])

    def test_descriptor_failure_never_opens_either_pipe(self):
        with mock.patch.object(pipe, "security_descriptor", side_effect=OSError("ACL failed")), \
                mock.patch.object(pipe, "new_pipe") as create:
            with self.assertRaises(OSError):
                pipe.create_listener_pair(self.d)
        create.assert_not_called()

    def test_mismatched_server_receives_no_request_bytes(self):
        lock_name, request_name = pipe.names(self.d)
        sd = pipe.security_descriptor(pipe.current_sid())
        self.addCleanup(pipe.local_free, sd)
        lock = pipe.new_pipe(lock_name, sd, first=True)
        self.addCleanup(lock.close)
        code = """
import ctypes as C
import pathlib
import sys
from tracekit.integrations import hook_windows_pipe as pipe
sd = pipe.security_descriptor(pipe.current_sid())
original = pipe.connect_pipe
def announce(*args):
    ok = original(*args)
    err = C.get_last_error()
    pathlib.Path(sys.argv[3]).touch()
    C.set_last_error(err)
    return ok
pipe.connect_pipe = announce
try:
    with pipe.new_pipe(sys.argv[1], sd, first=True) as p:
        p.accept(float(sys.argv[2]))
        p.settimeout(float(sys.argv[2]))
        data = p.recv(1)
        sys.exit(0 if not data else 42)
finally:
    pipe.local_free(sd)
"""
        ready = os.path.join(self.d, "ready")
        child = subprocess.Popen([sys.executable, "-c", code, request_name, str(self.timeout * 2), ready],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            end = time.monotonic() + self.timeout
            while not os.path.exists(ready):
                if time.monotonic() >= end or child.poll() is not None:
                    self.fail("mismatched listener did not start")
                time.sleep(0.01)
            with self.assertRaisesRegex(OSError, "request pid"):
                pipe.verified_connection(self.d)
            out, err = child.communicate(timeout=self.timeout)
            self.assertEqual(child.returncode, 0, (out, err))
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()

    def test_verification_failures_close_both_connected_handles_without_writing(self):
        for name, failure in (
            ("open_process", mock.Mock(return_value=None)),
            ("wait", mock.Mock(return_value=pipe.WAIT_OBJECT_0)),
            ("token_sid", mock.Mock(side_effect=OSError("cannot read TokenUser"))),
            ("token_sid", mock.Mock(return_value="S-1-5-18")),
            ("server_pid", mock.Mock(return_value=False)),
        ):
            with self.subTest(check=name), tempfile.TemporaryDirectory() as d:
                sid = pipe.current_sid()
                lock, request = pipe.create_listener_pair(d)
                clients = []
                real_open = pipe.open_pipe

                def opened(endpoint):
                    conn = real_open(endpoint)
                    clients.append(conn)
                    return conn

                with lock, request, mock.patch.object(pipe, "current_sid", return_value=sid), \
                        mock.patch.object(pipe, name, failure), mock.patch.object(pipe, "open_pipe", side_effect=opened), \
                        mock.patch.object(pipe.Pipe, "write", side_effect=AssertionError("unverified write")):
                    with self.assertRaises(OSError):
                        pipe.verified_connection(d)
                self.assertEqual(len(clients), 2)
                self.assertTrue(all(conn.handle is None for conn in clients))

    def test_real_client_falls_back_once_on_pre_go_rejection_or_ack_timeout(self):
        from tracekit.integrations import hook_client, hook_windows_protocol as protocol

        raw = b"original\0\xff\r\nstdin"
        fallback = ("from pathlib import Path; import sys; "
                    "Path(sys.argv[1]).open('ab').write(b'x'); sys.stdout.buffer.write(sys.stdin.buffer.read())")
        for ack in (b"F", b"S", None):
            with self.subTest(ack=ack), tempfile.TemporaryDirectory() as d:
                ran = Path(d) / "ran"
                lock, request = pipe.create_listener_pair(d)
                observations = []

                def serve():
                    try:
                        request.accept(self.timeout)
                        request.settimeout(self.timeout)
                        observations.append(protocol.read_exact(request, 4))
                        for _ in range(6):
                            protocol.read_blob(request)
                        if ack is not None:
                            request.sendall(ack)
                        observations.append(request.recv(1))
                    except (EOFError, OSError) as exc:
                        observations.append(exc)

                with lock, request:
                    thread = threading.Thread(target=serve)
                    thread.start()
                    try:
                        result = subprocess.run(
                            [sys.executable, "-S", "-E", hook_client.__file__, "PreToolUse", "--",
                             sys.executable, "-I", "-c", fallback, str(ran)],
                            env={**os.environ, "TRACEKIT_RUNTIME_DIR": d, hook_client.ON: "1"},
                            input=raw, capture_output=True, timeout=self.timeout * 3)
                    finally:
                        thread.join(self.timeout)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(observations, [hook_client.MAGIC, b""])
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (0, raw, b""))
                    self.assertEqual(ran.read_bytes(), b"x")
                    self.assertTrue((Path(d) / hook_client.FALLBACK_NOTE).exists())

    def test_timeout_reaps_io_and_next_read_succeeds(self):
        _, request = self.pair()
        with pipe.verified_connection(self.d)[0] as client:
            request.accept(self.timeout)
            client.settimeout(0.05 * machine_scale())
            with self.assertRaises(TimeoutError):
                client.recv(1)
            request.settimeout(self.timeout)
            request.sendall(b"A")
            client.settimeout(self.timeout)
            self.assertEqual(client.recv(1), b"A")

    def test_native_pending_write_timeout_can_be_reaped_and_pipe_reused(self):
        _, request = self.pair()
        with pipe.verified_connection(self.d)[0] as client:
            request.accept(self.timeout)
            with self.assertRaises(pipe.WriteNotSubmitted):
                client.write(b"x" * (8 << 20), self.timeout / 100)
            # Use the other direction: an already reaped write cannot clobber a later read.
            request.sendall(b"A")
            client.settimeout(self.timeout)
            self.assertEqual(client.recv(1), b"A")

    def test_probe_does_not_send_request_bytes_and_reports_verified(self):
        self.pair()
        with mock.patch.object(pipe.Pipe, "write") as write:
            self.assertEqual(pipe.probe(self.d), ("verified", os.getpid(), ""))
        write.assert_not_called()

    def test_probe_reports_request_without_lock_as_unverified(self):
        _, request_name = pipe.names(self.d)
        sd = pipe.security_descriptor(pipe.current_sid())
        self.addCleanup(pipe.local_free, sd)
        request = pipe.new_pipe(request_name, sd, first=True)
        self.addCleanup(request.close)
        with mock.patch.object(pipe.Pipe, "write") as write:
            state, other, _ = pipe.probe(self.d)
        self.assertEqual((state, other), ("unverified", os.getpid()))
        write.assert_not_called()

    def test_stop_waits_for_verified_lifetime_lock_release(self):
        lock, request = self.pair()
        errors = []
        def server():
            try:
                request.accept(self.timeout)
                request.settimeout(self.timeout)
                from tracekit.integrations.hook_windows_protocol import read_exact
                self.assertEqual(read_exact(request, 4), pipe.SHUTDOWN)
                request.close()
                lock.close()
            except Exception as exc:
                errors.append(exc)
        ready = threading.Event()
        original = pipe.connect_pipe
        def announce(*args):
            ok = original(*args)
            err = C.get_last_error()
            ready.set()
            C.set_last_error(err)
            return ok
        thread = threading.Thread(target=server)
        with mock.patch.object(pipe, "connect_pipe", side_effect=announce):
            thread.start()
            try:
                self.assertTrue(ready.wait(self.timeout))
                self.assertEqual(pipe.stop(self.d, self.timeout), os.getpid())
                self.assertFalse(pipe.lock_exists(self.d))
            finally:
                thread.join(self.timeout * 2)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors, errors)

    def test_cancel_race_reaps_successful_final_write(self):
        def pending(*_):
            C.set_last_error(pipe.ERROR_IO_PENDING)
            return False

        def complete(_, ov, count, block):
            self.assertTrue(block)
            C.cast(count, pipe.PDWORD).contents.value = 4
            return True

        conn = pipe.Pipe(123)
        with mock.patch.object(pipe, "create_event", return_value=456), \
                mock.patch.object(pipe, "wait", return_value=pipe.WAIT_TIMEOUT), \
                mock.patch.object(pipe, "cancel", return_value=False) as cancel, \
                mock.patch.object(pipe, "result", side_effect=complete) as result, \
                mock.patch.object(pipe, "write_file", side_effect=pending), \
                mock.patch.object(pipe, "close_handle") as close:
            self.assertEqual(conn.write(b"G123", 1), 4)
            cancel.assert_called_once()
            result.assert_called_once()
            close.assert_called_once_with(456)

    def test_canceled_short_write_is_proven_not_submitted(self):
        def pending(*_):
            C.set_last_error(pipe.ERROR_IO_PENDING)
            return False

        def partial(_, ov, count, block):
            C.cast(count, pipe.PDWORD).contents.value = 3
            return True

        conn = pipe.Pipe(123)
        with mock.patch.object(pipe, "create_event", return_value=456), \
                mock.patch.object(pipe, "wait", return_value=pipe.WAIT_TIMEOUT), \
                mock.patch.object(pipe, "cancel"), \
                mock.patch.object(pipe, "result", side_effect=partial), \
                mock.patch.object(pipe, "write_file", side_effect=pending), \
                mock.patch.object(pipe, "close_handle"):
            with self.assertRaises(pipe.WriteNotSubmitted):
                conn.write(b"frame", 1)

    def test_disconnected_write_errors_are_proven_not_submitted(self):
        for winerror in (pipe.ERROR_NO_DATA, pipe.ERROR_BROKEN_PIPE, pipe.ERROR_PIPE_NOT_CONNECTED):
            with self.subTest(winerror=winerror):
                def failed(*_):
                    C.set_last_error(winerror)
                    return False

                conn = pipe.Pipe(123)
                with mock.patch.object(pipe, "create_event", return_value=456), \
                        mock.patch.object(pipe, "write_file", side_effect=failed), \
                        mock.patch.object(pipe, "close_handle"):
                    with self.assertRaises(pipe.WriteNotSubmitted):
                        conn.write(b"frame", 1)

    def test_pending_disconnect_is_not_proof_of_an_unsubmitted_write(self):
        def pending(*_):
            C.set_last_error(pipe.ERROR_IO_PENDING)
            return False

        def disconnected(*_):
            C.set_last_error(pipe.ERROR_BROKEN_PIPE)
            return False

        conn = pipe.Pipe(123)
        with mock.patch.object(pipe, "create_event", return_value=456), \
                mock.patch.object(pipe, "wait", return_value=pipe.WAIT_OBJECT_0), \
                mock.patch.object(pipe, "result", side_effect=disconnected), \
                mock.patch.object(pipe, "write_file", side_effect=pending), \
                mock.patch.object(pipe, "close_handle"):
            with self.assertRaises(OSError) as error:
                conn.write(b"frame", 1)
        self.assertNotIsInstance(error.exception, pipe.WriteNotSubmitted)

    def test_cancel_race_reaps_failed_completion(self):
        def pending(*_):
            C.set_last_error(pipe.ERROR_IO_PENDING)
            return False

        def aborted(*_):
            C.set_last_error(995)  # ERROR_OPERATION_ABORTED
            return False

        conn = pipe.Pipe(123)
        with mock.patch.object(pipe, "create_event", return_value=456), \
                mock.patch.object(pipe, "wait", return_value=pipe.WAIT_TIMEOUT), \
                mock.patch.object(pipe, "cancel", return_value=True) as cancel, \
                mock.patch.object(pipe, "result", side_effect=aborted) as result, \
                mock.patch.object(pipe, "write_file", side_effect=pending), \
                mock.patch.object(pipe, "close_handle") as close:
            with self.assertRaises(pipe.WriteNotSubmitted):
                conn.write(b"G123", 1)
            cancel.assert_called_once()
            result.assert_called_once()
            close.assert_called_once_with(456)

    def test_large_payload_round_trip(self):
        _, request = self.pair()
        raw = b"\x00\xff\r\n" * (1 << 18)
        with pipe.verified_connection(self.d)[0] as client:
            request.accept(self.timeout)
            request.settimeout(self.timeout)
            client.settimeout(self.timeout)
            received = bytearray()
            errors = []
            def read():
                try:
                    while len(received) < len(raw):
                        data = request.recv(65536)
                        if not data:
                            raise EOFError
                        received.extend(data)
                except Exception as exc:
                    errors.append(exc)
            thread = threading.Thread(target=read)
            thread.start()
            try:
                client.sendall(raw)
            finally:
                thread.join(self.timeout * 2)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)
            self.assertEqual(received, raw)


if __name__ == "__main__":
    unittest.main()
