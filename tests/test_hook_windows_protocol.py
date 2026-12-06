"""Portable tests for #1234's fallback boundary; no Win32 API or signer needed."""
import unittest
from unittest import mock

from tracekit.integrations import hook_windows_protocol as protocol


class Connection:
    def __init__(self, ack=b"A", fail=None):
        self.ack, self.fail = ack, fail
        self.calls = []
        self.closed = False

    def settimeout(self, value):
        self.calls.append(("timeout", value))
        if self.fail == "timeout" or self.fail == "clear timeout" and value is None:
            raise OSError("settimeout")

    def sendall(self, data):
        self.calls.append(("header", data))
        if self.fail == "header":
            raise OSError("header write")

    def recv(self, size):
        self.calls.append(("ack", size))
        if self.fail == "ack":
            raise TimeoutError("ACK timeout")
        return self.ack

    def write(self, data, remaining):
        self.calls.append(("go", data))
        if self.fail == "write":
            raise TimeoutError("completion unknown")
        return len(data)

    def close(self):
        self.closed = True


class Protocol(unittest.TestCase):
    raw = b"\x00\xff\r\noriginal stdin"
    header = b"TKH4" + b"header"

    def run_call(self, conn, phase=None, relay_result=2, raw=None):
        raw = self.raw if raw is None else raw
        def connect():
            if phase in ("missing", "busy", "startup", "lock", "pid", "liveness", "sid", "verify"):
                raise OSError(phase)
            return conn

        def header():
            if phase == "prepare":
                raise OSError("header construction")
            return self.header

        def fallback(data):
            if phase not in ("missing", "busy", "startup", "lock", "pid", "liveness", "sid", "verify"):
                self.assertTrue(conn.closed)
            self.assertIs(data, raw)
            return 19

        def relay(_):
            if phase == "reply":
                raise EOFError
            return relay_result

        fall, note, relay_cb, failed = (mock.Mock(side_effect=fallback), mock.Mock(),
                                        mock.Mock(side_effect=relay), mock.Mock(return_value=1))
        if phase == "note":
            note.side_effect = OSError("unwritable diagnostic")
        status = protocol.dispatch(connect, header, raw, fall, relay_cb, note, failed, 5, 5)
        return status, fall, note, relay_cb, failed

    def test_every_pre_handoff_failure_replays_original_once(self):
        for phase in ("missing", "busy", "startup", "lock", "pid", "liveness", "sid", "verify", "prepare",
                      "timeout", "header", "ack", "clear timeout", "note"):
            with self.subTest(phase=phase):
                conn = Connection(fail=phase if phase != "note" else "header")
                status, fall, note, relay, failed = self.run_call(conn, phase)
                self.assertEqual(status, 19)
                fall.assert_called_once_with(self.raw)
                note.assert_called_once()
                relay.assert_not_called()
                failed.assert_not_called()
                self.assertFalse(any(kind == "go" for kind, _ in conn.calls))
                if phase in ("missing", "busy", "startup", "lock", "pid", "liveness", "sid", "verify"):
                    self.assertEqual(conn.calls, [])

    def test_rejections_never_send_go(self):
        for ack in (b"", b"S", b"F", b"X"):
            with self.subTest(ack=ack):
                conn = Connection(ack=ack)
                status, fall, note, relay, failed = self.run_call(conn)
                self.assertEqual(status, 19)
                fall.assert_called_once_with(self.raw)
                note.assert_called_once()
                relay.assert_not_called()
                failed.assert_not_called()
                self.assertFalse(any(kind == "go" for kind, _ in conn.calls))

    def test_ambiguous_final_write_never_replays(self):
        conn = Connection(fail="write")
        status, fall, note, relay, failed = self.run_call(conn)
        self.assertEqual(status, 1)
        self.assertTrue(conn.closed)
        fall.assert_not_called()
        note.assert_not_called()
        relay.assert_not_called()
        failed.assert_called_once()

    def test_incomplete_large_handoff_replays(self):
        conn = Connection(fail="write")
        raw = b"x" * (1 << 20)
        status, fall, note, relay, failed = self.run_call(conn, raw=raw)
        self.assertEqual(status, 19)
        fall.assert_called_once_with(raw)
        note.assert_called_once()
        relay.assert_not_called()
        failed.assert_not_called()

    def test_success_and_lost_reply_never_replay(self):
        for phase, result, expected in ((None, 2, 2), (None, 0, 0), (None, None, 1), ("reply", 0, 1)):
            with self.subTest(phase=phase, result=result):
                conn = Connection()
                status, fall, note, relay, failed = self.run_call(conn, phase, result)
                self.assertEqual(status, expected)
                self.assertTrue(conn.closed)
                fall.assert_not_called()
                note.assert_not_called()
                relay.assert_called_once_with(conn)
                self.assertEqual(failed.call_count, int(expected == 1))
                self.assertEqual(conn.calls[-1], ("go", b"G" + len(self.raw).to_bytes(4, "big") + self.raw))

    def test_short_writes_are_retried_without_repeating_bytes(self):
        received = bytearray()
        def write(data, _):
            received.extend(data[:2])
            return min(2, len(data))
        protocol.send_handoff(write, b"1234567", None, chunk_size=3)
        self.assertEqual(received, b"1234567")

    def test_completed_final_write_wins_over_elapsed_timeout(self):
        with mock.patch.object(protocol.time, "monotonic", side_effect=[0, 0, 99]):
            protocol.send_handoff(lambda data, _: len(data), b"G123", 1)

    def test_known_short_final_write_then_expired_deadline_is_safe(self):
        with mock.patch.object(protocol.time, "monotonic", side_effect=[0, 0, 99]):
            with self.assertRaises(protocol.BeforeHandoff):
                protocol.send_handoff(lambda data, _: len(data) - 1, b"G123", 1)

    def test_no_progress_is_known_incomplete(self):
        with self.assertRaises(protocol.BeforeHandoff):
            protocol.send_handoff(lambda *_: 0, b"G123", 5)

    def test_second_chunk_failure_is_ambiguous_only_if_final(self):
        for length, error in ((8, protocol.HandoffUncertain), (12, protocol.BeforeHandoff)):
            with self.subTest(length=length):
                writer = mock.Mock(side_effect=[4, OSError("disconnect")])
                with self.assertRaises(error):
                    protocol.send_handoff(writer, b"x" * length, 5, chunk_size=4)
                self.assertEqual(writer.call_count, 2)


class ServerProtocol(unittest.TestCase):
    fields = (b"PreToolUse", b"cwd", b"env", b"18", b"stamp", b"utf-8")
    raw = b"\x00\xff\r\n"

    def wire(self, suffix):
        return b"TKH4" + b"".join(len(field).to_bytes(4, "big") + field for field in self.fields) + suffix

    def conn(self, data):
        import io
        conn = mock.Mock()
        conn.recv.side_effect = io.BytesIO(data).read
        return conn

    def test_rejects_oversized_header_field_before_buffering_body(self):
        conn = self.conn(b"TKH4" + (protocol.HEADER_FIELD_LIMIT + 1).to_bytes(4, "big"))
        prepare = mock.Mock()
        with self.assertRaises(ValueError):
            protocol.receive_call(conn, b"TKH4", prepare, 5)
        prepare.assert_not_called()
        self.assertEqual(conn.recv.call_args_list, [mock.call(4), mock.call(4)])

    def test_server_receives_exact_fields_and_stdin(self):
        conn = self.conn(self.wire(b"G" + len(self.raw).to_bytes(4, "big") + self.raw))
        prepare = mock.Mock(return_value=b"A")
        self.assertEqual(protocol.receive_call(conn, b"TKH4", prepare, 5), (self.fields, self.raw))
        prepare.assert_called_once_with(self.fields)
        conn.sendall.assert_called_once_with(b"A")

    def test_server_never_returns_a_partial_call(self):
        full = self.wire(b"G" + len(self.raw).to_bytes(4, "big") + self.raw)
        for end in range(len(full)):
            with self.subTest(end=end):
                with self.assertRaises(EOFError):
                    protocol.receive_call(self.conn(full[:end]), b"TKH4", lambda _: b"A", 5)

    def test_server_rejects_stale_and_invalid_cwd_before_go(self):
        for ack in (b"S", b"F"):
            with self.subTest(ack=ack):
                conn = self.conn(self.wire(b""))
                self.assertIsNone(protocol.receive_call(conn, b"TKH4", lambda _: ack, 5))
                conn.sendall.assert_called_once_with(ack)

    def test_wrong_go_does_not_run(self):
        conn = self.conn(self.wire(b"X"))
        self.assertIsNone(protocol.receive_call(conn, b"TKH4", lambda _: b"A", 5))

    def test_other_protocol_is_rejected_before_header(self):
        conn = self.conn(b"TKH9")
        prepare = mock.Mock()
        self.assertIsNone(protocol.receive_call(conn, b"TKH4", prepare, 5))
        prepare.assert_not_called()
        conn.sendall.assert_called_once_with(b"S")

    def test_final_write_proven_not_submitted_replays(self):
        write = mock.Mock(side_effect=protocol.WriteNotSubmitted("disconnected"))
        with self.assertRaises(protocol.BeforeHandoff):
            protocol.send_handoff(write, b"G123", 5)


    def test_shutdown_control_does_not_prepare_or_run_a_hook(self):
        conn = self.conn(protocol.SHUTDOWN)
        prepare, shutdown = mock.Mock(), mock.Mock()
        self.assertIsNone(protocol.receive_call(conn, b"TKH4", prepare, 5, shutdown=shutdown))
        shutdown.assert_called_once_with()
        prepare.assert_not_called()
        conn.sendall.assert_not_called()

    def test_stale_callback_runs_even_if_client_disconnects(self):
        conn = self.conn(b"TKH9")
        conn.sendall.side_effect = OSError("gone")
        stale = mock.Mock()
        with self.assertRaises(OSError):
            protocol.receive_call(conn, b"TKH4", mock.Mock(), 5, stale=stale)
        stale.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
