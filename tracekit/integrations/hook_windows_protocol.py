"""Windows hook handoff, independent of the Win32 transport.

The caller builds the existing TKH4 header and reads stdin before connecting.
Only a verified connection may be passed here. G + the length-prefixed stdin
is the commit point, not A. Never replay a possibly completed handoff.
"""
import time

HEADER_FIELD_LIMIT = 1 << 20
STDIN_LIMIT = 64 << 20
SHUTDOWN = b"TKD1"  # Windows-only control frame, sent only after PID/SID verification.


class BeforeHandoff(Exception):
    """The helper cannot have received a complete call; replay is safe."""


class WriteNotSubmitted(OSError):
    """The transport proved this write did not complete; it may have sent a prefix."""


class HandoffUncertain(Exception):
    """The helper may have received the complete call; replay is unsafe."""


def send_handoff(write, frame, timeout, chunk_size=65536):
    """Send the frame in bounded writes; write(data, remaining) returns bytes written.

    A failed final write might have transferred every byte even when completion
    cannot be proved. A failure in an earlier write cannot deliver the unsent
    suffix. The native write must reap its final overlapped completion before
    returning/raising; a successful completion reports its actual byte count.
    """
    if not frame or chunk_size <= 0:
        raise BeforeHandoff("invalid handoff frame or chunk size")
    end = None if timeout is None else time.monotonic() + timeout
    pos = 0
    while pos < len(frame):
        remaining = None if end is None else end - time.monotonic()
        if remaining is not None and remaining <= 0:
            raise BeforeHandoff("handoff deadline expired before the next write")
        part = frame[pos:pos + chunk_size]
        final = pos + len(part) == len(frame)
        try:
            count = write(part, remaining)
        except WriteNotSubmitted as exc:
            raise BeforeHandoff("handoff write did not complete the frame") from exc
        except Exception as exc:
            if final:
                raise HandoffUncertain("final handoff write completion is unknown") from exc
            raise BeforeHandoff("handoff ended before the final bytes were submitted") from exc
        if not isinstance(count, int) or not 0 <= count <= len(part):
            if final:
                raise HandoffUncertain("invalid final write completion count")
            raise BeforeHandoff("invalid intermediate write completion count")
        if not count:
            raise BeforeHandoff("handoff write completed without sending bytes")
        pos += count


def hand(conn, header, stdin, ack_timeout, handoff_timeout):
    """Use the same A/G handshake as the POSIX client on a verified pipe.

    A successful return means the call belongs to the helper. Later failures,
    including a lost reply, go to the caller's failed handler, never fallback.
    """
    try:
        if len(stdin) > STDIN_LIMIT:
            raise BeforeHandoff("stdin exceeds the helper frame limit")
        frame = b"G" + len(stdin).to_bytes(4, "big") + stdin
        conn.settimeout(ack_timeout)
        conn.sendall(header)
        ack = conn.recv(1)
        if ack != b"A":
            reason = {b"S": "stale helper", b"F": "helper cannot enter the working directory",
                      b"B": "no warmed hook worker was ready", b"R": "the hook worker could not prepare the call"}
            raise BeforeHandoff(reason.get(ack, "helper did not accept the call"))
        # All fallible preparation precedes the commit phase.
        conn.settimeout(None)
    except BeforeHandoff:
        raise
    except Exception as exc:
        raise BeforeHandoff("helper did not accept the call") from exc
    send_handoff(conn.write, frame, handoff_timeout)


def dispatch(connect, header, stdin, fallback, relay, note, failed, ack_timeout, handoff_timeout):
    """Drive one call; callbacks use the existing hook client's output/status handling.

    connect must authenticate both pipe PIDs before returning, and close any
    handles it opened if it fails. header is a callable so its construction is
    also inside the safe fallback boundary. fallback receives the original bytes.
    """
    conn = None
    reason = None
    try:
        conn = connect()
        hand(conn, header(), stdin, ack_timeout, handoff_timeout)
    except HandoffUncertain:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        return failed()
    except Exception as exc:
        reason = str(exc) or type(exc).__name__
    if reason is not None:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        try:
            note(reason)
        except Exception:
            pass  # diagnostics must not lose the original hook call
        return fallback(stdin)
    try:
        code = relay(conn)
    except Exception:
        code = None
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return failed() if code is None else code


def read_exact(conn, size, deadline=None):
    """Read incrementally: a claimed frame size is not an allocation request."""
    data = bytearray()
    while len(data) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("hook request deadline expired")
            conn.settimeout(remaining)
        part = conn.recv(min(65536, size - len(data)))
        if not part:
            raise EOFError("hook client disconnected")
        data.extend(part)
    return bytes(data)


def read_blob(conn, limit=STDIN_LIMIT, deadline=None):
    size = int.from_bytes(read_exact(conn, 4, deadline), "big")
    if size > limit:
        raise ValueError("hook frame exceeds the helper frame limit")
    return read_exact(conn, size, deadline)


def receive_call(conn, magic, prepare, request_timeout, *, stale=None, shutdown=None):
    """Read the six TKH4 header fields; run nothing until G and all stdin arrive.

    prepare(header) checks staleness and prepares an isolated execution context,
    returning A (ready), F (unusable cwd), B (busy), R (rejected) or S (stale). The caller owns cleanup
    of that context, including on EOF/timeout/rejection. Returns (header, stdin)
    only after a complete handoff; None means the helper must not run the hook.
    """
    deadline = time.monotonic() + request_timeout
    version = read_exact(conn, len(magic), deadline)
    if version == SHUTDOWN and shutdown is not None:
        shutdown()
        return None  # down waits for the lifetime lock, not a reply
    if version != magic:
        if version[:3] == magic[:3]:
            try:
                conn.sendall(b"S")
            finally:
                if stale is not None:
                    stale()
        return None
    header = tuple(read_blob(conn, HEADER_FIELD_LIMIT, deadline) for _ in range(6))
    ack = prepare(header)
    if ack not in (b"A", b"F", b"B", b"R", b"S"):
        raise ValueError("invalid helper preparation result")
    try:
        conn.sendall(ack)
    finally:
        if ack == b"S" and stale is not None:
            stale()
    if ack != b"A":
        return None
    deadline = time.monotonic() + request_timeout
    if read_exact(conn, 1, deadline) != b"G":
        return None
    stdin = read_blob(conn, deadline=deadline)
    conn.settimeout(None)
    return header, stdin
