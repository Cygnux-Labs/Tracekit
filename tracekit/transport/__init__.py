"""Newline-delimited JSON frames over a stream socket: one request object per line, one response object per line.

A frame is `{"method": ..., ...}`; the transport only reads `method`. The caller's identity is established again for
every frame by the transport's authenticator, never taken from the frame's content.
"""
import ipaddress
import json
import os

from tracekit import __version__
from tracekit.format.canon import StrictJSONError, loads_strict
from tracekit.signer.quotas import MAX_LINE
from tracekit.signer.rpc_schema import RPC_MIN, RPC_VERSION, RPCError

READ_TIMEOUT_S = 30


def hello(proto=(RPC_MIN, RPC_VERSION), version=__version__):
    """The answer to `hello`, the first frame on every connection; a dev signer also publishes it as endpoint.json."""
    return {"proto": list(proto), "version": version, "pid": os.getpid()}


def answering_hello(handle_frame, hello):
    """`handle_frame` that answers `hello` frames with `hello`."""
    def handle(identity, frame):
        return hello if frame.get("method") == "hello" else handle_frame(identity, frame)
    return handle


def read_frame(rfile):
    """The next frame as a dict; None at end of stream. A line over MAX_LINE raises quota_exceeded."""
    line = rfile.readline(MAX_LINE + 1)
    if not line.endswith(b"\n"):
        if len(line) > MAX_LINE:
            raise RPCError("quota_exceeded", f"frame longer than {MAX_LINE} bytes")
        return None   # end of stream, possibly mid-line
    return parse_frame(line)


def parse_frame(data):
    """One frame from bytes; raises invalid_request for anything but a strict JSON object."""
    try:
        frame = loads_strict(data)
    except StrictJSONError as e:
        raise RPCError("invalid_request", str(e)) from None
    if not isinstance(frame, dict):
        raise RPCError("invalid_request", "a frame must be a JSON object")
    return frame


_frame_json = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False).encode   # not built per frame


def write_frame(conn, obj):
    conn.sendall(_frame_json(obj).encode() + b"\n")


class Bound(dict):
    """An answer (channel_open's) after which every frame of its connection is `identity`'s. Each frame is still
    authenticated as the transport does; the signer, never a frame, set the identity it is handled as."""

    def __init__(self, out, identity):
        super().__init__(out)
        self.identity = identity


def serve(conn, rfile, authenticate, handle):
    """Answer frames until the peer closes, a read times out, a line is too long or a frame fails authentication.

    `authenticate(conn, frame)` returns a CallerIdentity; `handle(identity, frame)` returns the response dict, or a
    Bound one, whose identity handles the connection's later frames. Both raise RPCError for a refusal.
    """
    channel = None
    try:
        while True:
            try:
                frame = read_frame(rfile)
            except RPCError as e:
                write_frame(conn, e.wire())
                if e.code == "invalid_request":
                    continue
                return   # an oversized line can't be framed; a frame from another uid ends the connection
            if frame is None:
                return
            try:
                identity = authenticate(conn, frame)
                out = handle(channel or identity, frame)
                if isinstance(out, Bound):
                    channel = out.identity
            except RPCError as e:
                write_frame(conn, e.wire())
                if e.code == "unauthenticated":
                    return
                continue
            write_frame(conn, out)
    except OSError:   # the read timeout, or the peer went away
        return


def loopback(host):
    """Whether `host` is a loopback IP address (a name never is: a resolver could point it elsewhere)."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
