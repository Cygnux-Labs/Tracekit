"""PROTOTYPE (off unless TRACEKIT_HOOK_HELPER=1): the resident helper of tracekit.integrations.hook_client.

One process per runtime dir, started by the first hook call that finds none, ended after TRACEKIT_HOOK_HELPER_IDLE
seconds (default 900) with no call. It imports the hook once, with the modules a result or a Bash call loads later. For
each call it forks: the child, which is a copy of the warmed process and has no thread, takes the call's working
directory, umask and whole environment, reads the call's stdin from the request and has stdout and stderr in memory,
then runs the hook's own entry (`claude_code._entry`) and sends back its status and both streams. The parent never runs
a call, so nothing one call does (an environment change, a cached system config, a module-level variable) reaches the
next; every call starts from the same warmed state, as every hook process starts from the same files.

Who may connect: the socket is in the runtime dir, which is ours and mode 0700 (as the dev signer's), and a peer whose
uid is not ours is dropped. The helper holds no key and no token: the call's run token is in the state file the hook
reads, as it is today, and every signer call is the hook's own. A client whose stamp (interpreter and the package's
folders' modification times, hook_client.stamp) is not the one this helper started from is told so and the helper
ends: an upgraded or edited Tracekit is never answered by the old one."""
import importlib
import io
import os
import select
import signal
import socket
import struct
import sys
import time
import traceback

from tracekit.integrations import hook_client
from tracekit.locking import lock_file

IDLE_ENV = "TRACEKIT_HOOK_HELPER_IDLE"
LOCK = "hook-helper.lock"
REQUEST_S = 2.0   # a client that has connected sends its request within this


def peer_uid(conn):
    if sys.platform == "darwin":   # LOCAL_PEERCRED: struct xucred { u_int version; uid_t uid; ... }
        return struct.unpack_from("I", conn.getsockopt(0, 1, 76), 4)[0]
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def recv(conn, n):
    out = b""
    while len(out) < n:
        got = conn.recv(n - len(out))
        if not got:
            raise EOFError
        out += got
    return out


def request(conn):
    """(argv, cwd, env, stdin, umask, stamp) the client sent, or None when it isn't one."""
    if recv(conn, 4) != hook_client.MAGIC:
        return None
    return [recv(conn, int.from_bytes(recv(conn, 4), "big")) for _ in range(6)]


def run(conn, argv, cwd, env, stdin, umask):
    """The hook, in this forked child, as its own process would run it: -> never returns."""
    code, out, err = 1, io.BytesIO(), io.BytesIO()
    try:
        from tracekit.integrations import claude_code
        os.chdir(cwd)
        os.umask(int(umask))
        os.environ.clear()
        os.environ.update({os.fsdecode(k): os.fsdecode(v)
                           for k, v in (kv.split(b"=", 1) for kv in env.split(b"\0") if kv)})
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8", errors="replace")
        sys.stdout = io.TextIOWrapper(out, encoding="utf-8", write_through=True)
        sys.stderr = io.TextIOWrapper(err, encoding="utf-8", errors="backslashreplace", write_through=True)
        try:
            code = claude_code._entry(*argv.decode().split())
        except SystemExit as e:
            code = e.code
        except BaseException:
            traceback.print_exc()
            code = 1
        sys.stdout.flush()
        sys.stderr.flush()
        code = 0 if code is None else code if isinstance(code, int) else 1
    finally:
        try:
            for part in (str(code).encode(), out.getvalue(), err.getvalue()):
                conn.sendall(len(part).to_bytes(4, "big") + part)
            conn.close()
        finally:
            os._exit(0)


def warm():
    """Import what a call loads lazily, so a forked child pays for none of it."""
    for name in ("tracekit.integrations.claude_code", "tracekit.constraints", "tracekit.lessons",
                 "tracekit.model_receipt", "tracekit.policy", "tracekit.privacy", "tracekit.policy2.engine"):
        importlib.import_module(name)
    importlib.import_module("tracekit.signer.notice").rules()


def serve():
    if os.environ.get(hook_client.ON) != "1":
        return
    from tracekit.sdk import autospawn
    d = autospawn.runtime_dir()
    path = os.path.join(d, hook_client.SOCK)
    held = open(os.path.join(d, LOCK), "a")
    try:
        lock_file(held, blocking=False)
    except OSError:   # one helper per runtime dir
        return
    idle = float(os.environ.get(IDLE_ENV) or 900)
    warm()
    started = hook_client.stamp()
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if os.path.lexists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        srv.bind(path)
    finally:
        os.umask(old)
    srv.listen(128)
    last = time.monotonic()
    try:
        while time.monotonic() - last < idle:
            if not select.select([srv], [], [], 1.0)[0]:
                continue
            conn, _ = srv.accept()
            last = time.monotonic()
            try:
                conn.settimeout(REQUEST_S)
                if peer_uid(conn) != os.getuid():
                    conn.close()
                    continue
                req = request(conn)
                if req is None:
                    conn.close()
                    continue
                argv, cwd, env, stdin, umask, stamp = req
                if stamp != started:
                    conn.sendall(b"S")
                    conn.close()
                    return
                conn.sendall(b"A")
                conn.settimeout(None)
            except (OSError, EOFError):
                conn.close()
                continue
            if os.fork() == 0:
                srv.close()
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                run(conn, argv, cwd, env, stdin, umask)
            conn.close()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
