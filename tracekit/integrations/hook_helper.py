"""The resident helper of tracekit.integrations.hook_client.

One process per runtime dir, started by the first hook call that finds none, ended after TRACEKIT_HOOK_HELPER_IDLE
seconds (default 600) with no call, on SIGTERM (`tracekit down`), when its socket is gone or replaced, or when it is
stale. It imports the hook once, with the modules a result or a Bash call loads later. For each connection it forks; the
parent never runs a call and never reads from a client, so a slow or stuck client holds up nobody. The child, which is a
copy of the warmed process and has no thread, takes the call's working directory, umask and whole environment, reads the
call's stdin from the request and has stdout and stderr in memory, then runs the hook's own entry
(`claude_code._entry`) and sends back its status and both streams. Nothing a call does (an environment change, a cached
system config, a module-level variable) reaches the next: every call starts from the same warmed state, as every hook
process starts from the same files. It never caches a decision: each call goes to the signer as the hook's own does.

Who may connect: the socket is in the runtime dir, which is ours and mode 0700 (as the dev signer's), the socket is mode
0600, and a peer whose uid is not ours is dropped before anything is read from it. The helper holds no key and no token:
the call's run token is in the state file the hook reads, as it is today, and every signer call is the hook's own.

A call is run once: the child says "A" when it will run it and runs it only on the client's "G" (a client that gave up
waiting has closed the socket and runs the hook itself). A client whose stamp (hook_client.stamp) is not the one this
helper started from, or a loaded module file changed since, gets "S" and the helper ends: an upgraded or edited
Tracekit is never answered by the old one. A client that goes away while its call runs (the harness's hook timeout)
ends the child, as it would end the hook's own process."""
import importlib
import io
import os
import select
import signal
import socket
import struct
import sys
import threading
import time
import traceback

from tracekit.integrations import hook_client
from tracekit.locking import lock_file

IDLE_ENV = "TRACEKIT_HOOK_HELPER_IDLE"
IDLE_S = 600
REQUEST_S = 2.0   # a client that has connected sends its request, and its go, within this
WARM = ("tracekit.integrations.claude_code", "tracekit.constraints", "tracekit.lessons", "tracekit.model_receipt",
        "tracekit.policy", "tracekit.privacy", "tracekit.policy2.engine")
_started = _loaded = None


def peer_uid(conn):
    if sys.platform == "darwin":   # LOCAL_PEERCRED: struct xucred { u_int version; uid_t uid; ... }
        return struct.unpack_from("I", conn.getsockopt(0, 1, 76), 4)[0]
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def ours(conn):
    return peer_uid(conn) == os.getuid()


def recv(conn, n):
    out = b""
    while len(out) < n:
        got = conn.recv(n - len(out))
        if not got:
            raise EOFError
        out += got
    return out


def request(conn):
    """(argv, cwd, env, stdin, umask, stamp, encoding) the client sent, or None when it isn't one."""
    if recv(conn, 4) != hook_client.MAGIC:
        return None
    return [recv(conn, int.from_bytes(recv(conn, 4), "big")) for _ in range(7)]


def snapshot():
    """(mtime, size) of every file of the package that is loaded."""
    out = {}
    for module in list(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path and path.startswith(hook_client.package() + os.sep):
            try:
                st = os.stat(path)
            except OSError:
                continue
            out[path] = (st.st_mtime_ns, st.st_size)
    return out


def modified():
    """Whether a package file this helper loaded has changed or gone since: an edit in place keeps its folder's
    modification time, which the stamp reads."""
    for path, seen in _loaded.items():
        try:
            st = os.stat(path)
        except OSError:
            return True
        if (st.st_mtime_ns, st.st_size) != seen:
            return True
    return False


class Pipe(io.RawIOBase):
    """The client's stdout or stderr: what the hook writes goes to the client as it is written (the hook's
    "waiting for approval" line is read by a person while the call is held), as frames of kind `kind`."""
    lock = threading.Lock()

    def __init__(self, conn, kind):
        self.conn, self.kind = conn, kind

    def writable(self):
        return True

    def write(self, data):
        data = bytes(data)
        with self.lock:
            self.conn.sendall(self.kind + len(data).to_bytes(4, "big") + data)
        return len(data)


def execute(conn, argv, cwd, env, stdin, umask, encoding):
    """The hook, as its own process would run it, its output going to `conn` as it is written, then its status as the
    last frame. Only in a forked child."""
    code = 1
    try:
        from tracekit.integrations import claude_code
        os.chdir(cwd)
        os.umask(int(umask))
        os.environ.clear()
        os.environ.update({os.fsdecode(k): os.fsdecode(v)
                           for k, v in (kv.split(b"=", 1) for kv in env.split(b"\0") if kv)})
        encoding = encoding.decode()
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8", errors="replace")
        sys.stdout = io.TextIOWrapper(Pipe(conn, b"o"), encoding=encoding, write_through=True)
        sys.stderr = io.TextIOWrapper(Pipe(conn, b"e"), encoding=encoding, errors="backslashreplace", write_through=True)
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
    except BaseException:   # the request itself (a bad cwd, an unknown encoding): the hook did not run
        code = 1
        Pipe(conn, b"e").write(traceback.format_exc().encode())
    status = str(code).encode()
    conn.sendall(b"x" + len(status).to_bytes(4, "big") + status)


def gone(conn):
    """The client closed its end while the call runs: it has been killed (the harness's hook timeout), so the call
    ends with it, as the hook's own process would."""
    try:
        while conn.recv(1):
            pass
    except OSError:
        pass
    os._exit(1)


def answer(conn):
    """One connection, in its forked child: -> never returns."""
    try:
        conn.settimeout(REQUEST_S)
        req = request(conn)
        if req is None:
            return
        argv, cwd, env, stdin, umask, stamp, encoding = req
        if stamp != _started or modified():
            conn.sendall(b"S")
            os.kill(os.getppid(), signal.SIGTERM)
            return
        conn.sendall(b"A")
        if recv(conn, 1) != b"G":
            return
        conn.settimeout(None)
        threading.Thread(target=gone, args=(conn,), daemon=True).start()
        execute(conn, argv, cwd, env, stdin, umask, encoding)
    except (OSError, EOFError):
        pass
    finally:
        os._exit(0)


def warm():
    """Import what a call loads lazily, so a forked child pays for none of it."""
    for name in WARM:
        importlib.import_module(name)
    importlib.import_module("tracekit.signer.notice").rules()


def serve():
    global _started, _loaded
    if os.environ.get(hook_client.ON) == "0":
        return
    from tracekit.sdk import autospawn
    d = autospawn.runtime_dir()
    path = os.path.join(d, hook_client.SOCK)
    held = open(os.path.join(d, hook_client.LOCK), "a+")
    try:
        lock_file(held, blocking=False)
    except OSError:   # one helper per runtime dir
        return
    held.seek(0)
    held.truncate()
    held.write(str(os.getpid()))
    held.flush()
    idle = float(os.environ.get(IDLE_ENV) or IDLE_S)
    warm()
    _started, _loaded = hook_client.stamp(), snapshot()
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
    mine = os.stat(path).st_ino
    srv.listen(128)
    last = time.monotonic()
    try:
        while time.monotonic() - last < idle:
            if not select.select([srv], [], [], 1.0)[0]:
                try:
                    if os.stat(path).st_ino != mine:   # replaced
                        return
                except OSError:   # removed
                    return
                continue
            conn, _ = srv.accept()
            last = time.monotonic()
            try:
                if not ours(conn):
                    conn.close()
                    continue
                child = os.fork()
            except OSError:
                conn.close()
                continue
            if child == 0:
                srv.close()
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                answer(conn)
            conn.close()
    finally:
        try:
            if os.stat(path).st_ino == mine:
                os.unlink(path)
        except OSError:
            pass


def pid(d):
    """The pid of the helper of runtime dir `d`, or None: the one in its lock file while that file is locked."""
    try:
        with open(os.path.join(d, hook_client.LOCK), "a+") as f:
            try:
                lock_file(f, blocking=False)
            except OSError:
                f.seek(0)
                return int(f.read() or 0) or None
            return None
    except (OSError, ValueError):
        return None


def stop(d, timeout=5):
    """Stop the helper of runtime dir `d` (SIGTERM to the pid in its lock file while it holds it): its pid, or None."""
    helper = pid(d)
    if helper is None:
        return None
    try:
        os.kill(helper, signal.SIGTERM)
    except ProcessLookupError:
        return None
    end = time.monotonic() + timeout
    while pid(d) is not None and time.monotonic() < end:
        time.sleep(0.05)
    return helper
