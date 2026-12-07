"""The resident helper of tracekit.integrations.hook_client.

One process per runtime dir, started by the first hook call that finds none, ended after TRACEKIT_HOOK_HELPER_IDLE
seconds (default 600) with no call, on SIGTERM (`tracekit down`) or when its socket is removed. It imports the hook
once, with the modules a result or a Bash call loads later. For each connection it forks; the parent never runs a call
and never reads from a client, so a slow or stuck client holds up nobody. The child, which is a copy of the warmed
process and has no thread, takes the call's working directory, umask and whole environment, has the call's stdin from
the client and stdout and stderr going to it as they are written, then runs the hook's own entry
(`claude_code._entry`) and sends back its status. Nothing a call does (an environment change, a cached system config,
a module-level variable) reaches the next: every call starts from the same warmed state, as every hook process starts
from the same files. It never caches a decision: each call goes to the signer as the hook's own does.

Who may connect: the socket is in the runtime dir, which is ours and mode 0700 (as the dev signer's), the socket is mode
0600, and a peer whose uid is not ours is dropped before anything is read from it. The helper holds no key and no token:
the call's run token is in the state file the hook reads, as it is today, and every signer call is the hook's own.

Who may answer: a program of this user can take the socket's path. The client therefore checks, before it sends a
byte, that the process listening is the one that holds the helper's lock, as the kernel names it (F_GETLK of a POSIX
record lock: hook_client.foreign, lock_holder); the helper takes its socket back when its path is taken (a replaced
socket is unlinked and bound again), `tracekit down` and `tracekit doctor` name a listener that is not the helper, and
`down` removes its socket.

A call is run once: the child says "A" when it will run it and runs it only on the client's "G" (a client that gave up
waiting has closed the socket and runs the hook itself). A client whose stamp (hook_client.stamp) is not the one this
helper started from, or a loaded module file changed since, or whose protocol is another version, gets "S" and the
helper ends: an upgraded or edited Tracekit is never answered by the old one. A client that goes away while its call
runs (the harness's hook timeout) ends the child, as it would end the hook's own process."""
import importlib
import io
import os
import select
import signal
import socket
import sys
import threading
import time
import traceback

from tracekit.integrations import hook_client

if os.name != "nt":
    import fcntl

IDLE_ENV = "TRACEKIT_HOOK_HELPER_IDLE"
IDLE_S = 600
REQUEST_S = 2.0   # a client that has connected sends its request within this
WARM = ("tracekit.integrations.claude_code", "tracekit.constraints", "tracekit.lessons", "tracekit.model_receipt",
        "tracekit.policy", "tracekit.privacy", "tracekit.policy2.engine")
_started = _loaded = _dir = _me = None


def peer_uid(conn):
    return hook_client.peer(conn)[1]


def ours(conn):
    return peer_uid(conn) == os.getuid()


def blob(conn):
    return hook_client.read(conn, int.from_bytes(hook_client.read(conn, 4), "big"))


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


def execute(conn, argv, env, stdin, encoding):
    """The hook, as its own process would run it, its output going to `conn` as it is written, then its status as the
    last frame. Only in a forked child."""
    code = 1
    try:
        from tracekit.integrations import claude_code
        os.environ.clear()
        os.environ.update({os.fsdecode(k): os.fsdecode(v)
                           for k, v in (kv.split(b"=", 1) for kv in env.split(b"\0") if kv)})
        time.tzset()   # the call's TZ: glibc reads it only here, and the helper read its own at start
        # lean: the call's locale (LC_*, which Python and the C library read once at start) and its rlimits stay the
        # helper's; carry them over if the hook ever formats by locale or depends on a limit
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
    except BaseException:   # the request itself (an unknown encoding): the hook did not run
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


def stale(conn):
    """Tell the client this helper is not for it, and end the helper, if the helper is still the holder of its lock (a
    child outliving it must not signal whatever its pid, or its parent, is now)."""
    conn.sendall(b"S")
    if hook_client.lock_holder(_dir) == _me:
        os.kill(_me, signal.SIGTERM)


def answer(conn):
    """One connection, in its forked child: -> never returns."""
    try:
        # macOS reports as a socket's peer the last process to use it: this child touches it only once the client has
        # sent, which it does after checking who listens (hook_client.foreign), so the client sees the helper
        if not select.select([conn], [], [], REQUEST_S)[0]:
            return
        conn.settimeout(REQUEST_S)
        magic = hook_client.read(conn, 4)
        if magic != hook_client.MAGIC:
            if magic[:3] == hook_client.MAGIC[:3]:   # another version's client: it gets a current helper
                stale(conn)
            return
        argv, cwd, env, umask, stamp, encoding = (blob(conn) for _ in range(6))
        if stamp != _started or modified():
            stale(conn)
            return
        try:
            os.chdir(cwd)
            os.umask(int(umask))
        except (OSError, ValueError):   # a working directory that is gone: the client runs the hook itself
            conn.sendall(b"F")
            return
        conn.sendall(b"A")   # a client that takes it and never says go ends this child, and runs the hook itself
        if hook_client.read(conn, 1) != b"G":
            return
        stdin = blob(conn)
        conn.settimeout(None)
        threading.Thread(target=gone, args=(conn,), daemon=True).start()
        execute(conn, argv, env, stdin, encoding)
    except (OSError, EOFError):
        pass
    finally:
        os._exit(0)


def warm():
    """Import what a call loads lazily, so a forked child pays for none of it."""
    for name in WARM:
        importlib.import_module(name)
    importlib.import_module("tracekit.signer.notice").rules()


def listen(path):
    """The helper's socket at `path`, mode 0600, there only once it listens: bound under a name of its own (no longer
    than `path`'s) and moved over whatever is at `path`: (socket, its inode)."""
    own = os.path.join(os.path.dirname(path), f".hh{os.getpid()}")
    if os.path.lexists(own):
        os.unlink(own)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        srv.bind(own)
    finally:
        os.umask(old)
    srv.listen(128)
    os.replace(own, path)
    return srv, os.stat(path).st_ino


def serve():
    global _started, _loaded, _dir, _me
    if os.environ.get(hook_client.ON) == "0":
        return
    from tracekit.sdk import autospawn
    _dir = autospawn.runtime_dir()
    path, lock = os.path.join(_dir, hook_client.SOCK), os.path.join(_dir, hook_client.LOCK)
    held = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        # a POSIX record lock, whose holder the kernel names to a client (hook_client.lock_holder); a forked child
        # holds none of it, and this process never opens the file again: closing any descriptor of it drops the lock
        fcntl.lockf(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:   # one helper per runtime dir
        return
    _me, kept = os.getpid(), os.fstat(held)
    for name in os.listdir(_dir):   # a socket a helper killed between its bind and its move left (listen)
        if name.startswith(".hh") and name[3:].isdigit():
            try:
                os.unlink(os.path.join(_dir, name))
            except OSError:
                pass
    idle = float(os.environ.get(IDLE_ENV) or IDLE_S)
    warm()
    _started, _loaded = hook_client.stamp(), snapshot()
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    ending = []
    signal.signal(signal.SIGTERM, lambda *_: ending.append(1))
    srv, mine = listen(path)
    last = time.monotonic()
    try:
        while not ending and time.monotonic() - last < idle:
            ready = select.select([srv], [], [], 1.0)[0]
            try:   # its lock file removed or replaced: no client can tie this helper to its lock any more
                if not os.path.samestat(os.lstat(lock), kept):
                    return
            except OSError:
                return
            if not ready:
                try:
                    now = os.stat(path).st_ino
                except OSError:   # removed (`tracekit down`, the runtime dir)
                    return
                if now != mine:   # taken by another program: it is not the helper, and the helper takes it back
                    srv.close()
                    srv, mine = listen(path)
                continue
            try:
                conn, _ = srv.accept()
            except ConnectionAbortedError:   # a client gone before its accept; any other error ends the helper (logged)
                continue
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
    """The pid of the helper of runtime dir `d`, or None: the holder of its lock, as the kernel says."""
    return hook_client.lock_holder(d)


def foreign(d):
    """The pid of a process that is not the helper and listens on the helper's socket in runtime dir `d` (as the
    client sees it: not the holder of the helper's lock, or not this user's), else None."""
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(hook_client.ACK_S)
        conn.connect(os.path.join(d, hook_client.SOCK))
        return hook_client.peer(conn)[0] if hook_client.foreign(d, conn) else None
    except OSError:
        return None
    finally:
        conn.close()


def evict(d):
    """Remove the socket of a listener that is not the helper (never the process: only the one that holds the lock is
    ever signalled, by `stop`): its pid, or None."""
    other = foreign(d)
    if other is not None:
        try:
            os.unlink(os.path.join(d, hook_client.SOCK))
        except OSError:
            pass
    return other


def stop(d, timeout=5):
    """Stop the helper of runtime dir `d` (SIGTERM to the holder of its lock, as the kernel names it, never to a pid
    written in a file): its pid once it has released the lock, None when none runs, Hung when it still holds it after
    `timeout`."""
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
    if pid(d) is not None:
        raise Hung(f"the hook helper (pid {helper}) did not stop within {timeout} s: it still holds its lock")
    return helper


class Hung(Exception):
    """The helper was signalled and still holds its lock."""


def listening(d):
    """Whether anything accepts a connection on the helper's socket in runtime dir `d`."""
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(hook_client.ACK_S)
        conn.connect(os.path.join(d, hook_client.SOCK))
        return True
    except OSError:
        return False
    finally:
        conn.close()
