"""The Claude Code hook as a thin client of a resident helper (tracekit.integrations.hook_helper), so a tool call pays for
a socket round trip instead of a Python start and the hook's imports. `tracekit init --dev --v2` writes it as the hook's
command on macOS and Linux.

Run as `python -S -E hook_client.py [EVENT] -- FALLBACK...` (the file, not -m: it imports only `_socket`, `os`, `sys`
and `time`, which is what makes it start in about 12 ms). It hands the helper what the real hook process has: the
event, the working directory, the environment, the umask, the encoding of its stdout and the stdin payload, and prints
the helper's stdout and stderr as they come and exits with its status. FALLBACK is today's hook command, as an argv.

The listener is checked before anything is sent: the process at the other end of the socket must be the one that holds
the helper's lock (its pid is in the lock file, which must be locked) and must be this user's. A program that took the
socket's path is neither, and the call runs FALLBACK, with a note that says so.

A call is decided once. Anything that stops the client before it has said "go" to the helper (no helper, a stale one,
a listener that isn't the helper, a runtime dir that isn't ours, a socket path too long, a working directory that is
gone, no answer in ACK_S) runs FALLBACK in place of this process (exec: the stdin it has not read is its own) and
writes why to FALLBACK_NOTE in the runtime dir, which `tracekit doctor` reads. TRACEKIT_HOOK_HELPER=0 runs FALLBACK
without a note. The payload is read only once the helper has said it will take the call; after "go" the call is the
helper's, which has run it or not; a helper that ends without answering is a hook that crashed: status 1, which the
hook's wrapper turns into a block for a PreToolUse."""
try:
    import _socket
except ImportError:   # a Python without it runs FALLBACK, and says so
    _socket = None
import os
import sys
import time

ON = "TRACEKIT_HOOK_HELPER"   # "0" turns the helper off
SOCK, LOCK, LOG, FALLBACK_NOTE, STARTED = (
    "hook-helper.sock", "hook-helper.lock", "hook-helper.log", "hook-helper.fallback", "hook-helper.started")
MAGIC = b"TKH4"
ACK_S = 0.5   # how long the helper may take to say it will run the call (a call's own work has its own deadlines)
RESTART_S = 30   # a helper that was started less than this ago is not started again: one that can't start isn't forked per call
LIMIT = 103   # macOS caps a socket path at 104 bytes
NOT_HELPER = "a process that isn't Tracekit's helper answered on its socket"


def package():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def root():
    return os.path.dirname(package())


def stamp():
    """What a helper must have started from to answer for this client: the interpreter and the modification time of
    every folder of the package (a file replaced by an upgrade, a branch switch or an edit changes its folder's). The
    helper adds the files it has loaded (hook_helper.modified)."""
    parts = [sys.executable]
    for folder, dirs, _ in os.walk(package()):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        parts.append(f"{folder}:{os.stat(folder).st_mtime_ns}")
    return "|".join(parts).encode()


def runtime_dir():
    """The runtime dir (tracekit.sdk.autospawn.runtime_dir on POSIX), not created; None when it doesn't exist, isn't ours
    or isn't private (the hook itself says what is wrong with one: its own signer needs it)."""
    d = os.environ.get("TRACEKIT_RUNTIME_DIR")
    if not d and sys.platform == "darwin":
        d = os.path.expanduser("~/Library/Application Support/tracekit/run")
    elif not d:
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        d = os.path.join(xdg, "tracekit") if xdg else f"/tmp/tracekit-{os.getuid()}"
    try:
        st = os.lstat(d)
    except OSError:
        return None
    return d if st.st_uid == os.getuid() and not st.st_mode & 0o077 and os.path.isdir(d) else None


def peer(sock):
    """(pid, uid) of the process at the other end of a unix socket, as the kernel says: SO_PEERCRED on Linux (the
    process that called listen, for a client), LOCAL_PEERPID and LOCAL_PEERCRED on macOS."""
    number = lambda b, signed=False: int.from_bytes(b, sys.byteorder, signed=signed)
    if sys.platform == "darwin":   # struct xucred { u_int version; uid_t uid; ... }
        return number(sock.getsockopt(0, 2, 4), True), number(sock.getsockopt(0, 1, 76)[4:8])
    cred = sock.getsockopt(_socket.SOL_SOCKET, _socket.SO_PEERCRED, 12)   # struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    return number(cred[:4], True), number(cred[4:8])


def lock_holder(d):
    """The pid in the helper's lock file in `d` while some process holds the lock (a non-blocking lock of our own
    fails), else None. The lock is the helper's own: a program that only took the socket's path doesn't hold it."""
    import fcntl
    try:
        fd = os.open(os.path.join(d, LOCK), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            try:
                return int(os.read(fd, 32)) or None
            except ValueError:
                return None
        return None
    finally:
        os.close(fd)


def foreign(d, sock):
    """Why the process at the other end of `sock` (a connection to the socket in `d`) is not the helper: another user's,
    or not the holder of the helper's lock. None when it is."""
    pid, uid = peer(sock)
    if uid != os.getuid():
        return f"{NOT_HELPER} (a process of uid {uid})"
    holder = lock_holder(d)
    if holder != pid:
        return f"{NOT_HELPER} (pid {pid}; the helper's lock is " + (f"held by pid {holder})" if holder else "not held)")
    return None


def blob(b):
    return len(b).to_bytes(4, "big") + b


def read(sock, n):
    out = b""
    while len(out) < n:
        got = sock.recv(n - len(out))
        if not got:
            raise EOFError
        out += got
    return out


def write(fd, data):
    while data:
        data = data[os.write(fd, data):]


def read_stdin():
    out = b""
    while True:
        got = os.read(0, 1 << 20)
        if not got:
            return out
        out += got


def fallback(stdin, argv):
    """FALLBACK, in place of this process when its stdin is unread (None), else as a process of its own given `stdin`."""
    if stdin is None:
        os.execv(argv[0], argv)
    import subprocess
    return subprocess.run(argv, input=stdin).returncode


def note(d, why):
    """Why this call did not go through the helper, for `tracekit doctor`: the last one, with its time."""
    try:
        fd = os.open(os.path.join(d, FALLBACK_NOTE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            write(fd, f"{int(time.time())} {why}\n".encode())
        finally:
            os.close(fd)
    except OSError:
        pass


def start_helper(d):
    marker = os.path.join(d, STARTED)
    try:
        if time.time() - os.stat(marker).st_mtime < RESTART_S:
            return
    except OSError:
        pass
    import subprocess
    code = "import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations.hook_helper import serve; serve()"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    os.close(os.open(marker, flags, 0o600))
    log = os.open(os.path.join(d, LOG), flags, 0o600)
    try:
        subprocess.Popen([sys.executable, "-I", "-c", code, root()], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         start_new_session=True)
    finally:
        os.close(log)


class Fallback(Exception):
    """The call did not reach the helper: its text is why. `stdin`: the payload, when it has been read."""

    def __init__(self, why, stdin=None):
        super().__init__(why)
        self.stdin = stdin


def attempt(d, args):
    """The helper's status for the call, its output written as it comes (None: the helper ended before the status), or
    Fallback."""
    if _socket is None:
        raise Fallback("this Python has no _socket module")
    path = os.path.join(d, SOCK)
    if len(path.encode()) > LIMIT:
        raise Fallback(f"the socket path {path} is longer than {LIMIT} bytes")
    try:
        cwd = os.getcwdb()
    except OSError as e:
        raise Fallback(f"the working directory can't be read ({e.strerror})")
    sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    try:
        sock.settimeout(ACK_S)
        sock.connect(path)
    except OSError as e:   # none running: this call runs as it always did, and the next finds one
        start_helper(d)
        raise Fallback(f"no helper answered ({e.strerror or type(e).__name__}); started one for the next call")
    why = foreign(d, sock)
    if why:
        start_helper(d)   # a helper that starts takes the socket back from the program that took it
        raise Fallback(why)
    umask = os.umask(0)
    os.umask(umask)
    env = b"\0".join(k + b"=" + v for k, v in os.environb.items())
    header = (" ".join(args).encode(), cwd, env, str(umask).encode(), stamp(), (sys.stdout.encoding or "utf-8").encode())
    try:
        sock.sendall(MAGIC + b"".join(map(blob, header)))
        said = read(sock, 1)
    except (OSError, EOFError) as e:   # a timeout too: it has not run the call
        raise Fallback(f"the helper did not accept the call ({type(e).__name__})")
    if said != b"A":
        raise Fallback("the helper is not this Tracekit's (another version or install; it ends, the next call starts "
                       "a current one)" if said == b"S" else "the helper can't enter the working directory"
                       if said == b"F" else "the helper answered something else")
    stdin = read_stdin()
    try:
        sock.settimeout(None)
        sock.sendall(b"G" + blob(stdin))   # from here the call is the helper's: it runs it, and this client never runs it too
    except OSError as e:
        raise Fallback(f"the helper went away before it had the call ({type(e).__name__})", stdin)
    try:
        while True:   # its output as it writes it, then its status
            kind, data = read(sock, 1), read(sock, int.from_bytes(read(sock, 4), "big"))
            if kind == b"x":
                return int(data)
            write(1 if kind == b"o" else 2, data)
    except (OSError, EOFError):
        return None


def main(argv):
    args, fall = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    d = None if os.environ.get(ON) == "0" else runtime_dir()
    if d is None:
        return fallback(None, fall)
    try:
        code = attempt(d, args)
    except Fallback as e:
        note(d, str(e))
        return fallback(e.stdin, fall)
    if code is None:
        write(2, b"[tracekit] the hook helper ended before it answered; the hook did not run to its end\n")
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
