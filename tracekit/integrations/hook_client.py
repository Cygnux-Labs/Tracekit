"""The Claude Code hook as a thin client of a resident helper (tracekit.integrations.hook_helper), so a tool call pays for
a socket round trip instead of a Python start and the hook's imports. `tracekit init --dev --v2` writes it as the hook's
command on macOS and Linux.

Run as `python -S -E hook_client.py [EVENT] -- FALLBACK...` (the file, not -m: it imports only `_socket`, `os`, `sys`
and `time`, which is what makes it start in about 12 ms). It hands the helper what the real hook process has: the
event, the working directory, the environment, the umask, the encoding of its stdout and the stdin payload, and prints
the helper's stdout and stderr as they come and exits with its status. FALLBACK is today's hook command, as an argv.

The listener is checked before anything is sent: the process at the other end of the socket must be the one that holds
the helper's lock (a POSIX record lock on the lock file, whose holder the kernel names: nothing written in the file
counts) and must be this user's. A program that took the socket's path is neither, and the call runs FALLBACK, with a
note that says so.

A call is decided once. The payload is read first, so the helper waits for "go" only as long as sending it takes.
Anything that stops the client before it has said "go" to the helper (no helper, a stale one, a listener that isn't
the helper, a runtime dir that isn't ours, a socket path too long, a working directory that is gone, no answer in
ACK_S, or any error of this client's own) runs FALLBACK in place of this process (exec, with the payload on its stdin)
and writes why to FALLBACK_NOTE in the runtime dir, which `tracekit doctor` reads. TRACEKIT_HOOK_HELPER=0 runs FALLBACK
without a note. After "go" the call is the helper's, which has run it or not, and this client never runs it too: a
helper that ends without answering is a hook that crashed: status 1, which the hook's wrapper turns into a block for a
PreToolUse."""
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
SIGNER_SOCK = "signer.sock"   # autospawn.SOCK, whose path's length decides where the runtime dir is
NOT_HELPER = "a process that isn't Tracekit's helper answered on its socket"


def package():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def root():
    return os.path.dirname(package())


def stamp():
    """What a helper must have started from to answer for this client: the interpreter and the modification time of
    every folder of the package (a file replaced by an upgrade, a branch switch or an edit changes its folder's). The
    helper adds the files it has loaded (hook_helper.modified)."""
    # lean: only the tracekit package is stamped, so an upgraded dependency (regex, re2, cryptography) reaches calls
    # only once the helper restarts (its idle time, `tracekit down`); stamp the loaded modules outside the package too
    # if a dependency upgrade must take effect at once
    parts = [sys.executable]
    for folder, dirs, _ in os.walk(package()):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        parts.append(f"{folder}:{os.stat(folder).st_mtime_ns}")
    return "|".join(parts).encode()


def runtime_dir():
    """The runtime dir as tracekit.sdk.autospawn.runtime_dir finds it on POSIX (the helper's, doctor's and `down`'s),
    with its short dir for one too long for the signer's socket (autospawn._short), not created; None when it doesn't
    exist, isn't ours or isn't private (the hook itself says what is wrong with one: its own signer needs it)."""
    d = os.environ.get("TRACEKIT_RUNTIME_DIR")
    if not d and sys.platform == "darwin":
        d = os.path.expanduser("~/Library/Application Support/tracekit/run")
        if len(os.path.join(d, SIGNER_SOCK).encode()) > LIMIT:
            d = f"/tmp/tk-{os.getuid()}"
    elif not d:
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        d = os.path.join(xdg, "tracekit") if xdg else f"/tmp/tracekit-{os.getuid()}"
    if len(os.path.join(d, SIGNER_SOCK).encode()) > LIMIT:
        import hashlib
        d = f"/tmp/tk-{os.getuid()}.{hashlib.sha256(os.path.realpath(d).encode()).hexdigest()[:12]}"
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
    """The pid of the process that holds the helper's lock in `d`, as the kernel says (F_GETLK: the helper's is a POSIX
    record lock, hook_helper.serve), else None. Nothing written in the file counts, so a program that only took the
    socket's path, whatever it writes there, isn't the holder."""
    import fcntl
    import struct
    try:
        fd = os.open(os.path.join(d, LOCK), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:   # the first lock that a read lock of the whole file would wait for: the helper's write lock
        if sys.platform == "darwin":   # struct flock { off_t l_start, l_len; pid_t l_pid; short l_type, l_whence; }
            _, _, pid, kind, _ = struct.unpack("qqihh", fcntl.fcntl(fd, fcntl.F_GETLK, struct.pack(
                "qqihh", 0, 0, 0, fcntl.F_RDLCK, os.SEEK_SET)))
        else:   # { short l_type, l_whence; off_t l_start, l_len; pid_t l_pid; }, padded to its C size (0q)
            kind, _, _, _, pid = struct.unpack("hhqqi0q", fcntl.fcntl(fd, fcntl.F_GETLK, struct.pack(
                "hhqqi0q", fcntl.F_RDLCK, os.SEEK_SET, 0, 0, 0)))
        return pid if kind != fcntl.F_UNLCK and pid > 0 else None
    except OSError:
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
    """`n` bytes from `sock` (EOFError if it ends first), in a buffer that grows as they come: linear in `n`, and a
    length the peer sent costs nothing until its bytes arrive."""
    out = bytearray()
    while len(out) < n:
        got = sock.recv(min(n - len(out), 1 << 16))
        if not got:
            raise EOFError
        out += got
    return bytes(out)


def write(fd, data):
    while data:
        data = data[os.write(fd, data):]


def read_stdin():
    parts = []
    while True:
        got = os.read(0, 1 << 20)
        if not got:
            return b"".join(parts)
        parts.append(got)


def fallback(stdin, argv, d=None):
    """FALLBACK in place of this process (exec), on this process's stdin while it is unread (None), else on `stdin`, the
    payload it read: from a pipe a child of this one fills, as the harness's pipe, or where no child can be had (a
    process limit) from an unlinked file of its own in runtime dir `d`."""
    if stdin is not None:
        r, w = os.pipe()
        try:
            child = os.fork()
        except OSError:
            os.close(r)
            os.close(w)
            name = os.path.join(d, f"hook-helper.stdin.{os.getpid()}")
            r = os.open(name, os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            os.unlink(name)
            write(r, stdin)
            os.lseek(r, 0, os.SEEK_SET)
        else:
            if child == 0:
                os.close(r)
                try:
                    write(w, stdin)
                finally:
                    os._exit(0)
            os.close(w)
        os.dup2(r, 0)
        os.close(r)
    os.execv(argv[0], argv)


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
    """The call did not reach the helper: its text is why."""


def hand(d, args, stdin, sock):
    """The call, payload `stdin`, handed through unconnected socket `sock` to the helper of runtime dir `d`: returns
    once "go" and the payload are sent (the call is the helper's from there), or Fallback (up to there it isn't)."""
    path = os.path.join(d, SOCK)
    if len(path.encode()) > LIMIT:
        raise Fallback(f"the socket path {path} is longer than {LIMIT} bytes")
    try:
        cwd = os.getcwdb()
    except OSError as e:
        raise Fallback(f"the working directory can't be read ({e.strerror})")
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
    try:
        sock.settimeout(None)
        sock.sendall(b"G" + blob(stdin))
    except OSError as e:   # not all of it was sent, and the helper runs a call only once it has all of it
        raise Fallback(f"the helper went away before it had the call ({type(e).__name__})")


def relay(sock):
    """The helper's status for the call, its output written as it comes; None: the helper ended before its status."""
    try:
        while True:
            kind, data = read(sock, 1), read(sock, int.from_bytes(read(sock, 4), "big"))
            if kind == b"x":
                return int(data)
            write(1 if kind == b"o" else 2, data)
    except Exception:   # the call is the helper's: whatever ends it here, this client never runs it too
        return None


def main(argv):
    args, fall = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    d = None if os.environ.get(ON) == "0" else runtime_dir()
    if d is None:
        return fallback(None, fall)
    stdin = read_stdin()   # first: the helper waits for "go" only while it is sent, never while the harness writes
    sock = None
    try:
        if _socket is None:
            raise Fallback("this Python has no _socket module")
        sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        hand(d, args, stdin, sock)
    except Exception as e:   # before "go" the call isn't the helper's, whatever stopped it: the full hook runs it
        if sock is not None:   # let go first: a helper's child that took the call sees at once that it isn't its own
            sock.close()
        note(d, str(e) if isinstance(e, Fallback) else
             f"the client failed before the helper had the call ({type(e).__name__}: {e})")
        return fallback(stdin, fall, d)
    code = relay(sock)
    if code is None:
        write(2, b"[tracekit] the hook helper ended before it answered; the hook did not run to its end\n")
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
