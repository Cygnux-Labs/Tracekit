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
HANDOFF_S = 1.5   # bounded wait to submit the complete stdin frame after A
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
    """Resolve the same runtime directory as the dev signer, without site imports on Windows."""
    if os.name == "nt":
        # Match autospawn.runtime_dir() with stdlib only: the installed client
        # runs with -S -E, so importing autospawn would require site packages.
        d = os.environ.get("TRACEKIT_RUNTIME_DIR")
        if not d:
            base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
            d = os.path.join(base, "tracekit", "run")
        d = os.path.realpath(os.path.abspath(d))
        os.makedirs(d, mode=0o700, exist_ok=True)
        if not os.path.isdir(d):
            raise OSError("runtime path is not a directory")
        return d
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


HELPER_CODE = "import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations.hook_helper import serve; serve()"   # what start_helper runs, and the whole of a listener's identity


def _same_program(a, b):
    """Whether two paths name one executable: a symlinked interpreter, a stub that execs the real one, or one
    reached by another spelling."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.realpath(a) == os.path.realpath(b)


def _own_exe():
    """This client's own interpreter, as the kernel names it: on macOS `sys.executable` is often a stub that
    execs the framework's real `Python`, and it is that binary a listener's vector names."""
    said = listener_program(os.getpid())
    return said[0] if said and said[0] else sys.executable


def is_helper_vector(argv):
    """Whether `argv` has the shape start_helper starts, whatever install it belongs to: this interpreter run as
    `-I -c HELPER_CODE <root>`. What tells another install's helper from a program that merely holds the lock, so
    the two are treated differently: one is ended and replaced, the other is only refused."""
    return len(argv) == 5 and argv[1] == "-I" and argv[2] == "-c" and argv[3] == HELPER_CODE


END_WAIT_S = 2.0   # how long the client waits for a helper it ended to let its lock go, before starting one


def end_older_helper(d, refused):
    """SIGTERM the listener the client just refused, when it is this user's lock holder, its vector has the helper's
    shape, and it is not this install's helper; then wait, bounded, until it lets the lock go. Its pid, or None.

    Three tests carry the weight, and one of them is a life. `holder == refused` keeps a program that merely
    answered on the socket's path — a stranger — from costing this install's own helper its life: the peer refused
    is the stranger, not the helper behind it. The helper's shape says it is a helper of some install rather than an
    unrelated program. `not is_helper_program` says it is not THIS install's, the only case where ending it is
    right: `serve()` resets its idle clock on every `accept()`, so an older install's helper that the client refuses
    would answer every call and never idle out, and every call would run the full hook for good (about 8.6x slower
    for the session, the review's number). The wait is what makes the replacement happen at all: `start_helper`
    does nothing for RESTART_S after a start, and a helper still ending holds the lock, so a start without the wait
    is lost."""
    import signal
    import time
    if refused is None or refused == os.getpid():
        return None
    try:
        holder = lock_holder(d)   # (its module imports fcntl: no reader and no lock on Windows, where hand never runs)
    except ImportError:
        return None
    if holder != refused:
        return None
    said = listener_program(holder)
    if not said or not said[1] or not is_helper_vector(said[1]) or is_helper_program(*said):
        return None
    try:
        os.kill(holder, signal.SIGTERM)
    except OSError:
        return None
    end = time.monotonic() + END_WAIT_S
    while time.monotonic() < end:
        try:
            if lock_holder(d) != holder:
                break
        except ImportError:
            break
        time.sleep(0.02)
    return holder


def is_helper_program(exe, argv, install_root=None):
    """Whether a listener is this install's helper: kernel-reported executable `exe`, the whole argument vector
    `argv` a process was started with, and the one way start_helper starts it.

    `exe` is compared with this client's own interpreter as the kernel names it, never with `argv[0]`: on macOS
    `argv[0]` is the framework's binary while `sys.executable` is a stub, so comparing those would refuse the real
    helper. `argv[3]` is compared exactly with HELPER_CODE, so a `-c` text that only mentions the import is not
    accepted. The caller reads the vector (listener_program); this decides it, so it holds on every platform.
    """
    root_ = root() if install_root is None else install_root
    if not exe or not is_helper_vector(argv):
        return False
    # exact, not samefile: samefile resolves a relative argv[4] against this client's cwd rather than the
    # listener's, and start_helper always passes the absolute root, so any other spelling is another install
    return _same_program(exe, _own_exe()) and argv[4] == root_


def _darwin_program(pid):
    """(executable, argv) of `pid` from libproc and KERN_PROCARGS2; argv is [] when the kernel's block cannot be
    read (the caller then says nothing about the program).

    The block is argc, then exec_path, then NUL padding, then the argc arguments, then the environment, then
    Apple's own strings: the arguments are words[1:1 + argc] after exec_path, not the last argc words."""
    import ctypes   # (not ctypes.util: finding the library cost about 60 ms a hook call in review)
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    libc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libc.proc_pidpath.restype = ctypes.c_int
    libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    libc.sysctl.restype = ctypes.c_int
    exe_buf = ctypes.create_string_buffer(4096)
    if libc.proc_pidpath(pid, exe_buf, len(exe_buf)) <= 0:
        return None
    exe = exe_buf.value.decode("utf-8", "surrogateescape")
    mib = (ctypes.c_int * 3)(1, 49, pid)   # CTL_KERN, KERN_PROCARGS2
    size = ctypes.c_size_t(0)
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
        return exe, []
    blocked = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, blocked, ctypes.byref(size), None, 0) != 0:
        return exe, []
    data = blocked.raw[:size.value]
    count = int.from_bytes(data[:4], sys.byteorder)
    rest = data[4:]
    rest = rest[rest.find(b"\0"):]   # after exec_path
    rest = rest.lstrip(b"\0")        # the padding the kernel leaves before the arguments
    argv = []
    for _ in range(count):            # exactly argc strings, empties included: an empty argument is an argument
        end = rest.find(b"\0")
        argv.append(rest if end < 0 else rest[:end])
        rest = rest[end + 1:] if end >= 0 else b""
    return exe, [w.decode("utf-8", "surrogateescape") for w in argv]


HAVE_READER = sys.platform == "darwin" or os.path.isdir("/proc/self")   # can this platform read a peer's program


def listener_program(pid):
    """(executable, argv) of process `pid` as the kernel reports it, or None where this platform cannot say
    (Windows, or a process that has gone): the caller then refuses nothing on the program's account."""
    if sys.platform == "darwin":
        try:
            return _darwin_program(pid)
        except (OSError, ValueError):
            return None
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmdline = f.read()
    except OSError:
        return None
    words = cmdline.split(b"\0")
    if words and words[-1] == b"":   # cmdline ends with the last argument's NUL, and only that one is dropped
        words.pop()
    return exe, [w.decode("utf-8", "surrogateescape") for w in words]


def foreign(d, sock):
    """Why the process at the other end of `sock` (a connection to the socket in `d`) is not the helper: another user's,
    or not the holder of the helper's lock. None when it is."""
    pid, uid = peer(sock)
    if uid != os.getuid():
        return f"{NOT_HELPER} (a process of uid {uid})"
    holder = lock_holder(d)
    if holder != pid:
        return f"{NOT_HELPER} (pid {pid}; the helper's lock is " + (f"held by pid {holder})" if holder else "not held)")
    said = listener_program(pid)
    if not HAVE_READER:
        return None   # no reader on this platform (Windows): the uid and lock checks are all there is to go on
    if said is None or not said[1]:
        # a listener can blank its cmdline or hide its own exe (PR_SET_DUMPABLE), so where a reader exists an
        # unreadable program is not the helper; only "no reader here" says nothing
        return f"{NOT_HELPER} (pid {pid}'s program cannot be read)"
    if not is_helper_program(*said):
        return f"{NOT_HELPER} (pid {pid} runs {said[0]}, not this install's helper)"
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
        except (OSError, ValueError):
            os.close(r)
            os.close(w)
            import tempfile
            r, name = tempfile.mkstemp(prefix="hook-helper.stdin.", dir=d)   # a new 0600 file, never one already there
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
        data = f"{int(time.time())} {why}\n".encode()
        path = os.path.join(d, FALLBACK_NOTE)
        if os.name == "nt":
            import tempfile
            fd, tmp = tempfile.mkstemp(dir=d, prefix=FALLBACK_NOTE + ".")
            try:
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            try:
                write(fd, data)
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
    if os.name == "nt":
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "from tracekit.integrations.hook_windows_helper import serve; serve(sys.argv[2])")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if os.path.lexists(marker):
            os.unlink(marker)
        os.close(os.open(marker, flags, 0o600))
        path = os.path.join(d, LOG)
        if os.path.lexists(path):
            os.unlink(path)
        log = os.open(path, flags, 0o600)
        try:
            detached = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            # The broker needs no harness credentials. A worker gets the call's environment only for that call.
            keys = ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA",
                    "TRACEKIT_HOOK_HELPER_IDLE")
            env = {key: os.environ[key] for key in keys if key in os.environ}
            subprocess.Popen([sys.executable, "-I", "-c", code, root(), d], stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log, cwd=d, env=env, close_fds=True, creationflags=detached)
        finally:
            os.close(log)
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    os.close(os.open(marker, flags, 0o600))
    log = os.open(os.path.join(d, LOG), flags, 0o600)
    try:
        subprocess.Popen([sys.executable, "-I", "-c", HELPER_CODE, root()], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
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
        try:
            refused = peer(sock)[0]   # the listener that answered: the only process this call may end
        except OSError:
            refused = None
        if end_older_helper(d, refused):
            # RESTART_S exists so a helper that cannot start is not respawned on every call. This is not that
            # case: the helper just ended was a working one from another install, and its marker would keep every
            # call on the full hook until it ages out (16 s in the review's run, 8 of 8 calls with a replaced
            # interpreter). The start below is wanted, so the marker for the old helper goes.
            try:
                os.unlink(os.path.join(d, STARTED))
            except OSError:
                pass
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
    if os.name == "nt":
        return _windows_main(argv)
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


def _windows_fallback(stdin, argv):
    """Run the original fallback command with binary stdin and inherited environment."""
    try:
        import subprocess
        return subprocess.run(argv, input=stdin, check=False).returncode
    except (ImportError, OSError) as exc:
        try:
            write(2, f"[tracekit] could not run hook fallback ({type(exc).__name__})\n".encode())
        except (OSError, ValueError):
            pass
        return 1


def _windows_main(argv):
    """Windows named-pipe client; imported lazily so the POSIX path stays untouched."""
    args, fall = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    import msvcrt
    for fd in (0, 1, 2):
        try:
            msvcrt.setmode(fd, getattr(os, "O_BINARY", 0))
        except (OSError, ValueError):
            pass
    if os.environ.get(ON) == "0":
        return _windows_fallback(None, fall)
    stdin = read_stdin()
    try:
        d = runtime_dir()
    except OSError as exc:
        write(2, f"[tracekit] Windows hook runtime unavailable ({type(exc).__name__}); running hook directly\n".encode())
        return _windows_fallback(stdin, fall)
    if d is None:
        write(2, b"[tracekit] Windows hook helper unavailable; running hook directly\n")
        return _windows_fallback(stdin, fall)
    if not __package__:
        sys.path.insert(0, root())
    try:
        from tracekit.integrations import hook_windows_pipe, hook_windows_protocol
    except Exception as exc:
        note(d, f"Windows helper client unavailable ({type(exc).__name__})")
        return _windows_fallback(stdin, fall)

    def connect():
        try:
            conn, _ = hook_windows_pipe.verified_connection(d)
            return conn
        except OSError as exc:
            if getattr(exc, "winerror", None) == hook_windows_pipe.ERROR_FILE_NOT_FOUND:
                start_helper(d)
            raise

    def header():
        def utf8(value):
            return value.encode("utf-8", "surrogatepass")

        cwd = utf8(os.getcwd())
        env = b"\0".join(utf8(key) + b"=" + utf8(value) for key, value in os.environ.items())
        encoding = (sys.stdout.encoding or "utf-8").encode("ascii")
        fields = (utf8(" ".join(args)), cwd, env, b"0", stamp(), encoding)
        return MAGIC + b"".join(map(blob, fields))

    def fallback(data):
        return _windows_fallback(data, fall)

    def relay(conn):
        while True:
            kind = hook_windows_protocol.read_exact(conn, 1)
            data = hook_windows_protocol.read_blob(conn)
            if kind == b"x":
                return int(data)
            write(1 if kind == b"o" else 2, data)

    def failed():
        if args and args[0] == "PreToolUse":
            try:
                write(2, b"[tracekit] the Windows hook helper ended before it answered; call blocked\n")
            except (OSError, ValueError):
                pass
            return 2
        try:
            write(2, b"[tracekit] the Windows hook helper ended before it answered; the hook did not run to its end\n")
        except (OSError, ValueError):
            pass
        return 1

    def safe_note(why):
        # Keep useful protocol diagnostics without persisting control characters
        # or unbounded error text.
        why = "".join(ch if ch.isprintable() else " " for ch in str(why))[:240]
        note(d, why)

    return hook_windows_protocol.dispatch(connect, header, stdin, fallback, relay,
                                           safe_note, failed, ACK_S, HANDOFF_S)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
