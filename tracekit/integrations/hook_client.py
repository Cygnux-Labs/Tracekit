"""The Claude Code hook as a thin client of a resident helper (tracekit.integrations.hook_helper), so a tool call pays for
a socket round trip instead of a Python start and the hook's imports. `tracekit init --dev --v2` writes it as the hook's
command on macOS and Linux.

Run as `python -S -E hook_client.py [EVENT] -- FALLBACK...` (the file, not -m: it imports only `_socket`, `os`, `sys`
and `time`, which is what makes it start in about 12 ms). It hands the helper what the real hook process has: the stdin
payload, the event, the working directory, the environment, the umask and the encoding of its stdout, and prints the
helper's stdout and stderr and exits with its status. FALLBACK is today's hook command, as an argv.

A call is decided once. Anything that stops the client before it has said "go" to the helper (no helper, a stale one, a
runtime dir that isn't ours, a socket path too long, no answer in ACK_S) runs FALLBACK, a process of its own with the
payload already read, and writes why to FALLBACK_NOTE in the runtime dir, which `tracekit doctor` reads. TRACEKIT_HOOK_HELPER=0
runs FALLBACK without a note. After "go" the call is the helper's, which has run it or not; a helper that ends without
answering is a hook that crashed: status 1, which the hook's wrapper turns into a block for a PreToolUse."""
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
MAGIC = b"TKH3"
ACK_S = 0.5   # how long the helper may take to say it will run the call (a call's own work has its own deadlines)
RESTART_S = 30   # a helper that was started less than this ago is not started again: one that can't start isn't forked per call
LIMIT = 103   # macOS caps a socket path at 104 bytes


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


def fallback(stdin, argv):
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
    """The call did not reach the helper: its text is why."""


def attempt(d, args, stdin):
    """The helper's status for the call, its output written as it comes (None: the helper ended before the status), or
    Fallback."""
    if _socket is None:
        raise Fallback("this Python has no _socket module")
    path = os.path.join(d, SOCK)
    if len(path.encode()) > LIMIT:
        raise Fallback(f"the socket path {path} is longer than {LIMIT} bytes")
    sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    try:
        sock.settimeout(ACK_S)
        sock.connect(path)
    except OSError as e:   # none running: this call runs as it always did, and the next finds one
        start_helper(d)
        raise Fallback(f"no helper answered ({e.strerror or type(e).__name__}); started one for the next call")
    umask = os.umask(0)
    os.umask(umask)
    env = b"\0".join(k + b"=" + v for k, v in os.environb.items())
    request = (" ".join(args).encode(), os.getcwdb(), env, stdin, str(umask).encode(), stamp(),
               (sys.stdout.encoding or "utf-8").encode())
    try:
        sock.sendall(MAGIC + b"".join(map(blob, request)))
        said = read(sock, 1)
    except (OSError, EOFError) as e:   # a timeout too: it has not run the call
        raise Fallback(f"the helper did not accept the call ({type(e).__name__})")
    if said != b"A":
        raise Fallback("the helper is not this Tracekit's (another version or install; it ends, the next call starts "
                       "a current one)" if said == b"S" else "the helper answered something else")
    try:
        sock.sendall(b"G")   # from here the call is the helper's: it runs it, and this client never runs it too
        sock.settimeout(None)
        while True:   # its output as it writes it, then its status
            kind, data = read(sock, 1), read(sock, int.from_bytes(read(sock, 4), "big"))
            if kind == b"x":
                return int(data)
            write(1 if kind == b"o" else 2, data)
    except (OSError, EOFError):
        return None


def main(argv):
    args, fall = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    stdin = b""
    while True:
        got = os.read(0, 1 << 20)
        if not got:
            break
        stdin += got
    if os.environ.get(ON) == "0":
        return fallback(stdin, fall)
    d = runtime_dir()
    if d is None:
        return fallback(stdin, fall)
    try:
        code = attempt(d, args, stdin)
    except Fallback as e:
        note(d, str(e))
        return fallback(stdin, fall)
    if code is None:
        write(2, b"[tracekit] the hook helper ended before it answered; the hook did not run to its end\n")
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
