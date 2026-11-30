"""PROTOTYPE (off unless TRACEKIT_HOOK_HELPER=1): the Claude Code hook as a thin client of a resident helper
(tracekit.integrations.hook_helper), so a tool call pays for a socket round trip instead of a Python start and the
hook's imports.

Run as `python -S -E hook_client.py [EVENT]` (the file, not -m: it imports only `_socket`, `os` and `sys`, which is
what makes it start in about 12 ms). It hands the helper what the real hook process has: the stdin payload, the
argument, the working directory, the environment and the umask, and prints the helper's stdout and stderr and exits
with its status.

Anything that stops it before the helper has said it will run the call (no helper, a stale one, a runtime dir that
isn't ours, a socket path too long) runs today's hook in a process of its own, the same command `tracekit init --dev`
writes, with the payload already read: the call is decided once, either way. After the helper's yes, a helper that
ends without answering is a hook that crashed: status 1, which the hook's wrapper turns into a block for a PreToolUse."""
import _socket
import os
import sys

ON = "TRACEKIT_HOOK_HELPER"
SOCK, MAGIC = "hook-helper.sock", b"TKH1"
ACK_S = 0.5   # how long the helper may take to say it will run the call (a call's own work has its own deadlines)
CODE = ("import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations.claude_code import _entry; "
        "raise SystemExit(_entry(*sys.argv[2:]))")


def package():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def root():
    return os.path.dirname(package())


def stamp():
    """What a helper must have started from to answer for this client: the interpreter and the modification time of
    every folder of the package (a file replaced by an upgrade, a branch switch or an edit changes its folder's)."""
    parts = [sys.executable]
    for root, dirs, _ in os.walk(package()):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        parts.append(f"{root}:{os.stat(root).st_mtime_ns}")
    return "|".join(parts).encode()


def runtime_dir():
    """The runtime dir (tracekit.sdk.autospawn.runtime_dir on POSIX), not created; None when it isn't ours and
    private."""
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
    return subprocess.run([sys.executable, "-I", "-c", CODE, root(), *argv], input=stdin).returncode


def start_helper():
    import subprocess
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from tracekit.integrations.hook_helper import serve; serve()")
    subprocess.Popen([sys.executable, "-I", "-c", code, root()], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def main(argv):
    stdin = b""
    while True:
        got = os.read(0, 1 << 20)
        if not got:
            break
        stdin += got
    if os.environ.get(ON) != "1":
        return fallback(stdin, argv)
    d = runtime_dir()
    path = d and os.path.join(d, SOCK)
    if not path:   # the first call of a runtime dir: the helper makes it, as the dev signer does
        start_helper()
        return fallback(stdin, argv)
    if len(path.encode()) > 103:
        return fallback(stdin, argv)
    sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    try:
        sock.settimeout(ACK_S)
        sock.connect(path)
    except OSError:   # none running: this call runs as it always did, and the next finds one
        start_helper()
        return fallback(stdin, argv)
    umask = os.umask(0)
    os.umask(umask)
    env = b"\0".join(k + b"=" + v for k, v in os.environb.items())
    try:
        sock.sendall(MAGIC + b"".join(map(blob, (" ".join(argv).encode(), os.getcwdb(), env, stdin, str(umask).encode(),
                                                stamp()))))
        if read(sock, 1) != b"A":   # stale (it ends itself), or not ours
            return fallback(stdin, argv)
    except OSError:   # includes a timeout: it has not run the call
        return fallback(stdin, argv)
    except EOFError:
        return fallback(stdin, argv)
    sock.settimeout(None)
    try:
        code, out, err = (read(sock, int.from_bytes(read(sock, 4), "big")) for _ in range(3))
    except (OSError, EOFError):
        write(2, b"[tracekit] the hook helper ended before it answered; the hook did not run to its end\n")
        return 1
    write(1, out)
    write(2, err)
    return int(code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:2]))
