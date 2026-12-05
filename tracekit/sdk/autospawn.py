"""Find or start the same-user dev signer (decision S3).

The runtime dir (0700, ours) holds `signer.lock`, which the signer locks for its whole life before it touches anything
else (the kernel drops the lock when the process dies, so liveness never depends on pids); `spawn.lock`, which a
client holds while it decides whether to start one; `signer.sock`; `endpoint.json` ({"pid", "data_dir", ...}, written
by the signer after it binds; without Unix sockets also the loopback port and token, decision S3) and `signer.log`. A
dev signer whose protocol range ends below this client's (one from before an upgrade) is stopped and replaced, with a
warning; a newer one is refused and left running, so an old client never downgrades it: only `tracekit up --replace`
stops that one.

The data dir is per HOME, the runtime dir per user where it can't be (macOS's /tmp fallback for a long HOME, Linux's
$XDG_RUNTIME_DIR): a client uses the dev signer of its own data dir only, the one whose `data_dir` (hello and
endpoint.json) is this HOME's; a signer from before 1.4 names none, and is this HOME's when this data dir's store is
held. While the runtime dir's signer serves another data dir, this one's runs in the sibling `<runtime dir>-<12 hex of
the data dir's path>` (signer_dir).

Off in system mode and when TRACEKIT_SIGNER is set: an agent must not be able to substitute its own signer there.
"""
import hashlib
import json
import os
import pathlib
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

from tracekit import __version__
from tracekit.client import SYSTEM_CONFIG
from tracekit.locking import lock_file, unlock_file
from tracekit.sdk.client import Incompatible, SignerUnavailable, _default_signer, connect
from tracekit.signer.rpc_schema import RPC_VERSION

SOCK, LOCK, SPAWN_LOCK, ENDPOINT, LOG = "signer.sock", "signer.lock", "spawn.lock", "endpoint.json", "signer.log"
TIMEOUT_S = 10   # how long ensure() waits for a dev signer to answer
START_WAIT_S = 130   # the most ensure() waits in all for a dev signer that says it is starting (a hook waits less)
# -P (3.11+) keeps the working directory off sys.path; before 3.11 it is there, and spawn() makes it the private runtime
# dir. Not -I, which also drops the PYTHONPATH a checkout without an install needs.
PYTHON = [sys.executable, *(["-P"] if sys.version_info >= (3, 11) else [])]
SIGNER_ARGV = [*PYTHON, "-m", "tracekit", "signer", "serve", "--dev"]
_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "LOCALAPPDATA",
        "SYSTEMROOT", "PYTHONPATH")   # SYSTEMROOT: Windows sockets need it


class Hung(SignerUnavailable):
    pass


class _Theirs(Exception):
    """The runtime dir's dev signer serves another data dir: another HOME of this user's."""


def _short(d):
    """`d`, or when its socket path is too long to bind (macOS caps socket paths at 104 bytes) a short dir of its own,
    /tmp/tk-<uid>.<12 hex of its path>: the same for every client and signer given `d`, and never another dir's (a
    side dir is `<dir>-<hex>`)."""
    if not hasattr(socket, "AF_UNIX") or len(os.path.join(d, SOCK).encode()) <= 103:
        return d
    return f"/tmp/tk-{os.getuid()}.{hashlib.sha256(os.path.realpath(d).encode()).hexdigest()[:12]}"


def runtime_dir(create=True):
    """The per-user runtime dir ($TRACEKIT_RUNTIME_DIR overrides; one too long for a socket path gives way to a short
    one of its own, _short), created 0700 (with create=False, OSError while it does not exist); refused unless it is
    ours and private (on POSIX; Windows has no uid, so it relies on the user-only profile ACL as S3 decides)."""
    d = os.environ.get("TRACEKIT_RUNTIME_DIR")
    if not d and os.name == "nt":
        d = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/AppData/Local"), "tracekit", "run")
    elif not d and sys.platform == "darwin":
        d = os.path.expanduser("~/Library/Application Support/tracekit/run")
        if len(os.path.join(d, SOCK).encode()) > 103:   # macOS caps socket paths at 104 bytes
            d = f"/tmp/tk-{os.getuid()}"
    elif not d:
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        d = os.path.join(xdg, "tracekit") if xdg else f"/tmp/tracekit-{os.getuid()}"
    return _private(_short(d), create)


_MADE = {}   # dir this process has already made 0700, with the (st_dev, st_ino) it had then


def _private(d, create):
    """`d`, created 0700 with `create`, once it is a directory that is ours and private."""
    if create:
        # makedirs is a stat and a syscall, the bulk of a runtime-dir lookup, and the hook asks for one
        # three times in a call: once this process has made `d` 0700, only a different inode (removed and
        # remade, or replaced by something else) is made again. The owner and mode check below still runs
        # on every call, so a directory that stops being ours is still refused.
        keep = _MADE.get(d)
        try:
            st = os.lstat(d)
        except OSError:
            st = None
        if keep is None or st is None or (st.st_dev, st.st_ino) != keep:
            os.makedirs(d, 0o700, exist_ok=True)
            st = os.lstat(d)
    else:
        st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077):
        raise SignerUnavailable(f"{d} must be a directory owned by you with mode 0700 (chmod 700 {d}, or point "
                                "TRACEKIT_RUNTIME_DIR at a folder you own)")
    if create:
        _MADE[d] = (st.st_dev, st.st_ino)
    return d


def data_dir():
    """The dev signer's data dir (keys and store) for this HOME; the signer's dev_data_dir creates it."""
    if os.name == "nt":
        return os.path.join(os.environ["LOCALAPPDATA"], "tracekit")
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/tracekit/data")
    return os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "tracekit")


def _side(d):
    """This data dir's own sibling of runtime dir `d`: short, as macOS caps socket paths."""
    return _short(f"{d}-{hashlib.sha256(os.path.realpath(data_dir()).encode()).hexdigest()[:12]}")


def _ours(published):
    """Whether data dir `published` (a signer's) is this HOME's."""
    return os.path.realpath(str(published)) == os.path.realpath(data_dir())


def _theirs(d):
    """Whether the live dev signer of runtime dir `d` serves another data dir than this HOME's. One still starting
    (no endpoint.json yet) isn't known to; one from before 1.4 names none, and holds this data dir's store if it is
    this HOME's."""
    try:
        with open(os.path.join(d, ENDPOINT)) as f:
            ep = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(ep, dict) or not _held(os.path.join(d, LOCK)):
        return False
    return not _ours(ep["data_dir"]) if "data_dir" in ep else not _held(os.path.join(data_dir(), "store", "lock"))


def own_runtime_dirs():
    """(the runtime dirs that exist and provably hold this HOME's dev signer's files, the per-user one when it exists
    and that can't be told), for `tracekit uninstall`. Provably: this data dir's own sibling (_side, named after it),
    and the per-user one when it is inside this HOME or the endpoint.json in it names this data dir. Two HOMEs share
    the per-user one elsewhere ($XDG_RUNTIME_DIR/tracekit, macOS's /tmp/tk-<uid>), and a stopped signer may leave no
    endpoint.json: then it is the second, unless its endpoint.json names another HOME's data dir."""
    try:
        d = runtime_dir(create=False)
    except (OSError, SignerUnavailable):
        return [], None
    try:
        with open(os.path.join(d, ENDPOINT)) as f:
            named = json.load(f)["data_dir"]
    except (OSError, ValueError, KeyError, TypeError):   # none (no signer runs there now) or unreadable
        named = None
    mine = os.path.realpath(d).startswith(os.path.realpath(os.path.expanduser("~")) + os.sep) or \
        named is not None and _ours(named)
    return [x for x in [d] * mine + [_side(d)] if os.path.isdir(x)], d if not mine and named is None else None


def signer_dir(create=True):
    """The runtime dir of this HOME's dev signer: the per-user one, or its sibling (_side) while this data dir's
    signer runs there or the per-user one's serves another data dir."""
    d = runtime_dir(create)
    side = _side(d)
    return _private(side, create) if _held(os.path.join(side, LOCK)) or _theirs(d) else d


def _held(path):
    """True while some process holds the lock on `path`."""
    if not os.path.exists(path):   # its holder creates it first
        return False
    with open(path, "a") as f:
        try:
            lock_file(f, blocking=False)
        except OSError:
            return True
        unlock_file(f)
        return False


def address(d):
    """(path, token) for `connect` to the dev signer of runtime dir `d`: its Unix socket, or where there are none the
    loopback port and token it published in endpoint.json, which must be ours and private. OSError or ValueError while
    nothing is published."""
    if hasattr(socket, "AF_UNIX"):
        return os.path.join(d, SOCK), None
    with open(os.path.join(d, ENDPOINT)) as f:
        st = os.fstat(f.fileno())
        if os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077):
            raise SignerUnavailable(f"{f.name} must be owned by you and readable by no one else")
        ep = json.load(f)
    if not isinstance(ep, dict) or not isinstance(ep.get("port"), int) or not isinstance(ep.get("token"), str):
        raise ValueError(f"{f.name} has no port and token yet")
    return f"tcp://127.0.0.1:{ep['port']}", ep["token"]


def _try(d):
    """A connection to the dev signer of runtime dir `d`, or None while none answers. _Theirs when it serves another
    data dir than this HOME's."""
    try:
        path, token = address(d)
    except (OSError, ValueError):
        return None
    try:
        conn = connect(path, token=token)
    except SignerUnavailable:
        return None
    except Incompatible:
        if _theirs(d):   # another HOME's: never stopped or refused for this one
            raise _Theirs() from None
        raise
    if "data_dir" in conn[2] and not _ours(conn[2]["data_dir"]):
        conn[0].close()
        raise _Theirs()
    return conn


def _published(d):
    """endpoint.json's fields, {} while there is none."""
    try:
        with open(os.path.join(d, ENDPOINT)) as f:
            ep = json.load(f)
    except (OSError, ValueError):
        return {}
    return ep if isinstance(ep, dict) else {}


def _pid(d, published=None):
    """endpoint.json's pid (of `published`, a read of it, when given); None while it names none, or one no signal may
    go to: 0 and a negative pid signal a process group or every process of the user, and 1 is init."""
    pid = (_published(d) if published is None else published).get("pid")
    return pid if type(pid) is int and pid > 1 else None


def environ():
    """What a process this one starts for the dev signer's sake inherits: the few variables it needs and TRACEKIT_*."""
    return {k: v for k, v in os.environ.items() if k in _ENV or k.startswith(("LC_", "TRACEKIT_"))}


def _env(d):
    env = environ()
    env["TRACEKIT_RUNTIME_DIR"] = d
    return env


def _starts_ours(d):
    """True when the signer spawn(d) starts would serve this client. Not when `python -m tracekit` there runs an older
    Tracekit than this process imports (a checkout over an older install, a downgrade under a running process): that
    signer would be refused too, and every client would stop the shared one again."""
    try:
        lo, hi = map(int, subprocess.run([*PYTHON, "-c", "from tracekit.signer.rpc_schema import RPC_MIN, RPC_VERSION; "
                                          "print(RPC_MIN, RPC_VERSION)"], capture_output=True, text=True, cwd=d,
                                         env=_env(d), timeout=30, check=True).stdout.split())
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    return lo <= RPC_VERSION <= hi


def spawn(d):
    """Start a detached `tracekit signer serve --dev` for runtime dir `d`."""
    env = _env(d)
    with open(os.path.join(d, LOG), "ab") as log:
        p = subprocess.Popen(SIGNER_ARGV, stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=d, env=env,
                             start_new_session=True, umask=0o077)
    threading.Thread(target=p.wait, daemon=True).start()   # reap it if it exits while we live
    return p


def ensure(wait=True, timeout=TIMEOUT_S, start_wait=START_WAIT_S):
    """A connection (socket, rfile, hello) to a compatible dev signer of this HOME's data dir, starting one if none
    runs. With wait=False, None once a new signer has been started. Raises Incompatible, Hung or SignerUnavailable.
    `timeout`: how long it waits for a signer to answer; `start_wait`: how long in all, while the signer says it is
    starting (_starting), and never past it."""
    timeout = min(timeout, start_wait)
    if os.environ.get("TRACEKIT_SIGNER") or os.path.exists(SYSTEM_CONFIG):
        raise SignerUnavailable("dev auto-spawn is off when TRACEKIT_SIGNER is set or in system mode")
    d = signer_dir()
    try:
        return _ensure(d, wait, timeout, start_wait)
    except _Theirs:   # another HOME's signer took the runtime dir meanwhile
        return _ensure(_private(_side(d), True), wait, timeout, start_wait)


def _ensure(d, wait, timeout, start_wait=START_WAIT_S):
    lock, begun = os.path.join(d, LOCK), time.monotonic()
    try:
        conn = _try(d)
    except Incompatible as e:
        if not e.older:
            raise
        conn = None
    if conn:
        return conn
    with open(os.path.join(d, SPAWN_LOCK), "a") as spawn_lock:
        lock_file(spawn_lock)
        try:
            conn = _try(d)
        except Incompatible as e:
            if not e.older:   # newer than this client: an old client never downgrades it
                raise
            if not _starts_ours(d):
                raise Incompatible(f"{e}. `{sys.executable} -m tracekit` runs an older Tracekit than this process "
                                   "imports: install this version") from None
            print(f"tracekit: stopped the dev signer from an older Tracekit (pid {down(timeout, d, show_log=False)}) "
                  f"to start this one's ({__version__})", file=sys.stderr)
            conn = None
        if conn:
            return conn
        p, deadline = None, time.monotonic() + timeout
        while True:
            # nothing alive (or the signer that was stopping has exited): whatever is left belongs to a dead signer
            if p is None and not _held(lock):
                for f in (os.path.join(d, SOCK), os.path.join(d, ENDPOINT)):
                    pathlib.Path(f).unlink(missing_ok=True)
                p, deadline = spawn(d), time.monotonic() + timeout
                if not wait:   # once it holds signer.lock, so a `tracekit down` straight after finds it starting
                    while not _held(lock) and p.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.02)
                    return None
            conn = _try(d)
            if conn:
                return conn
            exited = p is not None and p.poll() is not None
            now = time.monotonic()
            if now > deadline and (now > begun + start_wait or not _starting(d)) or (exited and not _held(lock)):
                break
            time.sleep(0.02)

    if _held(lock):
        log = os.path.join(d, LOG)
        if p is not None and p.poll() is None:
            raise Hung(f"a dev signer (pid {p.pid}) was still starting after {timeout}s; see {log}")
        raise Hung(f"a dev signer (pid {_pid(d)}) holds {lock} but does not answer; see {log}")
    raise SignerUnavailable(f"the dev signer did not start ({_last_line(os.path.join(d, LOG))}); see "
                            f"{os.path.join(d, LOG)}")


def _starting(d):
    """Whether the dev signer of runtime dir `d` is still starting (reading its store and rebuilding run state, which
    takes seconds for long runs): it holds signer.lock and its log's last start line is STARTING, not SERVING
    (serve_dev)."""
    tail = _tail(os.path.join(d, LOG)) or ""
    return _held(os.path.join(d, LOCK)) and tail.rfind("STARTING pid ") > tail.rfind("SERVING pid ")


def _tail(path, size=4096):
    """The last `size` bytes of a signer's log, as text; None when it can't be read."""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - size))
            return f.read().decode("utf-8", "replace").strip()
    except OSError:
        return None


def _last_line(path):
    """The last line of a signer's log: the reason it gave for exiting."""
    tail = _tail(path)
    return "no log" if tail is None else (tail.splitlines() or ["no output"])[-1][:512]


def down(timeout=10, d=None, show_log=True):
    """Stop this HOME's dev signer, or the one of runtime dir `d` (SIGTERM to the pid in endpoint.json while it holds
    signer.lock). Its pid, or None. One that doesn't stop is Hung, ending with the end of its log when `show_log` (the
    stacks it wrote there; a hook replacing it leaves them out of what the agent reads)."""
    d = d or signer_dir()
    lock = os.path.join(d, LOCK)
    # one still starting (`tracekit up` without --wait) publishes its pid once started: given as long as ensure() gives it
    # while endpoint.json isn't there yet; one that published a pid no signal may go to gets `timeout`
    begun = time.monotonic()
    while (pid := _pid(d, published := _published(d))) is None:
        if not _held(lock):
            return None
        if time.monotonic() > begun + (timeout if published else max(timeout, START_WAIT_S)):
            raise Hung(f"a dev signer holds {lock} but never published {ENDPOINT}; see {os.path.join(d, LOG)}")
        time.sleep(0.05)
    if not _held(lock):   # the endpoint of a signer that has exited
        return None
    # read before it unpublishes on stopping
    stacks = _published(d).get("stacks") == "SIGUSR1" and hasattr(signal, "SIGUSR1")
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + timeout
    while _held(lock):
        if os.name == "posix":   # on Windows, signal 0 is CTRL_C_EVENT
            try:
                os.kill(pid, 0)
            except (ProcessLookupError, PermissionError):   # it has exited: the lock is a signer's started since
                return pid
        if time.monotonic() > deadline:
            log = os.path.join(d, LOG)
            # where it is stuck: every thread's stack, which it writes to its stderr; not to a pid its endpoint no
            # longer names, which may be another process's by now
            if show_log and stacks and _pid(d) in (pid, None):   # None: a stop that hangs after unpublishing
                try:
                    os.kill(pid, signal.SIGUSR1)
                except ProcessLookupError:   # it has just exited
                    pass
                time.sleep(0.5)
            tail = _tail(log, 16384) or ""
            start = tail.rfind("SERVING pid ")   # a foreground signer logs elsewhere: this log is another's
            if not show_log or start >= 0 and tail[start:].split("\n", 1)[0].strip() != f"SERVING pid {pid}":
                raise Hung(f"the dev signer (pid {pid}) did not stop within {timeout}s; see {log}")
            raise Hung(f"the dev signer (pid {pid}) did not stop within {timeout}s; the end of {log}:\n"
                       f"{tail or 'nothing'}")
        time.sleep(0.05)
    return pid


def status():
    """The v2 signer section of `tracekit status`: of the signer a client here uses ($TRACEKIT_SIGNER, in system mode
    the one the root-owned config names, else the dev signer). Starts and creates nothing."""
    path, token, dev = None, None, False
    try:
        path = _default_signer()
        if not path:
            dev = True
            d = signer_dir(create=False)
            path = os.path.join(d, SOCK if hasattr(socket, "AF_UNIX") else ENDPOINT)
            path, token = address(d)
        sock, _, hello = connect(path, token=token)
    except (SignerUnavailable, Incompatible, OSError, ValueError) as e:
        # a dev signer not started yet has no runtime dir or no socket in it: say how it starts, not the missing file
        # (a runtime dir refused for its owner or mode keeps that error)
        unstarted = dev and not isinstance(e, Incompatible) and (
            isinstance(e, FileNotFoundError) or path is not None and not os.path.exists(path))
        return {"socket": path, "dev": dev, "running": isinstance(e, Incompatible),
                "error": "not started: the dev signer starts at an agent's first call, or with `tracekit up`"
                if unstarted else str(e)}
    sock.close()
    return {"socket": path, "dev": dev, "running": True, **hello}
