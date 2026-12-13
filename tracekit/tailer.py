"""L1 transcript tailer (04-design §6): follows one Claude Code session transcript and reports it to the signer.

    python -I -m tracekit.tailer   (started by the v2 hook at the run's first event; the run handle comes on stdin as
                                    JSON: {"run_id", "run_token", "path", "until"?, "offsets"?, "digests"?,
                                    "progress"?, "lock"?})

`offsets` ({path: offset}): where to start reading the session's transcripts: {path: 0} for a new session; for a later
run (an idle close, a resumed session, a session that goes on after SessionEnd), where the hook measured them, as the
lines before are an earlier run's.

Dev mode: a detached process of the agent's own user, which exits once the hook's session state (`until`) is gone
(SessionEnd). It holds the run's tailer lock (`lock`, a file the hook locked and handed it as an open descriptor) for
its life, and appends [transcript, offset, digest] to its progress log (`progress`, which the hook begins with
{"offsets": the run's first tailer's}) after each line it reports: the offset just past that line, and the sha256 of the
transcript's bytes before it (and its message id, when the line carried the message's usage). A hook that finds the lock
free while the run is open starts a new tailer from there (`offsets`, with `digests` to check each transcript's bytes
already read against): after a signed tailer_lost gap, as the tailer stopped without a word (killed, or it failed before
it could report), or with none when it parked itself (`"parked"`, the log's last line) after IDLE_TAILER_S without a new
line. A tailer that ends for good (the run ended, SessionEnd, or a loss it reported) removes its lock and log first.
System mode (`tracekit init --v2`): run through sudo as the tracekit-tailer user, which reads the agent's
~/.claude/projects through an ACL and nothing of the signer's. It calls the signer as its own uid with a token the hook
delegated (`delegate_run`), and signer.yaml lets that uid call only model_event, state_write, tailer_lost,
tailer_heartbeat and status.

The transcript is opened once, with O_NOFOLLOW, and must be a regular file of the agent's uid (the root-owned system
config names the agent; dev mode: our own uid); the fd is kept. On every wake (inotify on the transcript's directory on
Linux, else a poll) its size may not go backwards, the path must still be that same file, of that uid, and each new
complete line must be a JSON object; the bytes already read may not have changed (hashed again once the file's ctime
has moved: on every wake while that takes under CHEAP_S, else once a hundred rehashes' time has passed, at most
CHECK_S, so an edit to a transcript over about 25 MB is caught that late, after the lines written meanwhile; and once
the file has been still for a second, on the last wake, before any line is reported, and once more when the signer
says the run ended). Otherwise the tailer sends `tailer_lost` (the signer writes the signed gap, the tailer never
writes one) and exits; so does any other failure, naming its type.
Every assistant line (Claude Code writes one per content block: thinking, text, tool use) becomes a model_event response
(exchange id: the message id; a tool_use line's tool uses with the digest of their arguments as reconciliation compares
them, reconcile.compared, and the tool results sent since the last one); a user prompt becomes a model_event request. A
message's final usage (input, output, cache-read and cache-write tokens, as the LLM gateway records them: a line with a
stop_reason) goes on the last of its lines a wake reads, once per message id in the run: a restarted tailer reads the
ids already signed from the progress log. Each carries the digest of the line as read, {"transcript": "main" or the subagent file's name, "entry":
the whole line, its cwd, isMeta, isSidechain and isCompactSummary included}, which the signer publishes as a salted
commitment, and that as its `body` when the signer keeps content (the content vault, docs/privacy.md); without the vault
the text stays in the transcript. A rate limit (quota_exceeded with retry_after_ms) sends the line again once it has
passed.
It exits once the signer says the run is over, or (dev mode) once `until` is gone. A transcript that never
appears (by SessionEnd) or cannot be reached, and a tailer with no progress log (system mode) that stops after
IDLE_TAILER_S without a new line, are a tailer_lost too. Every HEARTBEAT_S a system mode tailer sends `tailer_heartbeat` (a dev one, which holds its lock, sends none; another
refusal, e.g. a quota, is tried again at the next); a tailer that is killed stops them, and the signer writes the
tailer_lost gap itself (a signer that does not know the call, or a token not granted it, just gets none).
The session's subagents' transcripts (<session>/subagents/agent-*.jsonl, next to the session's, and a workflow's agents'
in <session>/subagents/workflows/<workflow>/) are followed the same way, with the same checks, from the wake they
appear on: a call one of them makes is decided under the session's run.
"""
import ctypes
import hashlib
import io
import json
import os
import select
import stat
import sys
import time
import uuid

from tracekit.client import system_config
from tracekit.format.canon import event_hash
from tracekit.hook import transcript_entries
from tracekit.sdk.client import Client, RunHandle, SignerUnavailable, VaultBody
from tracekit.signer.reconcile import compared
from tracekit.signer.rpc_schema import RPCError
from tracekit.signer.service import HEARTBEAT_S, IDLE_S
from tracekit.usage import from_anthropic

POLL_S = 1.0
CHECK_S = 30   # the longest a changing transcript's bytes already read go without being hashed again
CHEAP_S = 0.01   # a rehash that took less is done on every wake that sees the file changed
# lean: twice the signer's default run idle timeout, so a quiet run has closed before a tailer no hook resumes (system
# mode) gives up on it; ask the signer for the run's state instead if signers run with a longer idle_s
IDLE_TAILER_S = 2 * IDLE_S
ENDED = ("run_closed", "unknown_run", "run_token_invalid")
IN_EVENTS = 0x2 | 0x4 | 0x40 | 0x80 | 0x100 | 0x200   # MODIFY, ATTRIB, MOVED_FROM, MOVED_TO, CREATE, DELETE


class Lost(Exception):
    pass


def _open(path, uid):
    """The transcript, kept open; None while it does not exist (Claude Code may create it only after SessionStart)."""
    try:   # O_NONBLOCK: a FIFO put in its place must not block the open
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:   # e.g. EACCES: no read access, or no search on a directory above it
        raise Lost(f"cannot open the transcript: {e.strerror}") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
        os.close(fd)
        raise Lost(f"the transcript is not a regular file of uid {uid}")
    return os.fdopen(fd, "rb")


def _check(f, path, uid, off):
    st = os.fstat(f.fileno())
    if st.st_size < off:
        raise Lost(f"the transcript shrank to {st.st_size} bytes (truncated)")
    if st.st_uid != uid:
        raise Lost(f"the transcript's owner changed to uid {st.st_uid}")
    try:
        now = os.lstat(path)
    except OSError as e:
        raise Lost(f"the transcript path is gone: {e.strerror}") from None
    if stat.S_ISLNK(now.st_mode):
        raise Lost("a symlink replaced the transcript")
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        raise Lost("another file replaced the transcript")


def _sha256(f, n, h=None):
    """`h` (a new sha256) updated with the transcript's first n bytes."""
    h = h or hashlib.sha256()
    f.seek(0)
    while n > 0 and (b := f.read(min(n, 1 << 20))):
        h.update(b)
        n -= len(b)
    return h


def _waiter(path):
    """wait(): returns on a change in the transcript's directory (inotify, Linux) or after POLL_S."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    except (OSError, AttributeError):   # no inotify here
        fd = -1
    if fd >= 0 and libc.inotify_add_watch(fd, os.fsencode(os.path.dirname(os.path.abspath(path))), IN_EVENTS) < 0:
        os.close(fd)
        fd = -1
    if fd < 0:
        return lambda: time.sleep(POLL_S)

    def wait():
        if select.select([fd], [], [], POLL_S)[0]:
            os.read(fd, 65536)
    return wait


class _Sender:
    """The tailer's model_events, on an event stream of its own: a line the signer rate-limits (quota_exceeded with
    retry_after_ms) is sent again with the same client_seq once that has passed, which leaves no client_counter_gap.
    `body(read)`: the line's body when the signer keeps content (`status()`: its status answer; VaultBody). `signed`:
    the message ids whose usage the run's tailers signed."""

    def __init__(self, run, status=None, signed=()):
        self.run, self.vault, self.stream, self.seq = run, VaultBody(status) if status else None, uuid.uuid4().hex, 0
        self.signed = set(signed)

    def body(self, read):
        return self.vault(read) if self.vault else {}

    def __call__(self, **fields):
        while True:
            try:
                out = self.run.call("model_event", stream=self.stream, client_seq=self.seq, **fields)
            except RPCError as x:
                if x.code == "quota_exceeded" and x.retry_after_ms is not None:
                    time.sleep(min(x.retry_after_ms, 5000) / 1000)
                    continue
                self.seq += 1
                raise
            except SignerUnavailable:   # the signer may have it: the next event takes the next value
                self.seq += 1
                raise
            self.seq += 1
            return out


def _mid(e):
    """The message id of an assistant line; None for any other line, or one that is no JSON object."""
    msg = e.get("message") if isinstance(e, dict) and e.get("type") == "assistant" else None
    return msg.get("id") if isinstance(msg, dict) and isinstance(msg.get("id"), str) else None


def _report(send, e, sent, name="main", last=True):
    """The model_event of one transcript entry, if it has one (`send`, a _Sender); `sent` collects tool result ids
    between responses; `name`: the transcript it came from; `last`: no line of the same message follows it in what
    this wake read. -> whether it sent one: the message id whose usage it signed, else True."""
    msg = e.get("message") if isinstance(e.get("message"), dict) else {}
    content = msg.get("content")
    blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
    read = {"transcript": name, "entry": e}
    if e.get("type") == "assistant" and blocks:
        uses = [b for b in blocks if b.get("type") == "tool_use"]
        mid = _mid(e)
        # Claude Code writes a line per content block, each with the message's usage: it is signed once, on the
        # message's last line this wake read, never again for that id in the run (a subagent's transcript opens with a
        # copy of the message that started it). Only a line with a stop_reason holds the turn's final counts: one
        # written while the turn streamed has none, and its output so far. A turn that stopped for a tool use is
        # signed on a tool_use line, so the viewer's model line names its calls even when a read ends before them.
        # `<synthetic>`: Claude Code's stand-in for a call that failed
        # lean: a turn none of whose lines has a stop_reason is not signed (an interrupted one: 17 of 88,119 messages
        # in two weeks; the Claude Code builds that wrote none at all, 68,094 of 173,997 in 120 days); sign its last
        # line once the next turn starts if those must count as signed
        stop, usage = msg.get("stop_reason"), None
        if mid and last and stop and (uses or stop != "tool_use") and mid not in send.signed and \
                msg.get("model") != "<synthetic>":
            usage = {k: v for k, v in (from_anthropic(msg.get("usage")) or {}).items() if v is not None}
        send(provider="anthropic", model=str(msg.get("model") or "unknown")[:128], phase="response",
             **({"exchange_id": msg.get("id")} if uses or mid is not None else {}), content_digest=event_hash(read),
             **({"usage": usage} if usage else {}),
             **send.body(read), **({"tool_uses": [{"id": b.get("id"), "name": b.get("name"), "executed_by": "client",
                                                   "args_source": "parsed",
                                                   "args_digest": event_hash({"tool": b.get("name"), "args": compared(
                                                      b.get("name"), b.get("input"))})}
                                                  for b in uses], "tool_results_sent": list(sent)} if uses else {}))
        if uses:
            sent.clear()
        if usage:
            send.signed.add(mid)
            return mid
        return True
    if e.get("type") != "user":
        return False
    said = isinstance(content, str) or any(b.get("type") == "text" for b in blocks)
    if said:
        send(provider="anthropic", model="unknown", phase="request", exchange_id=e.get("uuid"),
             content_digest=event_hash(read), **send.body(read))
    sent += [b.get("tool_use_id") for b in blocks if b.get("type") == "tool_result"]
    return said


class _Transcript:
    """One transcript being followed: its kept file, how far it was read, and the digest of the bytes before that
    (`digest`: the hex sha256 those bytes must have, from a stopped tailer's progress log)."""

    def __init__(self, path, name="main", off=0, digest=None):
        self.path, self.name, self.f, self.off, self.sent, self.digest = path, name, None, off, [], digest
        # the bytes before `off`; the ctime they were last checked at, when (monotonic), and how long that took
        self.read, self.checked, self.at, self.cost = hashlib.sha256(), None, None, 0.0


def _listed(*dirs):
    """The sorted names in the last of `dirs`, none of which may be a symlink; none while one does not exist or is no
    directory."""
    try:
        for p in dirs:
            if stat.S_ISLNK(os.lstat(p).st_mode):
                raise Lost(f"a symlink is in place of {p}")
        return sorted(os.listdir(dirs[-1]))
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as e:
        raise Lost(f"cannot list the subagent transcripts: {e.strerror}") from None


def _subagents(path):
    """The paths of the session's subagent transcripts: Claude Code writes them to <session>/subagents/agent-*.jsonl,
    and those of a workflow's agents to <session>/subagents/workflows/<workflow>/agent-*.jsonl."""
    d = os.path.join(os.path.splitext(path)[0], "subagents")
    w = os.path.join(d, "workflows")
    found = [os.path.join(d, n) for n in _listed(os.path.dirname(d), d)]
    found += [os.path.join(w, x, n) for x in _listed(w) for n in _listed(os.path.join(w, x))]
    return [p for p in found if os.path.basename(p).startswith("agent-") and p.endswith(".jsonl")]


def _verify(t, uid, last=False):
    """Open transcript t once it exists, and check it (_check) and the bytes it already read: hashed again once its
    ctime moved, on every wake while that is cheap (under CHEAP_S), else once a hundred rehashes' time has passed (at
    most CHECK_S), once it has been still for a second, and on the tailer's last wake (`last`). -> whether it is open."""
    if t.f is None:
        t.f = _open(t.path, uid)
        if t.f is None:
            return False
        began = time.thread_time()   # CPU time: a busy machine (or agent) doesn't make a rehash look costly
        _sha256(t.f, t.off, t.read)   # an earlier run's lines, from here on checked as the ones it reads
        t.at, t.cost = time.monotonic(), time.thread_time() - began
        if t.digest is not None and t.read.hexdigest() != t.digest:
            raise Lost("a line already read changed in place while no tailer ran")
    _check(t.f, t.path, uid, t.off)
    ctime = os.fstat(t.f.fileno()).st_ctime_ns   # any write moves it, and no user can set it back
    # a ctime under a second old may not move for a change in the same clock tick: checked again once it is older
    still = time.time_ns() - ctime > 1_000_000_000
    if ctime != t.checked and (still or last or t.cost < CHEAP_S or time.monotonic() - t.at >= min(CHECK_S,
                                                                                                    100 * t.cost)):
        # lean: a transcript over about 25 MB (0.3 s to hash 816 MB) is hashed again at most every hundred rehashes'
        # time while it changes, so an edit is caught that late, after the lines written meanwhile, and one undone
        # before then not at all (docs/limits.md); keep per-block hashes if such edits must be caught at once
        began = time.thread_time()
        if _sha256(t.f, t.off).digest() != t.read.digest():
            raise Lost("a line already read changed in place")
        t.checked, t.at, t.cost = ctime if still else None, time.monotonic(), time.thread_time() - began
    return True


def _follow(send, t, uid, note=lambda t, mid=None: None):
    """Report transcript t's new complete lines (`send`, a _Sender), once _verify has checked it; `note(t, mid)` after
    each line that sent a model_event (`mid`: the message id whose usage it signed). -> whether it grew."""
    if not _verify(t, uid):
        return False
    t.f.seek(t.off)
    data, start = t.f.read(), t.off
    lines = transcript_entries(io.BytesIO(data))
    nxt = next(lines, None)
    try:
        while nxt:
            (n, e), nxt = nxt, next(lines, None)   # the next line read first: whether it is of the same message
            if e is None:
                raise Lost(f"the line at offset {t.off} is not a JSON object")
            try:
                sent = _report(send, e, t.sent, t.name, nxt is None or _mid(nxt[1]) != _mid(e))
            except SignerUnavailable:
                raise
            except RPCError as x:
                if x.code in ENDED:
                    raise
                raise Lost(f"the line at offset {t.off} was refused: {x.message[:256]}") from None
            except Exception as x:   # e.g. a number canonical JSON cannot hold
                raise Lost(f"the line at offset {t.off} is unreadable ({type(x).__name__})") from None
            t.read.update(data[t.off - start:t.off - start + n])
            t.off += n
            if sent:
                note(t, sent if sent is not True else None)
    except SignerUnavailable:   # read again from `off` on the next wake
        pass
    return t.off > start


def _heartbeat(run):
    """tailer_heartbeat; -> when it was sent (or tried: a signer that can't take it now gets the next), or None when
    this token is not granted heartbeats or the signer doesn't know them (stop sending)."""
    try:
        run.call("tailer_heartbeat")
    except SignerUnavailable:
        pass
    except RPCError as e:
        if e.code in ENDED:
            raise
        if e.code in ("forbidden", "invalid_request"):   # not granted, or a signer before 1.2 (unknown method)
            return None
    return time.monotonic()


def _tell(run, main, t, e):
    """tailer_lost for transcript t: Lost's reason, or the type of another failure (its message may name a path)."""
    name = "" if t is main else f"subagent transcript {os.path.basename(t.path)}: "
    why = str(e) if isinstance(e, Lost) else f"the tailer failed ({type(e).__name__})"
    run.call("tailer_lost", reason=name + why, offset=t.off)


def resume(progress):
    """Where a stopped dev-mode tailer got, from its progress log (module docstring): ({transcript: the offset just
    past the last line it reported, else where the run's first tailer started it}, {transcript: the hex sha256 of its
    bytes before that offset}, whether it parked, {the message ids whose usage the run's tailers signed})."""
    offsets, digests, last, signed = {}, {}, None, set()
    try:
        with open(progress, "rb") as f:
            for raw in f:
                try:
                    last = json.loads(raw)
                except ValueError:   # a line cut short when it was killed
                    last = None
                    continue
                if isinstance(last, dict) and isinstance(last.get("offsets"), dict):
                    for p, o in last["offsets"].items():
                        if type(o) is int and o >= 0:
                            offsets[p] = o
                            digests.pop(p, None)
                elif isinstance(last, list) and len(last) in (3, 4) and isinstance(last[0], str) and \
                        type(last[1]) is int and last[1] >= 0 and isinstance(last[2], str):
                    offsets[last[0]], digests[last[0]] = last[1], last[2]
                    signed.update(m for m in last[3:] if isinstance(m, str))
    except FileNotFoundError:
        pass
    return offsets, digests, last == "parked", signed


def tail(run, path, uid, until=None, wait=None, status=None, offsets=None, digests=None, progress=None, lock=None):
    """Follow `path`, and its subagents' transcripts, for `run` until the run ends, `until` is gone, or a transcript is
    lost (reported). `status()`: the signer's status answer, which says whether it keeps content (VaultBody);
    `offsets` {path: offset}: where to start each, and `digests` {path: hex sha256} what the bytes before must hash
    to; `progress`, `lock`: dev mode's progress log and the run's tailer lock (module docstring)."""
    # a dev tailer (`lock`) is watched by its lock, which a hook checks; heartbeats are for the signer to watch a system
    # mode tailer, which the dev signer does not grant
    wait, grew, beat = wait or _waiter(path), time.monotonic(), -HEARTBEAT_S if lock is None else None
    send = _Sender(run, status, resume(progress)[3] if progress else ())   # a stopped tailer's usage stays signed
    # lean: keeps one file open per subagent transcript; close quiet ones and reopen them by (dev, inode) if sessions
    # run more subagents than the tailer's file limit
    start = {p: o for p, o in (offsets.items() if isinstance(offsets, dict) else ()) if type(o) is int and o >= 0}
    sums = {p: d for p, d in (digests.items() if isinstance(digests, dict) else ()) if isinstance(d, str)}
    main = cur = _Transcript(path, off=start.get(path, 0), digest=sums.get(path))
    ts = {path: main}
    log = os.open(progress, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600) if progress else None

    def note(t, mid=None):
        if log is not None:
            os.write(log, json.dumps([t.path, t.off, t.read.hexdigest(), *([mid] if mid else [])]).encode() + b"\n")
    done = False   # it ends for good: no hook is to start it again
    try:
        while True:
            gone = until is not None and not os.path.exists(until)
            cur = main
            if main.f is None:   # opened before its subagents are listed: a first wake can be the last (SessionEnd)
                _verify(main, uid)
            for p in _subagents(path) if main.f is not None else ():
                ts.setdefault(p, _Transcript(p, os.path.basename(p), start.get(p, 0), sums.get(p)))
            for cur in ts.values() if gone else ():   # the last wake checks every transcript before a line can be
                _verify(cur, uid, True)                # refused for the run's end (SessionEnd closes it first)
            for cur in ts.values():
                if _follow(send, cur, uid, note):
                    grew = time.monotonic()
            cur = main
            idle = time.monotonic() - grew > IDLE_TAILER_S
            if main.f is None and (gone or idle and log is None):
                raise Lost("the transcript never appeared")
            if gone:
                done = True
                return
            if idle and log is not None:   # parked: a hook starts it again from here at the session's next event
                os.write(log, b'"parked"\n')
                return
            if idle:
                raise Lost(f"no new transcript line for {IDLE_TAILER_S:.0f}s: the tailer stopped")
            if beat is not None and time.monotonic() - beat >= HEARTBEAT_S:
                beat = _heartbeat(run)
            wait()
    except RPCError as e:
        if e.code not in ENDED:
            raise
        done = True
        try:   # the run ended: a line already read that changed is still told, while the signer takes late records
            for cur in ts.values():
                if cur.f is not None:
                    _verify(cur, uid, True)
        except Exception as x:
            try:
                _tell(run, main, cur, x)
            except (RPCError, SignerUnavailable):   # final by now: nothing takes it
                pass
        try:   # lines written before the run ended that it never took: said, not dropped without a word (#1394)
            for t in ts.values():
                left = os.fstat(t.f.fileno()).st_size - t.off if t.f is not None else 0
                if left > 0:
                    _tell(run, main, t, Lost(
                        f"the run ended before the tailer read the last {left} bytes of the transcript: they are not "
                        "in this run's record; read the transcript itself for them"))
        except (RPCError, SignerUnavailable, OSError):   # final by now, or the file can't be checked
            pass
    except SignerUnavailable:
        raise
    except Exception as e:   # Lost, or a failure of the tailer's own (a bug, a read error): never a silent stop
        _tell(run, main, cur, e)
        done = True
    finally:
        for t in ts.values():
            if t.f is not None:
                t.f.close()
        if log is not None:
            os.close(log)
        for f in (lock, progress) if done and progress else ():
            try:
                os.remove(f)
            except FileNotFoundError:   # SessionEnd removed it
                pass


def main():
    h = json.loads(sys.stdin.read())
    sc = system_config() or {}
    import pwd   # POSIX only, as the tailer is
    uid = pwd.getpwnam(sc["hooks"]["user"]).pw_uid if sc.get("signer") else os.getuid()
    client = Client()
    try:
        tail(RunHandle(client, h), h["path"], uid, h.get("until"), status=lambda: client.status({}),
             offsets=h.get("offsets"), digests=h.get("digests"), progress=h.get("progress"), lock=h.get("lock"))
    except RPCError as e:   # the run ended while the loss was being reported
        if e.code not in ENDED:
            raise
    finally:
        client.close()


if __name__ == "__main__":
    main()
