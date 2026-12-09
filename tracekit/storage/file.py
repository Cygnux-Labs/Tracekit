"""Local-disk storage: append-only JSONL logs plus tile files under one directory (local disk only).

    lock                 held while open, so one process writes
    records.jsonl        one v2 record per line, seq order
    registry.jsonl       {"tenant", "leaf": hex} per line, every tenant's registry log
    checkpoint.note      the latest signed checkpoint note of the record tree, replaced whole
    registry-notes.jsonl {"tree", "size", "note"} per line, every signed note of every registry tree (a later line of
                         the same size is that note cosigned, and replaces it); indexed by line, read on demand
    witness-queue.json   the witness publisher's state, replaced whole
    meta.json            {key: value} the signer keeps with its store (the log's checkpoint origin and vkey), replaced
                         whole
    anchors.jsonl        {"size", "note", "rekor", "tsa"} per line: each record tree note anchored in Rekor (a later
                         line of the same size is that note cosigned, and replaces it)
    snapshots/<size>.json  the indexes at a record tree size, the logs' line offsets, and the signer's state; the
                         newest two are kept
    tiles/<tree>/<level>/<index>.<width>
    content/<log>/<run>/<seq>  the content vault's encrypted blobs (<run>: 32 hex of sha256 "<tenant>/<run_id>"),
    content/<log>/<run>/index  "<seq> <stored>" lines of when each blob was written (for per-record retention), and
    content/<log>/<run>/key    {"tenant", "run_id", "wrapped": base64, "stored", "erased_through"?}: the run's wrapped
                               key ("" erased) and oldest still-retained timestamp

Files are 0640 and directories 0750; creating or renaming a file syncs it and its directory. The lock file holds the
writer's pid. On open the indexes and trees come from the newest snapshot whose last record is still in the log with
that hash (else from nothing), and the log lines after it are indexed, rewriting any tile that no longer matches them
(an ack-on-write tile can outlive the log lines it covers after a power loss). `FileReader` reads a store while its
writer runs."""
import base64
import bisect
import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import threading
import time

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from tracekit.bundle_v2 import KEY_TYPES
from tracekit.deploy.files import replace_retrying
from tracekit.format.canon import event_hash, loads_strict
from tracekit.locking import lock_file
from tracekit.merkle import leaf_hash
from tracekit.merkle.tiles import MemoryTileStore, Tree

from .base import (ACK_ON_FSYNC, ACK_ON_WRITE, RECORDS, ZERO_HASH, Storage, StorageChanged, StorageCorrupt,
                   StorageUnavailable, check_records, check_trees, registry_tree)

SYNC_INTERVAL = 0.005  # ack-on-write: the longest a written record waits for the background sync
_UNAVAILABLE = {errno.EIO, errno.ENOSPC}
_BINARY = getattr(os, "O_BINARY", 0)
NOTE = "checkpoint.note"
QUEUE = "witness-queue.json"
META = "meta.json"
ANCHORS = "anchors.jsonl"
LOGS = ("records.jsonl", "registry.jsonl", "registry-notes.jsonl")
SNAPSHOTS = "snapshots"
PIECE = 1 << 20   # a FileReader hashes records.jsonl in pieces of this many bytes, to say which bytes changed
CONTENT = "content"


def _sync(fd, full):
    """full: to stable storage (F_FULLFSYNC on macOS); otherwise the background sync (F_BARRIERFSYNC on macOS)."""
    op = getattr(fcntl, "F_FULLFSYNC" if full else "F_BARRIERFSYNC", None) if sys.platform == "darwin" else None
    if op is not None:
        fcntl.fcntl(fd, op)
    else:
        getattr(os, "fdatasync", os.fsync)(fd)


def _sync_dir(path):
    if os.name == "nt":  # Windows can't open a directory to sync it
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _mkdir(path):
    if os.path.isdir(path):
        return
    parent = os.path.dirname(os.path.abspath(path))
    _mkdir(parent)
    os.mkdir(path, 0o750)
    os.chmod(path, 0o750)
    _sync_dir(parent)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _write_new(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o640)
    try:
        os.chmod(tmp, 0o640)
        _write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    replace_retrying(tmp, path)   # a FileReader may be reading the old file
    _sync_dir(os.path.dirname(path))


def _set_aside(fd, path, at, data, torn):
    """Move `data`, the end of the file at `path` from offset `at`, to a file of its own and cut the file there."""
    aside = f"{path}.torn-{at}-{time.time_ns()}"
    _write_new(aside, data)
    os.ftruncate(fd, at)
    os.fsync(fd)
    torn.append({"log": os.path.basename(path), "offset": at, "length": len(data), "path": aside})


def _read_if(path):
    """The bytes of the file at `path`, or None when there is none."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def _raw(h):
    return bytes.fromhex(h[len("sha256:"):])


_record_json = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False).encode   # not built per record


class _Lines:
    """The complete lines of a file; offsets[i] is where line i starts and offsets[-1] where the last one ends.
    `data` is the file from offsets[-1] of the `offsets` already known (a snapshot's)."""

    def __init__(self, path, data, offsets=(0,)):
        self.path = path
        self.lines = data[:data.rfind(b"\n") + 1].split(b"\n")[:-1]  # for the caller to index once, then dropped
        self.offsets = list(offsets)
        for line in self.lines:
            self.offsets.append(self.offsets[-1] + len(line) + 1)

    def read(self, indices):
        if not indices:   # a reader's missing file
            return
        with open(self.path, "rb") as f:
            for i in indices:
                f.seek(self.offsets[i])
                yield f.read(self.offsets[i + 1] - self.offsets[i])


class _Hashed(_Lines):
    """A reader's records.jsonl: `digests` holds 8 bytes of BLAKE2b, keyed per reader, of each line it indexed, and a
    line read again that no longer holds those bytes raises StorageChanged, so what is checked is what was read and
    hashed, never bytes put back only while it is read again."""

    def __init__(self, path):
        super().__init__(path, b"")
        self.key, self.digests = os.urandom(16), bytearray()

    def digest(self, line):
        return hashlib.blake2b(line, digest_size=8, key=self.key).digest()

    def read(self, indices):
        for i, line in zip(indices, super().read(indices)):
            if line[-1:] != b"\n" or self.digest(line[:-1]) != self.digests[8 * i:8 * i + 8]:
                raise StorageChanged(f"{self.path} line {i + 1} no longer holds what this reader read",
                                     (self.offsets[i], self.offsets[i + 1]))
            yield line


class _Log(_Lines):
    """An append-only file of lines, open for writing."""

    def __init__(self, path, torn, on_sync, offsets=(0,)):
        """Reads the file from offsets[-1] on: the lines before it are a snapshot's."""
        new = not os.path.exists(path)
        self.on_sync = on_sync
        self.synced = 0   # lines known durable; set on open and after each sync
        self.dirty_since = self.syncing_since = None   # monotonic time of the oldest line not yet synced
        self.fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | _BINARY, 0o640)
        try:
            if new:
                os.chmod(path, 0o640)
                _sync_dir(os.path.dirname(path))
            with open(path, "rb") as f:
                f.seek(offsets[-1])
                data = f.read()
            end = data.rfind(b"\n") + 1
            if end < len(data):
                _set_aside(self.fd, path, offsets[-1] + end, data[end:], torn)
        except BaseException:
            os.close(self.fd)
            raise
        super().__init__(path, data, offsets)
        self.synced = len(self.offsets) - 1

    def append(self, lines, full):
        """All of `lines` or, when the write or sync fails, none: the file is cut back to where it ended."""
        end, n = self.offsets[-1], len(self.offsets)
        try:
            _write_all(self.fd, b"".join(lines))
            for line in lines:
                self.offsets.append(self.offsets[-1] + len(line))
            if full:
                self.sync(True)
        except BaseException:
            del self.offsets[n:]
            os.ftruncate(self.fd, end)
            raise
        if not full and self.dirty_since is None:
            self.dirty_since = time.monotonic()

    def sync(self, full):
        start = time.monotonic()
        _sync(self.fd, full)
        if self.on_sync:
            self.on_sync(time.monotonic() - start)


def _parse_note(data, path):
    """(tree size, note) of the checkpoint note `data` read from `path`; StorageCorrupt when it is no note."""
    try:
        note = data.decode("utf-8")
        return int(note.split("\n", 2)[1]), note
    except (UnicodeDecodeError, IndexError, ValueError):
        raise StorageCorrupt(f"{path} is not a checkpoint note (an origin, a tree size and a root, then signatures): "
                             "the store was edited or damaged") from None


def _take(lock, timeout_s):
    """Lock the store's lock file, waiting up to `timeout_s`, and write this process's pid in it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            lock_file(lock, blocking=False)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                try:
                    with open(lock.name, "rb") as f:
                        pid = f.read(32).decode("ascii").strip()
                except (OSError, UnicodeDecodeError):   # Windows: the holder's lock covers the pid
                    pid = ""
                raise BlockingIOError(errno.EAGAIN, f"another signer holds {os.path.dirname(lock.name)}"
                                      + (f" (pid {pid})" if pid.isdigit() else "")) from None
            time.sleep(0.05)
    lock.truncate(0)
    lock.write(str(os.getpid()).encode("ascii"))
    lock.flush()


def _edge(edge):
    return ["".join(h.hex() for h in level) for level in edge]


def _unedge(edge):
    return [[b[i:i + 32] for i in range(0, len(b), 32)] for b in map(bytes.fromhex, edge)]


def _snapshots(root):
    """[(size, path)] of the store's snapshots, newest first."""
    try:
        names = os.listdir(os.path.join(root, SNAPSHOTS))
    except FileNotFoundError:
        return []
    return sorted(((int(n[:-5]), os.path.join(root, SNAPSHOTS, n)) for n in names if re.fullmatch(r"\d+\.json", n)),
                  reverse=True)


def _mac(key, body):
    return hmac.new(key, body, hashlib.sha256).hexdigest().encode("ascii")


def _snapshot(root, path, key):
    """The snapshot at `path` when its MAC under `key` holds (unchecked when `key` is None: fsck without the keys)
    and the logs still hold what it covers (its last record, with that hash, ends where it says, and every log is at
    least as long), else None."""
    try:
        with open(path, "rb") as f:
            mac, _, body = f.read().partition(b"\n")
        if key is not None and not hmac.compare_digest(mac, _mac(key, body)):
            return None
        snap = json.loads(body)
        n, offsets = snap["size"], snap["offsets"]
        for name in LOGS:
            end = offsets[name][-1]
            with open(os.path.join(root, name), "rb") as f:
                f.seek(max(end - 1, 0))
                if end and f.read(1) != b"\n":
                    return None
        at = offsets[LOGS[0]]
        if n < 1 or len(at) != n + 1 or "note_lines" not in snap:   # an older snapshot kept the notes themselves
            return None
        with open(os.path.join(root, LOGS[0]), "rb") as f:
            f.seek(at[n - 1])
            r = json.loads(f.read(at[n] - at[n - 1]))
        return snap if r["hash"] == snap["hash"] == event_hash(r["event"]) and r["event"]["seq"] == n - 1 else None
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None


def _latest_snapshot(root, key):
    return next((snap for _, path in _snapshots(root) if (snap := _snapshot(root, path, key))), None)


class _Records:
    """The run index and record tree over records.jsonl, and the registry trees and notes, shared by the writer and
    the reader."""

    def _index_log(self):
        for n, line in enumerate(self.log.lines, len(self.log.offsets) - len(self.log.lines)):
            try:
                self._index(json.loads(line))
            except (ValueError, KeyError, TypeError) as e:
                raise StorageCorrupt(f"records.jsonl line {n}: {e}; run fsck") from None
        del self.log.lines

    def _index_registry(self):
        for name, log in (("registry.jsonl", self.reg_log), ("registry-notes.jsonl", self.note_log)):
            for n, line in enumerate(log.lines, len(log.offsets) - 1 - len(log.lines)):
                try:
                    r = json.loads(line)
                    if log is self.reg_log:
                        self._index_leaf(r["tenant"], bytes.fromhex(r["leaf"]), n)
                    else:
                        self._index_note(r["tree"], r["size"], n, r["note"])
                except (ValueError, KeyError, TypeError) as e:
                    raise StorageCorrupt(f"{name} line {n + 1}: {e}; run fsck") from None
            del log.lines
        del self.anchor_log.lines   # read on demand, by anchors()

    def _index_leaf(self, tenant, leaf, n):
        if tenant not in self.registry:
            self.registry[tenant] = ([], Tree(self._tiles(registry_tree(tenant))))
        lines, tree = self.registry[tenant]
        lines.append(n)
        tree.append(leaf_hash(leaf))

    def _index_note(self, tree, size, line, note):
        """Index the note at line `line` of registry-notes.jsonl; only each tree's latest note stays in memory."""
        notes = self.notes.setdefault(tree, [])
        if notes and notes[-1][0] == size:
            notes[-1] = (size, line)
        else:
            notes.append((size, line))
        self.latest_notes[tree] = (size, note)

    def _registry_note(self, tree, size=None):
        """(size, note) of registry tree `tree`'s note at `size` (default: its latest), else None."""
        # lean: the (size, line) index of every registry note is in memory and parsed from every line on open; keep it
        # on disk, or drop notes no export uses, once tenants x checkpoints reach millions of notes
        notes = self.notes.get(tree, [])
        i = len(notes) - 1 if size is None else bisect.bisect_left(notes, (size,))
        if not 0 <= i < len(notes) or size not in (None, notes[i][0]):
            return None
        s, line = notes[i]
        if self.latest_notes.get(tree, (None,))[0] == s:
            return self.latest_notes[tree]
        note = s, json.loads(next(self.note_log.read([line])))["note"]
        if i == len(notes) - 1:   # restored from a snapshot: read once
            self.latest_notes[tree] = note
        return note

    def registry_iter(self, tenant, start=0):
        lines, _ = self.registry.get(tenant, ([], None))
        for line in self.reg_log.read(lines[start:]):
            yield bytes.fromhex(json.loads(line)["leaf"])

    def registry_merkle(self, tenant):
        return self.registry.get(tenant, (None, None))[1]

    def checkpoint_at(self, tree, size):
        note = self._registry_note(tree, size)
        return note and note[1]

    def anchors(self):
        # lean: reads every anchor per call (at most 24 a day); index anchors by size if exports become frequent
        anchors = (json.loads(line) for line in self.anchor_log.read(range(len(self.anchor_log.offsets) - 1)))
        return list({a["size"]: a for a in anchors}.values())

    def _index(self, record):
        e = record["event"]
        if e["seq"] != self.tree.size:
            raise StorageCorrupt(f"seq {e['seq']} where {self.tree.size} was expected")
        run = self.runs.setdefault((e["tenant"], e["run_id"]), {"seqs": [], "run_seq": None, "head": None})
        run["seqs"].append(e["seq"])
        run["run_seq"], run["head"] = e["run_seq"], record["hash"]
        self.tree.append(leaf_hash(_raw(record["hash"])))
        self.prev = record["hash"]

    def iter_range(self, lo, hi):
        for line in self.log.read(range(max(lo, 0), min(hi, self.tree.size))):
            yield json.loads(line)

    def iter_run(self, tenant, run_id):
        run = self.runs.get((tenant, run_id))
        for line in self.log.read(list(run["seqs"]) if run else []):
            yield json.loads(line)

    def run_records(self, tenant, run_id, run_seqs):
        run = self.runs.get((tenant, run_id))
        seqs = run["seqs"] if run else []   # a run's n-th record is its run_seq n
        want = sorted({s for s in run_seqs if 0 <= s < len(seqs)})
        out = [json.loads(line) for line in self.log.read([seqs[s] for s in want])]
        if any(r["event"]["run_seq"] != s for r, s in zip(out, want)):   # not so: by a scan
            want = set(want)
            return [r for r in self.iter_run(tenant, run_id) if r["event"]["run_seq"] in want]
        return out

    def get_run(self, tenant, run_id):
        run = self.runs.get((tenant, run_id))
        return run and {"run_seq": run["run_seq"], "head": run["head"], "count": len(run["seqs"])}


class FileStorage(_Records, Storage):
    def __init__(self, root, mode=ACK_ON_WRITE, on_sync=None, lock_timeout_s=0, snapshot_key=None):
        """`on_sync(seconds)` is called after each sync of a log. Another process holding the store's lock for
        `lock_timeout_s` raises BlockingIOError naming its pid. `snapshot_key` authenticates snapshots: without it
        none is read or written (set the attribute once the key exists)."""
        if mode not in (ACK_ON_WRITE, ACK_ON_FSYNC):
            raise ValueError(f"unknown durability mode {mode!r}")
        _mkdir(root)
        self.root, self.full, self._error = root, mode == ACK_ON_FSYNC, None
        self._lock = open(os.path.join(root, "lock"), "a+b")
        os.chmod(self._lock.name, 0o640)
        try:
            _take(self._lock, lock_timeout_s)
        except OSError:
            self._lock.close()
            raise
        self.torn = []
        self.runs = {}  # (tenant, run_id) -> {"seqs": [...], "run_seq", "head"}
        self._vault_runs = None  # lazy {(log_id, tenant, run_id): oldest stored at} of non-erased runs
        # tenant -> ([line numbers], Tree); registry tree -> [(size, line number)]; registry tree -> its latest (size, note)
        self.registry, self.notes, self.latest_notes = {}, {}, {}
        # lean: run and registry indexes live in memory, O(records); keep them on disk past tens of millions of records
        self.tree = Tree(self.tile_store(RECORDS))
        self.prev = ZERO_HASH
        self.log = self.reg_log = self.note_log = self.anchor_log = None
        try:
            self.snapshot_key = snapshot_key
            self.snapshot = snap = snapshot_key and _latest_snapshot(root, snapshot_key)
            offsets = snap["offsets"] if snap else {}
            for attr, name in zip(("log", "reg_log", "note_log"), LOGS):
                setattr(self, attr, _Log(os.path.join(root, name), self.torn, on_sync, offsets.get(name, (0,))))
            self.anchor_log = _Log(os.path.join(root, ANCHORS), self.torn, on_sync)
            with self._disk():
                if snap:
                    self._restore(snap)
                self._index_log()
                self._index_registry()
                try:
                    with open(os.path.join(root, NOTE), "rb") as f:
                        self._note = _parse_note(f.read(), f.name)
                except FileNotFoundError:
                    self._note = None
        except BaseException:
            for log in (self.log, self.reg_log, self.note_log, self.anchor_log):
                if log:
                    os.close(log.fd)
            self._lock.close()
            raise
        self._stop = threading.Event()
        self._syncer = None
        if not self.full:
            self._syncer = threading.Thread(target=self._sync_loop, name="tracekit-storage-sync", daemon=True)
            self._syncer.start()

    @contextlib.contextmanager
    def _disk(self):
        if self._error:
            raise StorageUnavailable(*self._error.args)
        try:
            yield
        except OSError as e:
            if e.errno not in _UNAVAILABLE:
                raise
            self._error = StorageUnavailable(os.strerror(e.errno))
            raise StorageUnavailable(*self._error.args) from e

    def registry_set_aside(self, keep):
        lines = {t: self.registry[t][0] for t in keep}
        cut = min(lines[t][n] for t, n in keep.items())
        if sum(len(lines[t]) - n for t, n in keep.items()) != len(self.reg_log.offsets) - 1 - cut:
            raise StorageCorrupt("registry.jsonl: the leaves to set aside are not its last lines; run fsck")
        log = self.reg_log
        with self._disk():
            with open(log.path, "rb") as f:
                f.seek(log.offsets[cut])
                data = f.read(log.offsets[-1] - log.offsets[cut])
            _set_aside(log.fd, log.path, log.offsets[cut], data, self.torn)
            del log.offsets[cut + 1:]
            log.synced = min(log.synced, cut)
        for t, n in keep.items():
            self.registry[t] = (lines[t][:n], Tree(self._tiles(registry_tree(t))))
            for leaf in self.registry_iter(t):
                self.registry[t][1].append(leaf_hash(leaf))

    def _sync_loop(self):
        while not self._stop.wait(SYNC_INTERVAL):
            # records first, as a leaf is appended after its record; a leaf durable without its record (written back
            # by the OS, or appended between the two syncs) is set aside by the signer's replay (registry_set_aside)
            for log in (self.log, self.reg_log):
                if log.dirty_since is not None:
                    log.syncing_since, log.dirty_since = log.dirty_since, None
                    n = len(log.offsets) - 1
                    try:
                        log.sync(False)
                        log.synced = n
                    except OSError as e:
                        what = "records from seq" if log is self.log else "registry leaves from line"
                        self._error = StorageUnavailable(f"background sync failed ({e.strerror or e}): {what} "
                                                         f"{log.synced} on are not known durable")
                    log.syncing_since = None

    def unsynced_s(self):
        since = [t for log in (self.log, self.reg_log) for t in (log.syncing_since, log.dirty_since) if t is not None]
        return time.monotonic() - min(since) if since else 0.0

    def _tiles(self, tree):
        return self.tile_store(tree)

    def _restore(self, snap):
        self.tree, self.prev = Tree(self.tile_store(RECORDS), snap["size"], _unedge(snap["edge"])), snap["hash"]
        self.runs = {(t, r): {"seqs": seqs, "run_seq": n, "head": h} for t, r, seqs, n, h in snap["runs"]}
        self.registry = {t: (lines, Tree(self._tiles(registry_tree(t)), size, _unedge(edge)))
                         for t, lines, size, edge in snap["registry"]}
        self.notes = {tree: [tuple(x) for x in notes] for tree, notes in snap["note_lines"].items()}
        self.snapshot = {k: snap[k] for k in ("size", "hash", "state")}

    def snapshot_put(self, state):
        if not (self.tree.size and self.snapshot_key):
            return
        logs = (self.log, self.reg_log, self.note_log)
        data = json.dumps({
            "size": self.tree.size, "hash": self.prev, "offsets": {n: log.offsets for n, log in zip(LOGS, logs)},
            "edge": _edge(self.tree.edge), "runs": [[*k, r["seqs"], r["run_seq"], r["head"]] for k, r in self.runs.items()],
            "registry": [[t, lines, tree.size, _edge(tree.edge)] for t, (lines, tree) in self.registry.items()],
            "note_lines": self.notes, "state": state}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        d = os.path.join(self.root, SNAPSHOTS)
        with self._disk():
            for log in logs:   # the lines a snapshot covers are durable before it
                _sync(log.fd, True)
            _mkdir(d)
            _write_new(os.path.join(d, f"{self.tree.size}.json"), _mac(self.snapshot_key, data) + b"\n" + data)
            snaps = _snapshots(self.root)   # one past this log's end covers records it hasn't: never valid, so it goes
            for path in [p for n, p in snaps if n > self.tree.size] + [p for n, p in snaps if n <= self.tree.size][2:]:
                os.unlink(path)

    def append_batch(self, records):
        with self._disk():
            for i, r in enumerate(records):
                if r["event"]["seq"] != self.tree.size + i:
                    raise ValueError(f"seq {r['event']['seq']} does not continue the log at {self.tree.size + i}")
            lines = [_record_json(r).encode("utf-8") + b"\n" for r in records]
            n, size, edge, prev = len(self.log.offsets), self.tree.size, [list(e) for e in self.tree.edge], self.prev
            runs = {k: self.runs.get(k) and dict(self.runs[k], seqs=len(self.runs[k]["seqs"]))
                    for k in {(r["event"]["tenant"], r["event"]["run_id"]) for r in records}}
            self.log.append(lines, self.full)
            try:
                for r in records:
                    self._index(r)
            except BaseException:   # a tile write failed: the batch was refused, so none of it stays in the log
                os.ftruncate(self.log.fd, self.log.offsets[n - 1])
                del self.log.offsets[n:]
                self.tree, self.prev = Tree(self.tile_store(RECORDS), size, edge), prev
                for k, was in runs.items():
                    if was is None:
                        self.runs.pop(k, None)
                    else:
                        self.runs[k] = dict(was, seqs=self.runs[k]["seqs"][:was["seqs"]])
                raise

    def tail_state(self):
        return {"seq": self.tree.size - 1 if self.tree.size else None, "prev_hash": self.prev,
                "tree_size": self.tree.size, "tree_root": self.tree.root(),
                "runs": {k: self.get_run(*k) for k in self.runs},
                "registry": {t: (tree.size, tree.root()) for t, (_, tree) in self.registry.items()}}

    def registry_append(self, tenant, leaf):
        line = json.dumps({"tenant": tenant, "leaf": leaf.hex()}, ensure_ascii=False).encode("utf-8") + b"\n"
        with self._disk():
            self.reg_log.append([line], self.full)
            self._index_leaf(tenant, leaf, len(self.reg_log.offsets) - 2)

    def checkpoint_put(self, size, note, tree=RECORDS):
        latest = self.checkpoint_latest(tree)
        if latest and size < latest[0]:
            raise ValueError(f"a checkpoint of size {size} is older than the stored one of size {latest[0]}")
        with self._disk():
            if tree == RECORDS:
                _sync(self.log.fd, True)   # the records a note covers are durable before the note
                _write_new(os.path.join(self.root, NOTE), note.encode("utf-8"))
                self._note = (size, note)
            else:
                _sync(self.reg_log.fd, True)
                line = json.dumps({"tree": tree, "size": size, "note": note}, ensure_ascii=False).encode("utf-8")
                self.note_log.append([line + b"\n"], True)
                self._index_note(tree, size, len(self.note_log.offsets) - 2, note)

    def checkpoint_latest(self, tree=RECORDS):
        return self._note if tree == RECORDS else self._registry_note(tree)

    def witness_queue(self):
        try:
            with open(os.path.join(self.root, QUEUE), "rb") as f:
                return json.loads(f.read())
        except FileNotFoundError:
            return {}
        except ValueError as e:
            raise StorageCorrupt(f"{QUEUE}: {e}; run fsck") from None

    def witness_queue_put(self, state):
        with self._disk():
            _write_new(os.path.join(self.root, QUEUE), json.dumps(state, sort_keys=True).encode("utf-8"))

    def _meta(self):
        try:
            with open(os.path.join(self.root, META), "rb") as f:
                meta = json.loads(f.read())
        except FileNotFoundError:
            return {}
        except ValueError:
            meta = None
        if not isinstance(meta, dict):
            raise StorageCorrupt(f"{META} is damaged: restore it from a backup, or remove it and the log takes the "
                                 "origin of its latest note (tracekit.local/<log id> if it has none)")
        return meta

    def meta(self, key):
        return self._meta().get(key)

    def meta_put(self, key, value):
        with self._disk():
            _write_new(os.path.join(self.root, META), json.dumps({**self._meta(), key: value},
                                                                 sort_keys=True).encode("utf-8"))

    def anchor_put(self, size, anchor):
        line = json.dumps({"size": size, **anchor}, sort_keys=True).encode("utf-8") + b"\n"
        with self._disk():
            self.anchor_log.append([line], True)

    def _tile_path(self, tree, level, index, width):
        if not re.fullmatch(r"[a-z0-9-]{1,64}", tree):
            raise ValueError(f"bad tree name {tree!r}")
        return os.path.join(self.root, "tiles", tree, str(level), f"{index}.{width}")

    def tiles_get(self, tree, level, index, width):
        try:
            with open(self._tile_path(tree, level, index, width), "rb") as f:
                return f.read()
        except FileNotFoundError:
            return None

    def tiles_put(self, tree, level, index, width, data):
        if self.tiles_get(tree, level, index, width) == data:
            return
        p = self._tile_path(tree, level, index, width)
        with self._disk():
            _mkdir(os.path.dirname(p))
            _write_new(p, data)

    def _vault(self, log_id, tenant, run_id, name=""):
        if not re.fullmatch(r"[0-9a-f]{32}", log_id):
            raise ValueError(f"bad log id {log_id!r}")
        return os.path.join(self.root, CONTENT, log_id,
                            hashlib.sha256(f"{tenant}/{run_id}".encode("utf-8")).hexdigest()[:32], name)

    def content_key(self, log_id, tenant, run_id):
        data = _read_if(self._vault(log_id, tenant, run_id, "key"))
        return None if data is None else base64.b64decode(json.loads(data)["wrapped"])

    def content_key_put(self, log_id, tenant, run_id, wrapped):
        now = time.time()
        path = self._vault(log_id, tenant, run_id, "key")
        with self._disk():
            _mkdir(os.path.dirname(path))
            _write_new(path, json.dumps({"tenant": tenant, "run_id": run_id, "stored": now,
                                         "wrapped": base64.b64encode(wrapped).decode("ascii")}).encode("utf-8"))
        if self._vault_runs is not None:
            if wrapped:
                self._vault_runs[(log_id, tenant, run_id)] = now
            else:
                self._vault_runs.pop((log_id, tenant, run_id), None)

    def _vault_index_append(self, path, seq, now):
        line = f"{seq} {float(now)!r}\n".encode("ascii")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BINARY, 0o640)
        try:
            created = os.fstat(fd).st_size == 0
            _write_all(fd, line)
            _sync(fd, self.full)
        finally:
            os.close(fd)
        if created:
            os.chmod(path, 0o640)
            _sync_dir(os.path.dirname(path))

    def content_put(self, log_id, tenant, run_id, seq, blob):
        seq, now = int(seq), time.time()
        d = self._vault(log_id, tenant, run_id)
        with self._disk():
            # Append the index line before writing the blob: a crash between the two leaves a harmless index line
            # with no blob (content_expire_run lists blobs from disk and drops the line on the next prune), whereas
            # writing the blob first would leave an unindexed blob dated by the run's oldest `stored` timestamp.
            self._vault_index_append(os.path.join(d, "index"), seq, now)
            _write_new(os.path.join(d, str(seq)), blob)
        if self._vault_runs is not None:
            k = (log_id, tenant, run_id)
            if k in self._vault_runs and now < self._vault_runs[k]:
                self._vault_runs[k] = now

    def content_get(self, log_id, tenant, run_id, seq):
        return _read_if(self._vault(log_id, tenant, run_id, str(int(seq))))

    def content_erased_through(self, log_id, tenant, run_id):
        data = _read_if(self._vault(log_id, tenant, run_id, "key"))
        return None if data is None else json.loads(data).get("erased_through")

    def content_expire_run(self, log_id, tenant, run_id, cutoff, limit=None):
        # lean: `limit` caps how many blobs one sweep unlinks, not what it reads: each prune lists the run's directory
        # and reads and rewrites its whole `index` on the writer (~50 ms at 20k kept records, ~200 ms at 100k, once an
        # hour for a long run), and a finished run with 100k expired blobs drains over 100 passes (~17 s of writer time
        # in all) while remaining blobs stay readable until the last pass; move to segmented or SQLite-backed indexes
        # (or tombstone the key immediately once no blob is newer than cutoff) if single runs keep tens of thousands
        # of blobs.
        key_path = self._vault(log_id, tenant, run_id, "key")
        raw = _read_if(key_path)
        if raw is None:
            return ("kept", [], False)
        meta = json.loads(raw)
        if not meta.get("wrapped"):
            return ("kept", [], False)
        d, fallback = os.path.dirname(key_path), float(meta["stored"])
        with self._disk():
            present = {int(n) for n in os.listdir(d) if n.isdigit()}
            idx_path = os.path.join(d, "index")
            times = {}
            for line in (_read_if(idx_path) or b"").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0].isdigit():
                    with contextlib.suppress(ValueError):
                        times[int(parts[0])] = float(parts[1])
            records = sorted((times.get(s, fallback), s) for s in present)
            if not records:
                return ("erase_all", 0, False) if fallback < cutoff else ("kept", [], False)
            cut = bisect.bisect_left(records, (cutoff, -1))
            expired, kept = records[:cut], records[cut:]
            if not expired:
                oldest = kept[0][0]
                if oldest > fallback:
                    meta = {**meta, "stored": oldest}
                    _write_new(key_path, json.dumps(meta).encode("utf-8"))
                    if self._vault_runs is not None:
                        self._vault_runs[(log_id, tenant, run_id)] = oldest
                return ("kept", [], False)
            if not kept and (limit is None or len(expired) <= limit):
                return ("erase_all", len(expired), False)
            batch = expired if limit is None else expired[:limit]
            rest = expired[len(batch):]
            remaining = rest + kept
            pruned = sorted(s for _, s in batch)
            for seq in pruned:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(d, str(seq)))
            _sync_dir(d)
            idx_bytes = "".join(f"{s} {ts!r}\n" for ts, s in sorted(remaining, key=lambda x: x[1])).encode("ascii")
            _write_new(idx_path, idx_bytes)
            prev_through = meta.get("erased_through")
            meta = {**meta, "stored": remaining[0][0],
                    "erased_through": max(pruned[-1], -1 if prev_through is None else prev_through)}
            _write_new(key_path, json.dumps(meta).encode("utf-8"))
        if self._vault_runs is not None:
            self._vault_runs[(log_id, tenant, run_id)] = meta["stored"]
        return ("pruned", pruned, bool(rest))

    def content_erase(self, log_id, tenant, run_id):
        self.content_key_put(log_id, tenant, run_id, b"")   # first: a crash mid-way leaves blobs no key opens
        d = self._vault(log_id, tenant, run_id)
        with self._disk():
            for n in os.listdir(d):
                if n != "key":
                    os.unlink(os.path.join(d, n))
            _sync_dir(d)

    def content_runs(self, before=None):
        if self._vault_runs is None:
            self._vault_runs = {(l, t, r): s for l, t, r, s in content_runs(self.root)}
        if before is None:
            return sorted((*k, s) for k, s in self._vault_runs.items())
        return sorted(((*k, s) for k, s in self._vault_runs.items() if s < before), key=lambda r: r[3])

    def fsck(self):
        return fsck(self.root)

    def close(self):
        if self._lock.closed:
            return
        self._stop.set()
        if self._syncer:
            self._syncer.join()
        for log in (self.log, self.reg_log, self.note_log, self.anchor_log):
            with contextlib.suppress(OSError):
                _sync(log.fd, True)
            os.close(log.fd)
        self._lock.close()


class FileReader(_Records):
    """A read-only view of a file store, safe while its writer appends: takes no lock, opens files read-only and never
    writes. It holds the records that were complete when it was opened (a partial last line is the writer mid-append,
    so it stops before it) and sees every checkpoint note written since. On POSIX it refuses a store whose directory or
    files are symlinks, writable by group or others, or owned by another user than the directory.

    Offers what `bundle_v2.export` reads: iter_run, iter_range, key_records, get_run, `runs`, `tree` (size, root_at,
    inclusion proofs), checkpoint_latest(), anchors(), and the registry: registry_iter, registry_merkle and
    checkpoint_at.
    Records, registry leaves, notes and anchors are those written when it was opened or last updated (update()); open
    or update it after reading the record note an export uses. A record read again that no longer holds the bytes
    update() indexed raises StorageChanged."""

    def __init__(self, root, against=None):
        """`against`: a reader of the same store opened before. The pieces of what it read that hold other bytes here,
        compared as this reader reads them, are in `differs` [(from, to)]: a byte changed before this reader read it
        shows there, one changed after in changed()."""
        self.root, self.runs, self.prev = root, {}, ZERO_HASH
        self.key_seqs = []   # the seqs of its signer.epoch and key.retire records (key_records)
        st = os.lstat(root)
        self._owner = st.st_uid
        self._check(root, st, stat.S_ISDIR)
        # lean: rebuilds the trees in memory from every leaf, O(records) per open; read the tiles once views stay open
        self.tree = Tree(MemoryTileStore())
        self.log = _Hashed(os.path.join(root, "records.jsonl"))
        # what update() read: the file (device, inode), the last line, the file's size and modification time then; the
        # SHA-256 of each whole PIECE of the lines read (sums) and the hash of the rest (_piece); and `tail`, where the
        # piece holding the end read before the last update() starts
        self._file, self._last, self._stamp, self.tail = None, b"", None, 0
        self.sums, self._piece, self._piece_len = [], hashlib.sha256(), 0
        # what the reader before read: its pieces' hashes, its last piece's and where it ended
        self._against = against and (list(against.sums), against._piece.digest(), against.log.offsets[-1])
        self.differs = []
        self.update()
        if self._against and self.log.offsets[-1] < self._against[2]:   # less than the reader before read: cut back
            self.differs.append((self.log.offsets[-1] // PIECE * PIECE, self._against[2]))
        self._against = None

    def update(self):
        """Index the records appended to records.jsonl since this reader read it (all of them on open) and read the
        registry logs again, as a reader opened now would, at the cost of the new bytes only: the file is append-only.
        StorageCorrupt when it is no longer the file read before or no longer ends with the line read last (replaced,
        cut back or rewritten): open a new reader then. Returns whether the file was written to without growing since
        (its bytes may have been rewritten in place: changed() says)."""
        log = self.log
        self.tail = log.offsets[-1] // PIECE * PIECE
        fd = os.open(log.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | _BINARY)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            self._check(log.path, st, stat.S_ISREG)
            f.seek(log.offsets[-1] - len(self._last))
            if self._file not in (None, (st.st_dev, st.st_ino)) or f.read(len(self._last)) != self._last:
                raise StorageCorrupt(f"{log.path} is not the file this reader read (replaced, cut back or rewritten)")
            stamp, rest = (st.st_size, st.st_mtime_ns), b""
            rewritten = self._stamp is not None and stamp[0] == self._stamp[0] and stamp != self._stamp
            self._file, self._stamp = (st.st_dev, st.st_ino), stamp
            while chunk := f.read(1 << 24):   # a chunk at a time: opening a large store never holds it all
                data = rest + chunk
                end = data.rfind(b"\n") + 1   # a partial last line is the writer mid-append: read again next time
                for line in data[:end].split(b"\n")[:-1]:
                    try:
                        self._index(json.loads(line))
                    except (ValueError, KeyError, TypeError) as e:
                        raise StorageCorrupt(f"records.jsonl line {len(log.offsets) - 1}: {e}; run fsck") from None
                    log.offsets.append(log.offsets[-1] + len(line) + 1)
                    log.digests += log.digest(line)
                    self._last = line + b"\n"
                self._hash(memoryview(data)[:end])
                rest = data[end:]
        self.registry, self.notes, self.latest_notes = {}, {}, {}
        self.reg_log, self.note_log, self.anchor_log = (self._lines(n) for n in (
            "registry.jsonl", "registry-notes.jsonl", ANCHORS))
        self._index_registry()
        return rewritten

    def _hash(self, data):
        """Fold `data`, the next bytes of the lines read, into the pieces' hashes, each piece the reader before read
        (`_against`) compared as it is done here: a whole one, and the last one at the very byte that reader ended."""
        while data:
            at, step = len(self.sums) * PIECE + self._piece_len, PIECE - self._piece_len
            end = self._against and self._against[2]
            if end and at < end:
                step = min(step, end - at)
            take, data = data[:step], data[step:]
            self._piece.update(take)
            self._piece_len += len(take)
            if end and at < end == at + len(take) and end % PIECE and self._piece.digest() != self._against[1]:
                self.differs.append((end // PIECE * PIECE, end))
            if self._piece_len == PIECE:
                i, digest = len(self.sums), self._piece.digest()
                if self._against and i < len(self._against[0]) and digest != self._against[0][i]:
                    self.differs.append((i * PIECE, (i + 1) * PIECE))
                self.sums.append(digest)
                self._piece, self._piece_len = hashlib.sha256(), 0

    def changed(self, start=0):
        """The byte ranges [from, to) of records.jsonl, from the piece holding byte `start` to the end of the lines
        read, that no longer hold what this reader read: those pieces are read and hashed again (all of the file from
        0, the piece the last update() began in from `tail`)."""
        out, at, end = [], start // PIECE * PIECE, self.log.offsets[-1]
        fd = os.open(self.log.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | _BINARY)
        with os.fdopen(fd, "rb") as f:
            f.seek(at)
            while at < end:
                data = f.read(min(PIECE, end - at))
                i = at // PIECE
                want = self.sums[i] if i < len(self.sums) else self._piece.digest()
                if len(data) != min(PIECE, end - at) or hashlib.sha256(data).digest() != want:
                    out.append((at, min(at + PIECE, end)))
                at += PIECE
        return out

    def _index(self, record):
        super()._index(record)
        if record["event"]["type"] in KEY_TYPES:
            self.key_seqs.append(record["event"]["seq"])

    def key_records(self, size):
        """The signer.epoch and key.retire records before seq `size`, read from the file: what an export bundles,
        without a scan of every record."""
        return [json.loads(line) for line in self.log.read([s for s in self.key_seqs if s < size])]

    def _lines(self, name):
        path = os.path.join(self.root, name)
        try:
            return _Lines(path, self._read(path))
        except FileNotFoundError:
            if name == "records.jsonl":
                raise
            return _Lines(path, b"")   # not created yet: the writer creates it on open

    def _tiles(self, tree):
        return MemoryTileStore()

    def _check(self, path, st, kind):
        if not kind(st.st_mode) or os.name == "posix" and (st.st_mode & 0o022 or st.st_uid != self._owner):
            raise PermissionError(f"{path}: not a file of the store's owner, or writable by group or others")

    def _read(self, path):
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | _BINARY)
        with os.fdopen(fd, "rb") as f:
            self._check(path, os.fstat(fd), stat.S_ISREG)
            return f.read()

    def close(self):
        """Nothing to release: it holds no file open."""

    def checkpoint_latest(self, tree=RECORDS):
        """The record tree's note is read again on every call: the writer replaces it whole, so each call sees the
        newest one. It may be of a larger tree than the records this reader holds; open a new reader to cover it."""
        if tree != RECORDS:
            return self._registry_note(tree)
        for i in range(20):
            try:
                path = os.path.join(self.root, NOTE)
                return _parse_note(self._read(path), path)
            except FileNotFoundError:
                return None
            except PermissionError:   # Windows: the writer is replacing the note this instant
                if os.name != "nt" or i == 19:
                    raise
                time.sleep(0.05)


def content_runs(root):
    """Storage.content_runs of the store at `root`; reads only, so it's safe while the signer runs (doctor)."""
    out, top = [], os.path.join(root, CONTENT)
    for log_id in sorted(os.listdir(top)) if os.path.isdir(top) else ():
        for run in sorted(os.listdir(os.path.join(top, log_id))):
            k = json.loads(_read_if(os.path.join(top, log_id, run, "key")) or b'{"wrapped": ""}')
            if k["wrapped"]:
                out.append((log_id, k["tenant"], k["run_id"], k["stored"]))
    return out


def fsck(root, upto=None, snapshot_key=None, verify=None):
    """Check every line of a file store: strict JSON, record hash, the seq/prev_hash chain and each run's chain (and
    each record with `verify`: see base.check_records); when they read, the registry leaves, the notes and the stored
    tiles against the logs (base.check_trees); and every snapshot (one that no longer matches the logs, or whose MAC
    under `snapshot_key` fails, is ignored on open). `upto` ({log name: lines}) checks only the lines a running writer
    had written. Returns the problems found, empty when the store is intact."""
    problems = []

    def lines(name):
        try:
            with open(os.path.join(root, name), "rb") as f:
                parts = f.read().split(b"\n")
        except FileNotFoundError:
            parts = [b""]
        limit = (upto or {}).get(name)
        if limit is None:
            if parts[-1]:
                problems.append(f"{name}: torn last line ({len(parts[-1])} bytes)")
            return parts[:-1]
        if len(parts) - 1 < limit:
            problems.append(f"{name}: {len(parts) - 1} lines where {limit} were written")
        return parts[:min(limit, len(parts) - 1)]

    records, registry = lines("records.jsonl"), {}
    problems.extend(check_records(records, "records.jsonl", verify))
    for n, line in enumerate(lines("registry.jsonl"), 1):
        try:
            r = loads_strict(line)
            leaf = bytes.fromhex(r["leaf"])
            if not isinstance(r["tenant"], str):
                raise TypeError("tenant is not a string")
            registry.setdefault(r["tenant"], []).append(leaf)
        except (ValueError, KeyError, TypeError) as x:
            problems.append(f"registry.jsonl line {n}: unreadable ({x})")
    if not problems:
        notes, note, written = [], _read_if(os.path.join(root, NOTE)), _read_if(os.path.join(root, LOGS[2])) or b""
        if note:
            notes.append((RECORDS, note.decode("utf-8")))
        for n, line in enumerate(written[:written.rfind(b"\n") + 1].split(b"\n")[:-1], 1):   # a writer may be mid-line
            try:
                r = loads_strict(line)
                notes.append((r["tree"], r["note"]))
            except (ValueError, KeyError, TypeError) as x:
                problems.append(f"{LOGS[2]} line {n}: unreadable ({x})")
        events = [(r["event"], r["hash"]) for r in map(json.loads, records)]
        problems.extend(check_trees(
            [(e["seq"], e["type"], h, e["log_id"]) for e, h in events], registry, notes,
            lambda tree, level, index, width: _read_if(os.path.join(root, "tiles", tree, str(level), f"{index}.{width}")),
            upto is not None))
    if upto is None:
        problems.extend(f"{SNAPSHOTS}/{os.path.basename(path)}: does not match the logs or its MAC, so open ignores it and "
                        "replays them in full" for _, path in _snapshots(root) if _snapshot(root, path, snapshot_key) is None)
    return problems
