"""The spool: what a hook kept of an agent's calls while the signer was down, and how the signer checks it came back whole.

A hook that cannot reach the signer appends one line per event to a file in the agent user's runtime dir
(`Spool.append`), and sends them to the signer's `spool` call when it answers again (`Spool.batches`, `Spool.ack`). The
signer writes them as ext records `spool.event` after an `ext` record `spool.window` and the client_counter_gap that
the skipped client_seq values make: the hook's account of the window, never a decision or a result (docs/format-v2.md).

Every line carries a MAC under a key that moves on one step for each line, from a root key the signer gives the run
(`root_key`, register_run's `spool_key`): `k[i+1] = SHA-256("next" || k[i])`, and the new key replaces the old in the
state file before the line is appended. A process that takes the key after line j can write lines from j on; it can
never alter or drop an earlier one, which no key it holds can sign. The `seal` is a MAC of the line count and of the
events past the caps, under the key the next line would take: a spool cut at its tail has fewer lines than its seal
counts. Nothing here locks: the caller holds the session's lock (integrations/claude_code.py `_run`).
"""
import datetime
import hashlib
import hmac
import json
import os

from tracekit.core import now_ts
from tracekit.deploy import files
from tracekit.format.canon import canonical, event_hash

DOMAIN = b"tracekit.spool.v1\n"
MAX_LINES = 1000   # lean: events past 1,000 lines or 8 MiB unsent are counted, not described; raise it if real outages reach it
MAX_BYTES = 8 << 20
BATCH = 100   # lines in one `spool` call
BATCH_BYTES = 768 << 10   # bytes of the lines in one call: under the signer's frame (quotas.MAX_LINE)
MAX_LINE_BYTES = 128 << 10   # a line's own bytes; a larger argument, prompt or result is kept as its digest
MAX_INDEX = 1 << 17   # the signer derives a line's key by stepping from the root: it takes no index past this
TIDS = 256   # the calls whose events the state file remembers, for a result that comes after the signer is back


def root_key(secret, tenant, run_id):
    """The key of run `run_id`'s spool: HMAC of the tenant and run under the signer's run-token secret (nothing new to
    keep: the signer derives it again when the spool comes)."""
    return hmac.new(secret, DOMAIN + tenant.encode() + b"\n" + run_id.encode(), hashlib.sha256).digest()


def step(key):
    return hashlib.sha256(b"next" + key).digest()


def mac(key, line):
    """HMAC of line `line` (a dict) without its `mac`, as JCS."""
    body = {k: v for k, v in line.items() if k != "mac"}
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def seal(key, n, dropped):
    """The seal of a spool of `n` lines and `dropped` events past its caps, under `key`, the key line `n` would take."""
    return hmac.new(key, f"seal\n{n}\n{dropped}".encode(), hashlib.sha256).hexdigest()


def key_at(root, i):
    """The key line `i` is MACed under, from the root key."""
    k = root
    for _ in range(i):
        k = step(k)
    return k


def counts(lines):
    """{allowed, blocked, asked} of the calls (`pre` lines) among `lines`."""
    out = {"allowed": 0, "blocked": 0, "asked": 0}
    for x in lines:
        if x.get("event") == "pre" and x.get("decision") in out:
            out[x["decision"]] += 1
    return out


def sentence(from_ts, to_ts, tally, app="your agent's app"):
    """What a person is told of a window (the notice, the hook's line on return): `tally` as counts gives."""
    def hm(t):   # the person's own clock: the records say UTC
        try:
            return datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
                tzinfo=datetime.timezone.utc).astimezone().strftime("%H:%M")
        except (TypeError, ValueError):
            return "?"
    n = tally["allowed"] + tally["blocked"] + tally["asked"]
    parts = [f"{tally[k]} {word}" for k, word in (("allowed", "allowed"), ("blocked", "blocked"),
                                                  ("asked", f"asked in {app}")) if tally[k]]
    return (f"Tracekit's signer was down {hm(from_ts)}–{hm(to_ts)}; your agent made {n} call{'s' * (n != 1)} then"
            + (f" ({', '.join(parts)})" if parts else "")
            + ". Tracekit's hook kept them, and the signer signed them when it came back: they're the hook's account.")


def read(records):
    """(accounted, notes) of the hook's accounts among `records`, a run's in order (the viewer and the why import read them
    the same way, as the verifier checks them): `accounted`, the (run_id, run_seq) of each client_counter_gap whose spool
    windows and lines, together, add up to the events it counted missed, with nothing flagged (integrity ok, no line
    outside the bound, a signer that came up after the outage began, no note); `notes`, for each window's (run_id,
    run_seq), what its account lacks: no gap before it, a seal that counts fewer lines than the spool had reached or more
    than the windows hold, events the hook left undescribed (any, whatever caps it says it reached), a gap that counts
    what the lines don't."""
    from tracekit.verify.v2 import _sp_int   # (here, not above: the hook imports this module and needs none of the verifier)
    gaps, wins, lines, sealed, nxt, notes = {}, {}, {}, {}, {}, {}
    for r in records:
        e, d = r["event"], r["event"].get("data") or {}
        k = (e["run_id"], e.get("run_seq"))
        if e["type"] == "capture.gap" and d.get("kind") == "client_counter_gap":
            gaps[k] = d.get("missed_events")
        elif e["type"] == "ext" and d.get("name") == "spool.window" and type(d.get("lines")) is int:
            wins[k] = d
        elif e["type"] == "ext" and d.get("name") == "spool.event":
            lines.setdefault((e["run_id"], d.get("window_seq")), []).append(d)
    by_epoch = {}
    for (run, seq), d in wins.items():
        mine, g, note = lines.get((run, seq), []), (run, d.get("gap_seq")), []
        if d.get("gap_seq") is None:   # (a late result's, or a spool sent again that wrote and counted nothing)
            if not (d["lines"] == 0 and not d.get("dropped")) and (not mine or not all(x.get("late") for x in mine)):
                note.append("no gap before it")
        elif g not in gaps or g[1] >= seq:
            note.append("no gap before it")
        else:
            by_epoch.setdefault((run, d.get("spooled_under"), d.get("epoch")), []).append((g, d, mine))
        if (d.get("sealed") or 0) < (d.get("next") or 0):
            note.append(f"the seal counts {d.get('sealed') or 0} lines, fewer than the {d['next']} the spool had reached")
        if d.get("dropped"):
            note.append(f"{d['dropped']} event(s) of this outage aren't in the record: the hook left them undescribed (it "
                        "keeps at most 1,000 lines or 8 MiB unsent; that a cap was reached is the hook's word)")
        under = (run, d.get("spooled_under"))
        sealed[under], nxt[under] = max(sealed.get(under, 0), d.get("sealed") or 0), max(nxt.get(under, 0), d.get("next") or 0)
        notes[(run, seq)] = note
    newest = {}
    for (run, seq), d in wins.items():
        newest[(run, d.get("spooled_under"))] = max(seq, newest.get((run, d.get("spooled_under")), -1))
    for (run, seq), d in wins.items():
        under = (run, d.get("spooled_under"))
        if seq == newest[under] and nxt[under] < sealed[under]:   # (the spool's latest window: what is still missing)
            notes[(run, seq)].append(f"the seal counts {sealed[under]} lines, the windows hold {nxt[under]}")
    for (run, seq), d in wins.items():
        n = sum(1 for x in lines.get((run, seq), []) if x.get("differs"))
        if n:
            notes[(run, seq)].append(f"{n} line(s) differ from the event the run recorded at their client_seq")
    accounted = set()
    for ws in by_epoch.values():   # an epoch's windows, together, hold what its gaps counted missed
        epoch_gaps = {g for g, _, _ in ws}
        counted = [gaps[g] for g in sorted(epoch_gaps, key=lambda g: g[1])]
        total = sum(int(c) for c in counted) if all(_sp_int(c) for c in counted) else None
        held = sum(0 if x.get("late") or x.get("differs") else x.get("events", 1) for _, _, mine in ws for x in mine) \
            + sum(d.get("dropped") or 0 for _, d, _ in ws)
        clean = not any(x.get("differs") for _, _, mine in ws for x in mine) and all(
            d.get("integrity") == "ok" and not d.get("outside_bound") and not d.get("dropped") and not (
            d.get("signer_up_since") and d.get("from_ts") and d["signer_up_since"] <= d["from_ts"]) for _, d, _ in ws)
        ours = [k for k, d in wins.items() if (k[0], d.get("gap_seq")) in epoch_gaps]
        if clean and held == total and not any(notes.get(k) for k in ours):
            accounted |= epoch_gaps
        elif held != total:
            for k in ours:
                notes[k].append(f"the gap counts {total} missed event(s), the account {held}")
    return accounted, notes


class Spool:
    """The spool of one run of one session, in files beside `base`: `base`.json (the state: the run, the key the next
    line takes, the lines written and unsent, the events past the caps, the calls seen) and `base`.jsonl (the lines)."""

    def __init__(self, base):
        self.state_path, self.lines_path = base + ".json", base + ".jsonl"

    def state(self):
        try:
            with open(self.state_path, encoding="utf-8") as f:
                s = json.load(f)
        except (OSError, ValueError):
            return None
        return s if isinstance(s, dict) and isinstance(s.get("key"), str) and type(s.get("n")) is int else None

    def _write(self, s):
        files.write_json(self.state_path, s)

    @staticmethod
    def _empty(under, root):
        return {"under": under, "key": root, "n": 0, "unused": 0, "dropped": 0, "taken": 0, "lines": 0, "bytes": 0,
                "tids": {}}

    def begin(self, under, root):
        """Open the spool of run `under` when the run is registered: `root`, its root key (hex), is this file's first
        key and nothing else keeps it; each line replaces the key with the next, so no file the agent can read holds a
        key that verifies a line already written. No-op when the spool exists."""
        if self.state() is None:
            self._write(self._empty(under, root))

    def held(self):
        """(lines, bytes) of the lines file that parse as lines, as `read` takes them: what the caps are counted from,
        never the state's counters nor blank or junk lines, which the agent's user can write."""
        n = size = 0
        try:
            with open(self.lines_path, "rb") as f:
                for raw in f:
                    try:
                        x = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(x, dict) and type(x.get("i")) is int:
                        n, size = n + 1, size + len(raw)
        except OSError:
            pass
        return n, size

    def append(self, under, root, fields, used=0, seq=None, counted=True):
        """Keep one event as a line of the spool of run `under` (root: its root key, hex); `fields`: the line's own
        (`event` and what the live call would have sent); `used`: how many client_seq values the event's failed send
        took, `seq`: the first of them, `counted` false for an event the signer is not missing (a result that came after it
        was back). -> the line, or None when the spool is full: the event is then only counted.
        The line's key replaces the one before it in the state file first, so a crash between the two leaves a line
        missing, never a key reused."""
        s = self.state() or (root and self._empty(under, root))
        if not s:
            return None
        lines, size = self.held()
        if lines >= MAX_LINES or size >= MAX_BYTES:
            s["dropped"] += max(used, 1)
            s["unused"] += used == 0 and counted
            self._write(s)
            return None
        line = _fit({"i": s["n"], "ts": now_ts(), **fields, **({"client_seq": seq} if used and seq is not None else {}),
                     **({"events": used} if used > 1 else {})})
        line["mac"] = mac(bytes.fromhex(s["key"]), line)
        data = (json.dumps(line, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
        tids = {**s["tids"], **({line["tool_call_id"]: line.get("decision", "result")} if "tool_call_id" in line
                                else {})}
        s.update(key=step(bytes.fromhex(s["key"])).hex(), n=s["n"] + 1, unused=s["unused"] + (used == 0 and counted),
                 lines=lines + 1, bytes=size + len(data), tids=dict(list(tids.items())[-TIDS:]))
        self._write(s)
        fd = os.open(self.lines_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                     0o600)   # (Windows has no O_NOFOLLOW)
        with os.fdopen(fd, "ab") as f:
            f.write(data)
        return line

    def drop(self, under, root, used):
        """Count `used` events of failed sends that took a client_seq each, which no line describes."""
        s = self.state() or (root and self._empty(under, root))
        if s:
            self._write(dict(s, dropped=s["dropped"] + used))

    def read(self):
        """The unsent lines, as written: a line that doesn't parse (torn by a crash) is skipped, and the signer reads
        its index as missing."""
        out = []
        try:
            with open(self.lines_path, "rb") as f:
                for raw in f:
                    try:
                        x = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(x, dict) and type(x.get("i")) is int:
                        out.append(x)
        except OSError:
            pass
        return out

    def pending(self):
        """Whether there is anything to send the signer: lines, or events counted past the caps it hasn't taken; not a
        spool it refused."""
        s = self.state()
        return bool(s and not s.get("refused") and (self.held()[0] or s["dropped"] > s.get("taken", 0)))

    def refuse(self, why):
        """The signer refused the spool for good (a call it will refuse again): it is kept, for doctor, and not sent."""
        s = self.state()
        if s:
            self._write(dict(s, refused=why[:300]))

    def batches(self):
        """The calls that send the spool: [(`spool`'s `lines`, its `seal`, the client_seq values the call
        leaves unsent)]; only the last call's seal says `last`. [] without a state."""
        s = self.state()
        if s is None:
            return []
        lines, out, cur, size = self.read(), [], [], 0
        sealed = {"n": s["n"], "dropped": s["dropped"], "mac": seal(bytes.fromhex(s["key"]), s["n"], s["dropped"])}
        for x in lines:
            n = len(json.dumps(x, separators=(",", ":"), ensure_ascii=False).encode())
            if cur and (len(cur) >= BATCH or size + n > BATCH_BYTES):
                out.append(cur)
                cur, size = [], 0
            cur.append(x)
            size += n
        out.append(cur)   # (no lines, only events past the caps: one call that carries the seal)
        return [(b, {**sealed, "last": k == len(out) - 1}, s["unused"] if k == 0 else 0) for k, b in enumerate(out)]

    def ack(self, sent):
        """The signer took `sent` (a call's lines): they leave the file, and the client_seq values left unsent are the
        signer's now. So are the events counted past the caps: `dropped` is the total ever, which the seal of every call
        says, and the signer counts each only once; `taken` is how many it has."""
        s = self.state()
        if s is None:
            return
        gone = {x["i"] for x in sent}
        keep = [x for x in self.read() if x["i"] not in gone]
        body = b"".join((json.dumps(x, separators=(",", ":"), ensure_ascii=False) + "\n").encode() for x in keep)
        tmp = self.lines_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        os.replace(tmp, self.lines_path)
        self._write(dict(s, lines=len(keep), bytes=len(body), unused=0, taken=s["dropped"]))

    def finish(self):
        """The spool is empty and the session is over: its files go."""
        for p in (self.lines_path, self.state_path):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass


def _fit(line):
    """`line`, its argument, prompt or result replaced by its digest and size when the line is over MAX_LINE_BYTES."""
    if len(json.dumps(line, ensure_ascii=False).encode()) <= MAX_LINE_BYTES:
        return line
    for k in ("args", "value", "result"):
        if k in line:
            line = {**line, k: {"too_large": event_hash(line[k]), "size": len(json.dumps(line[k]))}}
    return line
