"""`tracekit postmortem`: a plain account of a run that ended without finishing (#1382), from the v2 signer's store.

A run ended without finishing when the signer closed it for going quiet (its run.closing's reason is idle_timeout: the
agent never closed it), or when it is still open and has been silent for at least --silent (SILENT_S by default). Its
silence is read from the records alone: the time of the newest record in the log, of any run, the signer's own included,
less the time of the run's last record: at least that long, as nothing says when the next record would have come. The
signer stamps both (pipeline's now_ts), so neither the hook's clock nor the clock of the machine running this command is
read. A read of recorded content (content.accessed, signed when the viewer, tracekit report or this command reads the
vault) is not counted: it says someone looked, and counting it would make a run that went quiet seem quiet only since
someone read it. When the run's last record is the newest in the log, reads apart, how long it has been silent isn't
known from the records: the dev signer exits after TRACEKIT_DEV_IDLE without a call and writes nothing as it stops, so a
run whose agent stopped is often the newest thing in the log until a session starts the signer again. Such a run is
listed too, and says so. It says how long a run was silent, never why: a long build or test run is quiet too.

Without RUN it lists those runs, newest first. With RUN it gives that run's account: how far its records verify, read
through report.verify_store as tracekit report and tracekit diff read the store (every record checked against the
newest checkpoint, then the run's records that checkpoint covers with verify.v2), so a record after the checkpoint is
said as recorded and never as verified; how it ended; its last calls and whether each got a result; what each hold came
to and the holds nobody answered (view.review's outcomes, as the viewer says them); the files the hook reported changed
(workspace.effect, the hook's word); and its gaps. A run with a record that fails its check gets no account: only
FAILED and why. It reads the store as tracekit view does, without the signer's lock, and starts no signer. An operator
summary, not evidence.

    tracekit postmortem [RUN] [--dev | --config signer.yaml | --data-dir DIR] [--log-vkey VKEY] [--tenant T]
                        [--silent 10m] [--calls N] [--json]
"""
import argparse
import bisect
import json
import re
import sys
import types

from . import report, view
from .core import local_time, one_line
from .proof import _extract_workspace
from .signer.pipeline import SIGNER_RUN
from .storage.base import StorageCorrupt, StorageUnavailable
from .tips import _dur
from .why.core import ts_seconds

SILENT_S = 600   # --silent's default: a run with no record for this long, in the signer's own times
CALLS = 5   # --calls's default: the last calls an account names
IDLE = "idle_timeout"   # run.closing's reason when the signer closed a run that went quiet (service's sweep)
ENDED = ("approval.expired", "approval.abandoned", "approval.revoked")   # a hold over without an answer
UNKNOWN = "nothing newer is in the log: how long it has been silent isn't known from the records"
UNKNOWN_READ = ("nothing newer is in the log but reads of what was recorded: how long it has been silent isn't known "
                "from the records")
READ = "content.accessed"   # someone reading the vault: not counted in a run's silence
NOT_COVERED = "not yet covered by a checkpoint"
NO_ARGS = "Arguments aren't shown: the record holds only their salted hash."
QUIET = ("A call with no result recorded may have been running when the run went quiet, or its result never reached "
         "the signer; what it changed on disk, if anything, isn't in the record.")
DECIDED = {"allow": "allowed", "flag": "flagged", "deny": "blocked", "ask": "held"}
UNANSWERED = (view.OPEN, "not answered")   # view.review's outcome of a hold nobody answered
RAN = ("approved", "allowed by you")   # the outcomes of a hold after which the call could run
# view.review reads a report's integrity and assurance; for a run no checkpoint covers yet there is none, and only the
# outcomes of its holds are read from it
UNCHECKED = types.SimpleNamespace(integrity="not checked", assurance="not checked")


def _scan(r):
    """One pass over every record of reader `r`: ({run key: its state}, the newest record's seq and the newest time any
    record holds, reads of recorded content (READ) apart, and the log's last seq). A run's state: its first event,
    its last event, its last event before run.closing (what it did last), its run.closing event (None while open),
    whether it has its run.final, and its holds not answered yet ({approval_id: (tool_call_id, the request's
    event)})."""
    runs, seq, newest, end = {}, -1, None, -1
    for x in r.iter_range(0, sys.maxsize):
        e = x["event"]
        end = e["seq"]
        if e["type"] != READ:
            seq = e["seq"]
            try:
                t = ts_seconds(e["ts"])
                newest = t if newest is None else max(newest, t)
            except (KeyError, TypeError, ValueError):   # a time it can't read: _check_store or the run's check says why
                pass
        s = runs.setdefault((e["tenant"], e["run_id"]), {"first": e, "closing": None, "final": False, "asked": {}})
        s["last"] = e
        if s["closing"] is None and e["type"] != "run.closing":
            s["active"] = e
        d = e.get("data") or {}
        if e["type"] == "run.closing" and s["closing"] is None:
            s["closing"] = e
        elif e["type"] == "run.final":
            s["final"] = True
        elif e["type"] == "approval.request":
            s["asked"][d.get("approval_id")] = ((d.get("binding") or {}).get("tool_call_id"), e)
        elif e["type"] == "approval" or e["type"] in ENDED:
            s["asked"].pop(d.get("approval_id"), None)
    return runs, seq, newest, end


def _agent(e):
    d = e.get("data") or {}
    name = (d.get("agent") or {}).get("name") if e["type"] == "run.registered" and isinstance(d.get("agent"), dict) \
        else None
    return name if isinstance(name, str) else "?"


def _ending(s, newest_seq, newest, silent_s):
    """How the run of state `s` stands: (kind, silence in seconds or None, its last activity's event, the time it was
    closed or None). kind: "idle" (the signer closed it for going quiet), "silent" (open, silent for silent_s or
    more), "unknown" (open, its last record the newest in the log, reads apart), "quiet" (open, silent for less),
    or "finished" (closed for another reason: its agent closed it, or a quarantine)."""
    active, closing = s.get("active") or s["first"], s["closing"]
    try:
        last = ts_seconds(active["ts"])
    except (KeyError, TypeError, ValueError):
        last = None
    if closing is None and s["final"]:   # final with no run.closing of its own: not left open
        return "finished", None, active, None
    if closing is not None:
        if (closing.get("data") or {}).get("reason") != IDLE:
            return "finished", None, active, closing.get("ts")
        try:
            gap = ts_seconds(closing["ts"]) - last
        except (KeyError, TypeError, ValueError):
            gap = None
        return "idle", gap, active, closing.get("ts")
    if s["last"]["seq"] == newest_seq or last is None or newest is None or newest < last:
        return "unknown", None, active, None
    silence = newest - last
    return ("silent" if silence >= silent_s else "quiet"), silence, active, None


def _how(kind, silence, active, closed, read=False):
    """The run's ending in words: how long it was silent, never why. `read`: records came after its last one, all of
    them reads of recorded content."""
    at = local_time(active.get("ts"), date=True) or active.get("ts")
    if kind == "idle":
        after = f", {_dur(silence)} after its last record ({at})" if silence is not None and silence >= 0 else \
            f" (its last record: {at})"
        return (f"closed by the signer at {local_time(closed, date=True) or closed} for being idle{after}; the agent "
                "never closed it")
    if kind == "unknown":
        return f"still open, last record at {at}; {UNKNOWN_READ if read else UNKNOWN}"
    if kind in ("silent", "quiet"):
        return f"still open, silent for at least {_dur(silence)} by the log's newer records (its last record: {at})"
    return "finished: it was closed, not left open or closed for being idle"


def listing(cfg, silent_s=SILENT_S, tenant=None, log_vkey=None):
    """{"store": its check, "runs": the runs that ended without finishing, newest first}: the store read and checked by
    report.verify_store, as `account` reads it, each run named from the store (its records are verified only by its
    account). A run with an edited record, or every run of a store that fails its check, is listed with FAILED and why
    alone: what it says of itself isn't read."""
    vkeys, _ = view.store_trust(cfg, log_vkey)
    seen = {}

    def select(r, size, problem, edited):
        seen.update(scan=_scan(r), problem=problem, edited=edited)
        return [], []   # no run's records are verified for the list

    store, _, _ = report.verify_store(cfg, vkeys, select)
    (states, newest_seq, newest, end), problem, edited = seen["scan"], seen["problem"], seen["edited"]
    rows = []
    for key, s in states.items():
        if key[1] == SIGNER_RUN[1] or tenant and key[0] != tenant:
            continue
        kind, silence, active, closed = _ending(s, newest_seq, newest, silent_s)
        if kind not in ("idle", "silent", "unknown"):
            continue
        why = edited.get(key) or problem
        rows.append(({"tenant": key[0], "run_id": key[1], "failed": why} if why else
                     {"tenant": key[0], "run_id": key[1], "agent": _agent(s["first"]), "ending": kind,
                      "silent_s": silence, "last_ts": active.get("ts"), "closed_ts": closed,
                      "how": _how(kind, silence, active, closed, end > s["last"]["seq"]),
                      "unanswered": len(s["asked"]), "failed": None}, s["last"]["seq"]))
    rows.sort(key=lambda x: x[1], reverse=True)
    return {"store": store, "silent_s": silent_s, "runs": [row for row, _ in rows]}


def account(cfg, run_id, silent_s=SILENT_S, tenant=None, log_vkey=None, calls=CALLS, content=None):
    """The account of run `run_id` (what --json prints), its records checked by report.verify_store. `content(run_id,
    records)`: the retained arguments of those decisions ({run_seq: args}), view.dev_content_source's, as tracekit
    report reads them; None reads none. Raises LookupError when no run, or more than one tenant's, has that id. A run
    that fails its check, or whose check can't run, has only its verdict and why: nothing it says of itself."""
    vkeys, _ = view.store_trust(cfg, log_vkey)
    seen = {}

    def select(r, size, problem, edited):
        keys = sorted(k for k in r.runs
                      if k[1] == run_id and k[1] != SIGNER_RUN[1] and (tenant is None or k[0] == tenant))
        if not keys:
            raise LookupError(f"no run {run_id} in {view.store_name(cfg)}"
                              + (f" for tenant {tenant}" if tenant else ""))
        if len(keys) > 1:
            raise LookupError(f"run {run_id} is in more than one tenant ({', '.join(k[0] for k in keys)}): "
                              "pass --tenant")
        key = keys[0]
        seqs = r.runs[key]["seqs"]
        covered = bisect.bisect_left(seqs, size)
        row = {"tenant": key[0], "run_id": key[1], "records": len(seqs), "covered": covered, "checkpoint": size}
        why = edited.get(key) or problem
        if why:
            row.update(verdict="failed", detail=why)
            return [row], []
        seen.update(key=key, size=size, scan=_scan(r), all=list(r.iter_run(*key)))
        row.update(verdict="pending" if not covered else None,
                   detail="no checkpoint covers its records yet" if not covered else None)
        return [row], [(row, key, covered)] if covered else []

    _, [out], verified = report.verify_store(cfg, vkeys, select)
    if out["verdict"] in ("failed", "error"):   # one whose check can't run says nothing of itself either
        out["verdict"] = "failed"
        return out
    key, size, (states, newest_seq, newest, end) = seen["key"], seen["size"], seen["scan"]
    s = states[key]
    kind, silence, active, closed = _ending(s, newest_seq, newest, silent_s)
    rep, records = verified.get(key, (None, []))
    tail = seen["all"][len(records):]   # recorded after the newest checkpoint: never said as verified
    out = {"tenant": key[0], "run_id": key[1], "agent": _agent(s["first"]), "ending": kind, "silent_s": silence,
           "last_ts": active.get("ts"), "closed_ts": closed,
           "how": _how(kind, silence, active, closed, end > s["last"]["seq"]), **out}
    out.update(_details(key, records + tail, size, calls, content, rep or UNCHECKED, out["verdict"]))
    return out


def _named(tool, args):
    """A call as tracekit report names it when its arguments were read, else its tool alone (NO_ARGS says why)."""
    return report.call_text(tool, args) if args is not None else one_line(tool or "?")


def _details(key, records, size, calls, content, rep, verdict):
    """The account's lines from the run's `records` (those the checkpoint of `size` records covers, then the rest).
    What each hold came to and the gaps are view.review's, from report `rep`; what review doesn't give is matched here:
    each decision's result, and the files the hook reported for its call."""
    outcomes = {}
    rv = view.review(records, rep, verdict, outcomes)
    decided, by_id, by_tool_call, requested = {}, {}, {}, {}
    for x in records:
        e, d = x["event"], x["event"].get("data") or {}
        t = e["type"]
        if t == "policy.decision":
            c = decided[e["run_seq"]] = {"run_seq": e["run_seq"], "tool": d.get("tool"),
                                         "tool_call_id": d.get("tool_use_id") or e.get("tool_call_id"),
                                         "decision": d.get("decision"), "ts": e.get("ts"), "verified": e["seq"] < size,
                                         "result": False, "files": 0, "hold": outcomes.get(e["run_seq"]),
                                         "record": x}
            by_id[d.get("decision_id")] = c
            by_tool_call[c["tool_call_id"]] = c
        elif t == "tool.result" and d.get("decision_id") in by_id:
            by_id[d["decision_id"]]["result"] = True
        elif t == "approval.request":   # which approval a hold's call waited on, to name it
            requested[(d.get("binding") or {}).get("tool_call_id") or e.get("tool_call_id")] = d.get("approval_id")
        elif t == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            c = by_tool_call.get(e.get("tool_call_id"))
            if c:
                c["files"] += sum(isinstance(ch, dict) and ch.get("op") in ("created", "modified", "deleted")
                                  for ch in d["changes"])
    last = [decided[k] for k in sorted(decided)][-calls:] if calls else []
    held = [decided[k] for k in sorted(decided) if decided[k]["hold"] in UNANSWERED]
    args = {}
    if content and (last or held):
        try:
            args = content(key[1], [c["record"] for c in {id(c): c for c in last + held}.values()])
        except Exception:   # the vault's content doesn't open its record, or no signer to read it from: none shown
            args = {}
    shown = []
    for c in last:
        shown.append({"call": _named(c["tool"], args.get(c["run_seq"])), "args": c["run_seq"] in args,
                      "tool_call_id": c["tool_call_id"],
                      "decision": DECIDED.get(c["decision"], c["decision"]), "hold": c["hold"], "result": c["result"],
                      "files": c["files"], "ts": c["ts"], "verified": c["verified"]})
    ws = _extract_workspace(records, {})
    return {"calls": shown, "calls_total": len(decided),
            "unanswered": [{"approval_id": requested.get(c["tool_call_id"]), "tool_call_id": c["tool_call_id"],
                            "call": _named(c["tool"], args.get(c["run_seq"])), "outcome": c["hold"], "ts": c["ts"]}
                           for c in held],
            "files": {k: ws[k] for k in ("records", "created", "modified", "deleted", "total")},
            "gaps": [{"kind": k, "n": n, "words": rv.get("gap_words", {}).get(k, k)}
                     for k, n in sorted(rv["gaps"].items())]}


def _call_line(c):
    words = [c["call"], c["decision"] if not c["hold"] else f"held, {c['hold']}"]
    if c["result"]:
        words.append("got a result")
    elif c["decision"] == "blocked":
        words.append("did not run")
    elif c["hold"] and not c["hold"].startswith(RAN):   # held, and never approved: the signer let it go no further
        words.append("no result: it never ran")
    else:
        words.append("no result recorded")
    if c["files"]:
        words.append(f"the hook reported {c['files']} file change{'s' * (c['files'] != 1)}")
    return " · ".join(words) + (f" ({NOT_COVERED})" if not c["verified"] else "")


def text(rep, config=None, data_dir=None):
    """The account or the list, as a person reads it."""
    flags = report.store_flags(config, data_dir) or " --dev"
    if "runs" in rep:
        if rep["store"]["verdict"] == "failed":
            lines = [f"The store fails its check: {rep['store']['detail']}. Each run below is named from the store, "
                     "not verified."]
        else:
            lines = []
        if not rep["runs"]:
            return "\n".join(lines + [f"No run ended without finishing: every open run has a record from the last "
                                      f"{_dur(rep['silent_s'])} of the log, and the signer closed none for being "
                                      "idle."])
        lines.append(f"Runs that ended without finishing (silent for {_dur(rep['silent_s'])} or more, or closed by the "
                     "signer for being idle), newest first:")
        for x in rep["runs"]:
            if x["failed"]:   # what a run that fails its check says of itself isn't read
                lines.append(f"  {x['run_id']}: FAILED: {x['failed']}")
                continue
            n = x["unanswered"]
            held = f" · {n} held call{'s' * (n != 1)} not answered" if n else ""
            lines.append(f"  {x['agent']} {x['run_id']}: {x['how']}{held}")
        lines.append(f"Each is named from the store; `tracekit postmortem RUN{flags}` checks a run's records and gives "
                     "its account.")
        return "\n".join(lines)
    if rep["verdict"] == "failed":
        return f"Run {rep['run_id']}: FAILED: {rep['detail']}. Its records aren't read: nothing here is verified."
    lines = [f"Run {rep['run_id']} ({rep['agent']}): {rep['how']}."]
    newer = rep["records"] - rep["covered"]
    if rep["verdict"] == "pending":
        lines.append(f"None of its {rep['records']} records is covered by a checkpoint yet, so all are shown as "
                     "recorded, not verified (the signer signs one every 10 s while the log grows; one that stopped "
                     "signs none).")
    else:
        lines.append(f"{'Verified up to record ' + str(rep['covered']) + ' of' if newer else 'All'} {rep['records']} "
                     f"records{'' if newer else ' verified'} (the signer's checkpoint of {rep['checkpoint']:,} "
                     "records, "
                     f"at {rep['detail']} assurance)" + (
                         f"; the last {newer} {'are' if newer != 1 else 'is'} {NOT_COVERED}, so shown as recorded, not "
                         "verified." if newer else "."))
    if rep["calls"]:
        n = len(rep["calls"])
        lines += ["", f"Its last {n} call{'s' * (n != 1)} of {rep['calls_total']}, oldest first:"]
        lines += [f"  {_call_line(c)}" for c in rep["calls"]]
        if any(not c["result"] and c["decision"] in ("allowed", "flagged") and not c["hold"] for c in rep["calls"]):
            lines.append(QUIET)
        if not all(c["args"] for c in rep["calls"]):
            lines.append(NO_ARGS)
    else:
        lines += ["", "It made no calls."]
    lines.append("")
    if rep["unanswered"]:
        lines.append(f"Held calls nobody answered: {len(rep['unanswered'])}: " + "; ".join(
            u["call"] + (f" (approval {u['approval_id']})" if u["approval_id"] else "") for u in rep["unanswered"]) + ".")
    else:
        lines.append("Held calls nobody answered: none.")
    f = rep["files"]
    ops = ", ".join(f"{f[k]} {k}" for k in ("created", "modified", "deleted") if f[k])
    lines.append(f"Files the hook reported changed: {f['total']}" + (f" ({ops})" if ops else "")
                 + ", the hook's word, not checked against the disk." if f["records"] else
                 "Files the hook reported changed: no report in the record.")
    lines.append("Gaps: " + ("; ".join(f"{g['words']} ×{g['n']}" for g in rep["gaps"]) if rep["gaps"] else
                             "none signed."))
    lines.append("")
    lines.append(f"Next: `tracekit export --v2{flags} --run {rep['run_id']}` makes a bundle of it"
                 + (" as it stands" if rep["ending"] in ("silent", "unknown", "quiet") else "")
                 + ", for `tracekit verify` to check.")
    return "\n".join(lines)


def _seconds(value):
    """--silent: `<N>s`, `<N>m`, `<N>h` or `<N>d`, as seconds."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd])", value.strip().lower())
    if not m:
        raise argparse.ArgumentTypeError(f"{value[:40]!r} is not a time such as 10m, 2h or 90s")
    return float(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit postmortem", description="a plain account of a run that ended without "
                                 "finishing: when it went silent, its last calls and whether each got a result, the "
                                 "holds nobody answered, the files the hook reported changed, and its gaps; only "
                                 "records a checkpoint covers are said as verified. Without RUN, the runs that ended "
                                 "so. An operator summary, not evidence.")
    ap.add_argument("run", nargs="?", help="the run to account for (default: list the runs that ended without "
                                           "finishing)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the one the store names")
    ap.add_argument("--tenant", help="this tenant's runs only (default: every tenant's)")
    ap.add_argument("--silent", type=_seconds, default=SILENT_S, help="how long an open run has had no record, by the "
                    "log's newer records, before it is listed: 10m, 2h, 90s (default: 10m)")
    ap.add_argument("--calls", type=int, default=CALLS, help=f"the last calls an account names (default: {CALLS})")
    ap.add_argument("--json", action="store_true", help="print the list or the account as one JSON object")
    a = ap.parse_args(argv)
    if a.silent < 0 or a.calls < 0:
        ap.error("--silent and --calls can't be negative")
    try:
        cfg = report.store_config(a.config, a.data_dir)
        if a.run:
            notes = []
            dev = not (a.config or a.data_dir)
            content = view.dev_content_source("tracekit postmortem", report.running, notes.append) if dev else None
            rep = account(cfg, a.run, a.silent, a.tenant, a.log_vkey, a.calls, content)
            for n in notes:
                print(f"tracekit postmortem: {n}", file=sys.stderr)
            failed = rep["verdict"] == "failed"
        else:
            rep = listing(cfg, a.silent, a.tenant, a.log_vkey)
            failed = rep["store"]["verdict"] == "failed" or any(x["failed"] for x in rep["runs"])
    except LookupError as e:
        print(f"tracekit postmortem: {e.args[0]}", file=sys.stderr)
        return 2
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit postmortem: {e}", file=sys.stderr)
        return 1
    print(json.dumps(rep, indent=2) if a.json else text(rep, a.config, a.data_dir))
    return int(failed)   # as tracekit verify: 1 when a record fails its check


if __name__ == "__main__":
    sys.exit(main())
