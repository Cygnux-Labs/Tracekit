"""v2 signer records -> why runs, and why content checked against the signer's commitments.

    tracekit why import --store DATA_DIR --out runs                  # a signer's store, read-only
    tracekit why import --bundle run.tkb --trust trust.json --out runs
    tracekit why verify runs/tk-<run>-<hash> --salts salts.jsonl     # `tracekit signer reveal` lines

One why run per v2 run (tk-<run id>-<hash>: _target), each event citing the signed record it came from (`tracekit`: log_id, seq,
run_id, run_seq, the record's hash and, where it has one, its commitment). The signer keeps commitments, never
content: observed inputs and tool results import as "content committed, not in the log", model exchanges as
decisions over what the run had observed so far, and each decision's provenance as observed edges from the record
that brought a value into the run to the call that used it.

A why log under --out that cites v2 runs (the signer-backed runtime wrote it) is merged with them instead, into
tk-<why run id>: content from the why log, citations, verdicts and provenance from the signed records. An event whose
citation does not match its record is flagged (`tracekit_mismatch`) and raised as a high evidence alert. Whether the
content matches what the signer committed to is checked only with the record's salt (`verify --salts`).
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
from typing import Any, Dict, List, Optional

from .. import privacy, provenance
from ..format.canon import event_hash as jcs_hash
from ..policy2.engine import Engine
from .core import COMMITTED, GENESIS, SCHEMA, UNFINISHED, Run, content_hash, event_hash, load_run, verify
from .evals import list_runs

NO_OUTCOME = "the signer recorded no outcome: the call may have run"
CHECK_FILE = "content-check.json"


# --------------------------------------------------------------------------- sources

def _store(data_dir: str):
    from ..signer.service import reader
    if not os.path.isdir(os.path.join(data_dir, "store")):
        raise FileNotFoundError(f"{data_dir} is not a signer data dir: it has no store/")
    return reader({"data_dir": data_dir})


def store_runs(data_dir: str) -> Dict[str, int]:
    """run_id -> number of records of every client run in the store of signer data dir `data_dir`."""
    from ..signer.pipeline import SIGNER_RUN
    r = _store(data_dir)
    try:
        return {key[1]: run["run_seq"] + 1 for key, run in list(r.runs.items()) if key != SIGNER_RUN}
    finally:
        r.close()


def store_records(data_dir: str, run: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
    """run_id -> records of every client run (or only run `run`) in the store of signer data dir `data_dir`, read
    without its lock. A why log cites a run by its id alone, so a run id two tenants share is left out: which tenant's
    records it means can't be told."""
    from ..signer.pipeline import SIGNER_RUN
    r = _store(data_dir)
    try:
        keys = [key for key in list(r.runs) if key != SIGNER_RUN and run in (None, key[1])]
        ids = [key[1] for key in keys]
        return {key[1]: list(r.iter_run(*key)) for key in keys if ids.count(key[1]) == 1}
    finally:
        r.close()


def bundle_records(path: str, trust: str, memo=None):
    """(run_id -> records, report, exit code) of a v2 bundle (its path, or {name: bytes} of its files from
    bundle_v2.bundle); no records unless it verifies against `trust`. The file is read once, so the records are the
    ones verified, as the verifier parsed them. `memo`: verify.v2's (tracekit view's watcher keeps one, a v2.Memo:
    records it checked are not checked for signature and schema again, nor the records of a run it checked before
    parsed again)."""
    from ..verify import v2
    if not isinstance(path, dict):
        with open(path, "rb") as f:
            path = io.BytesIO(f.read())
    runs = {}
    rep, code = v2.verify(path, trust, memo=memo, runs=runs)
    if code:
        return {}, rep, code
    return {recs[0]["event"]["run_id"]: recs for recs in runs.values()}, rep, code


# --------------------------------------------------------------------------- records

def cite(rec: Dict[str, Any]) -> Dict[str, Any]:
    e, d = rec["event"], rec["event"]["data"]
    c = {"log_id": e["log_id"], "seq": e["seq"], "run_id": e["run_id"], "run_seq": e["run_seq"], "type": e["type"],
         "hash": rec["hash"]}
    commitment = ((d.get("output") or {}).get("hash") if e["type"] in ("input.observed", "tool.result")
                  else d.get("args_commitment") if e["type"] == "policy.decision"
                  else d.get("content_digest") if e["type"] == "model.exchange"
                  else d.get("paths_commitment") or d.get("args_commitment") or d.get("value_commitment")
                  or d.get("result_commitment") if e["type"] == "ext" else None)
    if commitment:
        c["commitment"] = commitment
    return c


def _call_id(r: Dict[str, Any]) -> Optional[str]:
    """The call id a record names (view.Translator's): its tool_use_id, its approval's binding's, or the event's."""
    e, d = r["event"], r["event"].get("data") or {}
    return d.get("tool_use_id") or (d.get("binding") or {}).get("tool_call_id") or e.get("tool_call_id")


def held_calls(recs: List[Dict[str, Any]], *, joins=None):
    """(folds, owners) of a run's records. owners: approval_id -> the run_seq of the decision its request was for (the
    latest decision under the request's call id and attempt). folds: run_seq -> the held call's run_seq, for each decision
    that belongs to an existing hold. A signer-written join folds an ask that has no result or used the approval
    before its result. When given, joins receives retry -> original hold even for retries that ran without consuming.
    For earlier records without explicit joins, a consume whose ext.approval.decision names a
    decision (format 1.8) folds it when it is an ask of the held call's tool and tool_call_id (a later attempt included),
    recorded after the held call and before the consume, and the consume is under that decision's own call and attempt;
    another name, or one the bundle doesn't hold there, is a call of its own. Without the name a consume gives a call id
    and attempt, not a decision, so a decision is that retry only when all hold: it asks, for the held call's tool, id and
    attempt; it has no approval request of its own; no binding_mismatch of the held call's approval comes after it; a
    consume of that approval under the id does. When in doubt a decision is a call of its own: a call shown twice is a
    small fault, a deny hidden under an approved call a serious one."""
    decs, owners, mism, cons = {}, {}, {}, {}   # (id, attempt) -> its decisions; approval_id -> (its owner, key)
    named = {}                                  # approval_id -> (decision_id, the consume's run_seq, its key)
    dec_by_id = {}                              # decision_id -> (run_seq, key, tool, decision)
    joined, results = [], {}
    for r in recs:
        e, t, d = r["event"], r["event"]["type"], r["event"]["data"]
        key = (_call_id(r), e.get("attempt"))
        if t == "policy.decision":
            decs.setdefault(key, []).append((e["run_seq"], d.get("tool"), d.get("decision")))
            if d.get("decision_id"):
                dec_by_id[d["decision_id"]] = (e["run_seq"], key, d.get("tool"), d.get("decision"))
        elif t == "approval.request" and decs.get(key):
            owners[d.get("approval_id")] = decs[key][-1], key
        elif t == "approval.binding_mismatch":
            mism[d.get("approval_id")] = e["run_seq"]   # the latest
        elif t == "approval.consumed":
            cons.setdefault(d.get("approval_id"), []).append((e["run_seq"], key))
            ext = e.get("ext") if isinstance(e.get("ext"), dict) else {}
            if isinstance(ext.get("approval.decision"), str):
                named.setdefault(d.get("approval_id"), []).append((ext["approval.decision"], e["run_seq"], key))
        elif t == "ext" and e.get("source") == "signer" and d.get("name") == "approval.joined" \
                and isinstance(d.get("approval_id"), str) and d["approval_id"] in owners \
                and isinstance(d.get("decision_id"), str):
            joined.append((d["approval_id"], d["decision_id"], e["run_seq"], key))
        elif t == "tool.result" and d.get("decision_id"):
            results.setdefault(d["decision_id"], e["run_seq"])
    folds, own = {}, {o[0][0] for o in owners.values()}
    for aid, ((h, tool, _), key) in owners.items():
        if aid in named:   # the consume names its decision (format 1.8): the named ask folds; another kind stays visible
            for did, cseq, ckey in named[aid]:
                seq, dkey, dtool, decision = dec_by_id.get(did, (None, None, None, None))
                # the consume must be the named decision's own call and after it; the retry may be a later attempt
                # of the held call's id (the signer reuses the approval), never another call's
                if seq is not None and seq > h and cseq > seq and ckey == dkey and dkey[0] == key[0] \
                        and dtool == tool and decision == "ask" and seq not in own:
                    folds[seq] = h
            continue
        for seq, dtool, decision in decs[key]:
            if seq > h and decision == "ask" and dtool == tool and seq not in own and mism.get(aid, -1) < seq \
                    and any(c > seq and k == key for c, k in cons.get(aid, ())):
                folds[seq] = h
    for aid, did, join_seq, key in joined:
        seq, dkey, tool, decision = dec_by_id.get(did, (None, None, None, None))
        (held, held_tool, _), _ = owners[aid]
        if seq is None or seq >= join_seq or seq in own \
                or dkey != key or decision != "ask" or tool != held_tool:
            continue
        if joins is not None:
            joins[seq] = held
        if did not in results or any(cdid == did and ckey == key and join_seq < cseq < results[did]
                                     for cdid, cseq, ckey in named.get(aid, ())):
            folds[seq] = held
        else:
            folds.pop(seq, None)
    return folds, {aid: o[0][0] for aid, o in owners.items()}


def _calls(recs: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """call (run_seq) -> {"decision", "result": records, "approval": {decision, approver, self_approved}}; an approval
    that expired, was abandoned or revoked before anyone answered it is that decision ("expired", ...). The agent's retry
    of a held call that consumed that call's approval (signer _reusable) has its approval and `retry_of`, the held call;
    the held call, blocked at once, `ran_by`, the retry. A call is the latest decision of its id and attempt, an
    earlier one that ran (its result before or after the later decision), or the held call a decision folds into
    (held_calls); an approval's records are the call's its request was for, and a result the call of the decision it
    names (decision_id): a decision that did not run and is not its id and attempt's latest call is not in the log."""
    calls: Dict[int, Dict[str, Any]] = {}
    cur: Dict[tuple, int] = {}   # (id, attempt) -> its latest call
    replaced = set()   # calls a later decision under their id and attempt replaced: dropped at the end if never run
    asked: Dict[str, str] = {}   # approval id -> its call (a later approval record may not name the call)
    joins = {}
    folds, owners = held_calls(recs, joins=joins)
    appr, used, decs, did = {}, set(), {}, {}   # call (run_seq) -> its approval; calls whose approval was used;
    joined_decisions = {}
    for r in recs:                               # (id, attempt) -> calls; decision_id -> its call
        e, t, d = r["event"], r["event"]["type"], r["event"]["data"]
        aid, tid = d.get("approval_id"), _call_id(r)
        if t == "policy.decision":
            seq = did[d.get("decision_id")] = folds.get(e["run_seq"], e["run_seq"])
            key = (tid, e.get("attempt"))
            if key in cur and cur[key] != seq:
                replaced.add(cur[key])
            replaced.discard(seq)   # a decision folded into a replaced held call makes it the latest again
            cur[key] = seq
            if seq != e["run_seq"] and e["run_seq"] in joins:
                joined_decisions[d["decision_id"]] = r
            else:
                calls[seq] = {"decision": r, "seq": seq}
            decs.setdefault(key, []).append((seq, d["decision"]))
        elif t == "tool.result" and (key := (tid, e.get("attempt"))) in cur:
            # the decision it completes, as the signer signed it (any open decision: a deny or a hold nobody answered
            # that ran anyway ran); without one, the latest under its id and attempt that could have run
            ran = did.get(d.get("decision_id")) if d.get("decision_id") else next(
                (s for s, dec in reversed(decs.get((tid, e.get("attempt")), ())) if dec in ("allow", "flag") or s in used), None)
            if ran in calls:
                calls[ran]["result"] = r
                if d.get("decision_id") in joined_decisions:
                    calls[ran]["decision"] = joined_decisions[d["decision_id"]]
        elif t == "approval" and aid in owners:
            appr[owners[aid]] = {k: d.get(k) for k in ("decision", "approver", "self_approved")}
        elif t == "approval.request":
            asked[aid] = (d.get("binding") or {}).get("tool_call_id")
        elif t == "approval.consumed" and aid in owners:
            held, retry = asked.get(aid), e.get("tool_call_id")
            retry_seq = cur.get((retry, e.get("attempt")))
            if retry == held or retry_seq == owners[aid]:
                used.add(owners[aid])
            elif retry_seq is not None and retry_seq not in joins and appr.get(owners[aid]):
                used.add(retry_seq)
                appr[retry_seq] = {**appr[owners[aid]], "retry_of": held}
                appr[owners[aid]]["ran_by"] = retry
        elif t in ("approval.expired", "approval.abandoned", "approval.revoked") and aid in owners:
            if (appr.get(owners[aid]) or {}).get("decision") in (None, "approve"):
                appr[owners[aid]] = {"decision": t.split(".")[1], "approver": None, "self_approved": False}
    for seq in replaced:
        if "result" not in calls[seq]:
            del calls[seq]
    for c in calls.values():
        if c["seq"] in appr:
            c["approval"] = appr[c["seq"]]
    return calls


def signed(run: Run, records: Dict[str, List[Dict[str, Any]]]):
    """(the exact edges the signer's `records` back in why run `run`, influence.signed_edges; the run_seq of each such
    call's signed decision, by its node; merge's alerts on the log) over records the caller read and checked: no edges
    when the log fails merge's check against them (a citation that doesn't match its record or its agent's run, a
    record cited twice, one the log owes and doesn't cite, a run it cites that isn't among them). A call's record is the
    one it cites, and a result is the call of the decision it names. An edge stays only where the source's content in
    the log holds the call's argument in the log, as the index reads values: a log that gives a call another call's
    citation (merge's check can't tell) otherwise traces it to content its argument isn't in. A call whose arguments are
    only their commitment (an import of its records alone) has no argument in the log to say otherwise."""
    from .influence import signed_edges
    alerts = check(run, records)[1]   # each problem of an event is an alert too
    if alerts:
        return frozenset(), {}, alerts
    decision_of, record, decision = lookups(records)
    by_id = run.by_id()
    edges = frozenset(e for e in signed_edges(run, decision_of, record) if _logged(run, by_id, *e))
    calls = {e[0] for e in edges}
    return edges, {"ev:" + ev["id"]: (ev["tracekit"]["run_id"], decision(ev["tracekit"]["run_id"], ev["tracekit"]["run_seq"]))
                   for ev in run.of_type("action") + run.of_type("held") if "ev:" + ev["id"] in calls}, []


def _logged(run: Run, by_id: Dict[str, Dict[str, Any]], call: str, field: Any, kind: Any, _seq: Any, src: str) -> bool:
    """Whether the content source event `src` brought, in the log, holds argument `field` of `call` in the log as a
    value of `kind` the index reads (a call's arguments as the signer reads them, without an address's host); true for
    a call whose arguments are only their commitment."""
    args = run.value(by_id[call[3:]].get("args_ref"))
    if isinstance(args, dict) and args.get("content") == COMMITTED:
        return True
    ev = by_id[src[3:]]
    held = run.value(ev.get("ref") if ev["type"] in ("input", "message") else ev.get("result_ref"))
    if not isinstance(args, dict) or field not in args or isinstance(held, dict) and held.get("content") == COMMITTED:
        return False
    return bool({(k, v) for k, v in provenance.values(args[field], email_hosts=False)[0] if k == kind}
                & set(provenance.values(held)[0]))


def lookups(records: Dict[str, List[Dict[str, Any]]]):
    """(decision_of, record, decision) over signed records: the provenance the decision of the call a record is of
    recorded (a result is the call of the decision it names, never another decision under its tool call id; that the
    call is of the tool, merge's check says); a record's type, trust and source; the run_seq of a record's call's
    decision."""
    at = {rid: _at(_calls(recs)) for rid, recs in records.items()}
    index = {(r["event"]["run_id"], r["event"]["run_seq"]): r["event"] for recs in records.values() for r in recs}

    def decision_of(run_id, run_seq, _tool):
        call = at.get(run_id, {}).get(run_seq)
        return (call["decision"]["event"]["data"].get("provenance") or []) if call else None

    def record(run_id, run_seq):
        e = index.get((run_id, run_seq))
        return e and (e["type"], e["data"].get("trust"), e["data"].get("source"))
    return decision_of, record, lambda run_id, run_seq: at[run_id][run_seq]["decision"]["event"]["run_seq"]


def _at(calls: Dict[int, Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """The call each of its decision and result records (run_seq) is."""
    return {c[k]["event"]["run_seq"]: c for c in calls.values() for k in ("decision", "result") if k in c}


def _policy(call: Dict[str, Any], reasons: Dict[str, Dict[str, Dict[str, str]]]) -> Dict[str, Any]:
    d = call["decision"]["event"]["data"]
    known = reasons.get(d["policy_hash"], {})
    p = {"decision": d["decision"], "rule_ids": d["rule_ids"], "policy_hash": d["policy_hash"],
         "reasons": [known.get(i, {}).get("reason", "") for i in d["rule_ids"]]}
    if "approval" in call:
        p["approval"] = call["approval"]
    return p


def _provenance(call: Dict[str, Any], event_of) -> List[Dict[str, Any]]:
    """The decision's provenance entries, each with the why event of the record that brought the value."""
    e = call["decision"]["event"]
    return [{"field": p["field"], "kind": p["kind"], "record": p["source"]["run_seq"],
             **({"tool": p["source"]["tool"]} if p["source"].get("tool") else {}),
             "from_event": event_of(e["run_id"], p["source"]["run_seq"])} for p in e["data"].get("provenance") or []]


def _blocked(policy: Dict[str, Any]) -> Dict[str, Any]:
    return {"error": "blocked by policy: " + (", ".join(policy["rule_ids"]) or policy["decision"]), **policy}


def _evidence(recs: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    from tracekit import spool
    out, accounted = [], spool.read(recs)[0]   # a gap the hook's account of it fully explains is no alert
    for r in recs:
        e, d = r["event"], r["event"]["data"]
        where = f"run {e['run_id']} record {e['run_seq']}, log {e['log_id']} seq {e['seq']}"
        if e["type"] == "capture.gap" and (e["run_id"], e["run_seq"]) in accounted:
            continue
        if e["type"] == "capture.gap":
            out.append({"title": "The signer recorded a capture gap: events may be missing",
                        "detail": f"{d.get('kind', '')}: {d.get('reason', '')} ({where})"})
        elif e["type"] == "trace.tamper":
            out.append({"title": "The signer recorded tampering", "detail": f"{d.get('kind', '')} ({where})"})
    return out


def _target(out_dir: str, run_id: str, tenant: str = "") -> str:
    """The folder of the why run of `run_id` of `tenant`: readable, and unique however the id is spelled (the readable
    part is cut and sanitized; the hash covers the tenant and the whole id)."""
    tag = hashlib.sha256(f"{tenant}\0{run_id}".encode()).hexdigest()[:16]
    return os.path.join(out_dir, "tk-" + "".join(c if c.isalnum() or c in "-_." else "_" for c in run_id)[:80] + "-" + tag)


class _Writer:
    """A new why run under out_dir: hash-chained events and content-addressed blobs."""

    def __init__(self, out_dir: str, run_id: str, tenant: str = ""):
        self.path = _target(out_dir, run_id, tenant)
        self.run_id = os.path.basename(self.path)
        if os.path.exists(os.path.join(self.path, "events.jsonl")):
            raise FileExistsError(f"{self.path} already exists; remove it to re-import")
        os.makedirs(os.path.join(self.path, "blobs"), exist_ok=True)
        self.events: List[Dict[str, Any]] = []

    def blob(self, v: Any) -> str:
        ref = content_hash(v)
        with open(os.path.join(self.path, "blobs", ref[7:] + ".json"), "w", encoding="utf-8") as f:
            json.dump({"v": v}, f, sort_keys=True, ensure_ascii=False, default=str)
        return ref

    def emit(self, agent: str, etype: str, ts: str, rec: Optional[Dict[str, Any]] = None,
             also: Optional[Dict[str, Any]] = None, **body: Any):
        # an imported event's id is its run's, seq and type: the same on every import of a growing run
        eid = body.pop("id", None) or hashlib.sha256(f"{self.run_id}|{len(self.events)}|{etype}".encode()).hexdigest()[:32]
        ev = {"schema": SCHEMA, "seq": len(self.events), "id": eid,
              "prev_hash": self.events[-1]["hash"] if self.events else GENESIS, "ts": ts, "run_id": self.run_id,
              "agent": agent, "type": etype, **body}
        if rec is not None:
            ev["tracekit"] = {**cite(rec), **(also or {})}
        ev["hash"] = event_hash(ev)
        self.events.append(ev)
        return ev

    def close(self) -> str:
        with open(os.path.join(self.path, "events.jsonl"), "w", encoding="utf-8") as f:
            for ev in self.events:
                f.write(json.dumps(ev, sort_keys=True, ensure_ascii=False) + "\n")
        return self.path


# --------------------------------------------------------------------------- one v2 run

def _result_trust(decision: Dict[str, Any], reasons, engines: Dict[str, Any]) -> str:
    """A call's result's trust under the policy its decision records (its `untrusted` list); a policy `reasons` doesn't
    have reads untrusted, so nothing unknown is shown as trusted."""
    h = decision.get("policy_hash")
    if h not in engines:
        pol = getattr(reasons, "policies", {}).get(h)
        engines[h] = pol and Engine(pol)
    return "trusted" if engines[h] and not engines[h].untrusted_results(decision["tool"]) else "untrusted"


def _is_call(ex: List[Dict[str, Any]]) -> bool:
    """Whether an exchange's records `ex` hold a model call: a response, with a request, content, a tool use, an error,
    or a stop reason or streaming (the Vercel AI SDK adapter's streamed answer has no content_digest)."""
    return any(x.get("phase") != "request" for x in ex) and any(
        x.get("phase") == "request"
        or any(x.get(k) for k in ("content_digest", "tool_uses", "error", "stop_reason", "streamed")) for x in ex)


def convert(recs: List[Dict[str, Any]], out_dir: str, reasons: Dict[str, Dict[str, Dict[str, str]]]) -> str:
    first = recs[0]["event"]
    w = _Writer(out_dir, first["run_id"], first["tenant"])
    agent = (first["data"].get("agent") or {}).get("name") if first["type"] == "run.registered" else None
    agent = agent or "main"
    at = _at(_calls(recs))
    started = {agent}

    def who(e: Dict[str, Any], r: Dict[str, Any]) -> str:
        """The agent of record `e`: a sub-agent by its agent_id (the hook records no more of it), started once, the
        main agent otherwise; its calls are its own, not the main agent's."""
        sub = e.get("agent_id")
        if sub in (None, "main"):
            return agent
        if sub not in started:
            started.add(sub)
            w.emit(sub, "agent.start", e["ts"], r, parent=agent, role="subagent")
        return sub
    exchanges: Dict[str, List[Dict[str, Any]]] = {}
    for r in recs:
        if r["event"]["type"] == "model.exchange":
            exchanges.setdefault(r["event"]["data"]["exchange_id"], []).append(r)
    w.emit("run", "run.start", first["ts"], program="", seed=0, interventions=[], models=[], tools=[],
           sensitive_tools=[], untrusted_tools=[],
           meta={"source": "tracekit", "tracekit_runs": [first["run_id"]], "tenant": first["tenant"],
                 "records": len(recs), "agent": agent, "evidence_alerts": _evidence(recs)})
    by_seq: Dict[int, str] = {}
    final = recs[-1]["event"]["type"] == "run.final"   # an open run's newest calls may still be running
    seen: List[Dict[str, Any]] = []        # what the run had observed so far: a model exchange's context
    decision_of: Dict[str, str] = {}       # tool_use id -> the decision event of the exchange that asked for it
    results: Dict[str, Dict[str, Any]] = {}   # tool_use id -> the context entry of the call's result
    engines: Dict[str, Any] = {}           # policy hash -> its Engine (None: a policy `reasons` doesn't have)
    for r in recs:
        e, d, t = r["event"], r["event"]["data"], r["event"]["type"]
        ev = None
        if t == "run.registered":
            ev = w.emit(agent, "agent.start", e["ts"], r, parent=None, role="")
        elif t == "input.observed" and not _turn_end(r):
            kind = "task" if d["source"] == "task" and d["trust"] == "trusted" else "input"   # the run's own task only
            ev = w.emit(agent, "input", e["ts"], r, ref=w.blob({"content": COMMITTED, **d["output"]}),
                        source=d["source"], trust=d["trust"], kind=kind)
            seen.append({"ref": ev["ref"], "kind": kind, "source": d["source"], "trust": d["trust"],
                         "from_event": ev["id"]})
        # a model call: an exchange with a response (a transcript's prompt line is a request alone, no model call;
        # the prompt itself is the run's observed input) that holds more than usage (Codex's token record, signed after
        # the response it counts, is no call of its own)
        elif t == "model.exchange" and exchanges[d["exchange_id"]][0] is r and \
                _is_call([x["event"]["data"] for x in exchanges[d["exchange_id"]]]):
            ex = [x["event"]["data"] for x in exchanges[d["exchange_id"]]]
            uses = [u for x in ex for u in x.get("tool_uses") or []]
            # the results the LLM gateway (T2) recorded this exchange sending the model: in its context by the gateway's
            # own record, where the rest of the context is reconstructed
            sent = {i: results[i] for x in exchanges[d["exchange_id"]] if x["event"].get("source") == "gateway"
                    for i in x["event"]["data"].get("tool_results_sent") or () if i in results}
            ev = w.emit(who(e, r), "decision", e["ts"], r, model=d["model"], purpose="", params={}, seed=None,
                        context=list(seen) + list(sent.values()), ablated=[],
                        output=w.blob({"content": COMMITTED, "tool_uses": uses}),
                        usage=next((x["usage"] for x in ex if x.get("usage")), {}),
                        status="error" if any(x.get("error") for x in ex) else "ok", duration_ms=None,
                        context_mode="reconstructed")
            decision_of.update({u["id"]: ev["id"] for u in uses})
        elif t in ("policy.decision", "tool.result") and (call := at.get(e["run_seq"])) and \
                (call.get("result") or call["decision"]) is r:   # at its result, or at its decision if it never ran
            dd, pol = call["decision"]["event"]["data"], _policy(call, reasons)
            ran = t == "tool.result"
            # a call allowed (or approved) that has no result may have run: the signer recorded no outcome. A held call
            # whose retry ran under its approval was blocked at once: the retry is the call that ran (signer _reusable)
            # A hold nobody has answered yet may still run while its run is open: refused only once the run is final
            ap = call.get("approval") or {}
            refused = dd["decision"] == "deny" or (dd["decision"] == "ask" and (ap or final)
                                                   and (ap.get("decision") != "approve" or "ran_by" in ap))
            if not (ran or refused or final):   # still running, or its result not yet recorded: shown once it is
                if dd["decision"] == "ask" and t == "policy.decision":
                    # a hold nobody has answered, in an open run: marked, not a call that ran; the call it becomes
                    # (answered, or the run's end) replaces the marker on the next import
                    ev = w.emit(who(call["decision"]["event"], r), "held", e["ts"], r, {"tool_call_id": d["tool_use_id"]}, tool=dd["tool"],
                                args_ref=w.blob({"content": COMMITTED, "commitment": dd.get("args_commitment")}),
                                decision=decision_of.get(d["tool_use_id"]), sensitive=True, policy=pol,
                                provenance=_provenance(call, lambda _, seq: by_seq.get(seq)))
                    by_seq[e["run_seq"]] = ev["id"]
                continue
            res = {"content": COMMITTED, **d["output"]} if ran else _blocked(pol) if refused else {"error": NO_OUTCOME}
            extra = {} if ran or not refused else {"guard": {"verdict": "block", "alerts": [],
                                                             "reason": "Tracekit policy " + ", ".join(dd["rule_ids"])}}
            ev = w.emit(who(call["decision"]["event"], r), "action", e["ts"], r, {"tool_call_id": d["tool_use_id"],
                                                      **({"decision": cite(call["decision"])} if ran else {})},
                        tool=dd["tool"], args_ref=w.blob({"content": COMMITTED, "commitment": dd.get("args_commitment")}),
                        result_ref=w.blob(res), decision=decision_of.get(d["tool_use_id"]),
                        status=("ok" if d["ok"] else "error") if ran else "blocked" if refused else "error",
                        mode="live" if ran else "blocked" if refused else "unrecorded",
                        sensitive=dd["decision"] in ("deny", "ask") or bool(dd.get("provenance")), duration_ms=None,
                        policy=pol, provenance=_provenance(call, lambda _, seq: by_seq.get(seq)),
                        # a result's trust under the policy the call was decided under, as the signer indexed it
                        **({"trust": _result_trust(dd, reasons, engines)} if ran else {}), **extra)
            if ran:
                results[d["tool_use_id"]] = {"ref": ev["result_ref"], "kind": "result", "source": "tool:" + dd["tool"],
                                             "trust": ev["trust"], "from_event": ev["id"], "seen": "gateway"}
        elif t == "run.final":
            w.emit("run", "run.end", e["ts"], r, outcome=None)
        if ev is not None:
            by_seq[e["run_seq"]] = ev["id"]
    return w.close()


# --------------------------------------------------------------------------- a why log against its records

_CITING = ("agent.start", "input", "decision", "action", "held", "message")   # the events the runtime gives a citation


def _agent(recs: List[Dict[str, Any]]) -> str:
    first = recs[0]["event"] if recs else {}
    return ((first.get("data") or {}).get("agent") or {}).get("name") or "main" \
        if first.get("type") == "run.registered" else "main"


def _is_task(ev: Dict[str, Any]) -> bool:
    """The run's task: one why event, observed in each agent's run as that run registers."""
    return ev["type"] == "input" and ev["agent"] == "run" and ev.get("kind") == "task"


TURN_END = ":Stop"   # an input.observed source: <agent>:Stop, the hook's end-of-turn marker (findings_v2.STOP_HOOK)


def _turn_end(r: Dict[str, Any]) -> bool:
    """The hook's end-of-turn marker: an event of the session, with no content, not an input the run read."""
    d = r["event"]["data"]
    return r["event"]["type"] == "input.observed" and d["trust"] == "trusted" and str(d["source"]).endswith(TURN_END)


def _task_rec(r: Dict[str, Any]) -> bool:
    d = r["event"]["data"]
    return r["event"]["type"] == "input.observed" and d["source"] == "task" and d["trust"] == "trusted"


def _owed(recs: List[Dict[str, Any]], has_task: bool):
    """The records of a cited run that some why event must cite: every decision, result and observed input (the
    task's go to the log's task event), and the request of every model call the runtime made (a gateway's are its own)."""
    exchanges = set()
    for r in recs:
        t, d = r["event"]["type"], r["event"]["data"]
        if t in ("policy.decision", "tool.result") or (t == "input.observed" and not (has_task and _task_rec(r)) and not _turn_end(r)):
            yield r
        elif t == "model.exchange" and d.get("upstream") == "tracekit-why" and d["exchange_id"] not in exchanges:
            exchanges.add(d["exchange_id"])
            yield r


def _same(t: Dict[str, Any], rec: Dict[str, Any]) -> Optional[str]:
    """Which field an imported citation `t` gives otherwise than record `rec`, or None."""
    c = cite(rec)
    return next((k for k in ("log_id", "seq", "hash", "commitment") if k in t and t[k] != c.get(k)), None)


def _mismatch(ev: Dict[str, Any], t: Dict[str, Any], index: Dict[tuple, Dict[str, Any]],
              at: Dict[int, Dict[str, Any]], agent: Optional[str], results: set) -> Optional[str]:
    """Why the record `t` cites does not back event `ev`, or None. `results`: (run, tool call) of every cited result."""
    rec = index.get((t["run_id"], t["run_seq"]))
    if rec is None:
        return f"no record {t['run_seq']} in Tracekit run {t['run_id']}"
    e, d = rec["event"], rec["event"]["data"]
    if e["type"] != t["type"]:
        return f"record {t['run_seq']} is a {e['type']}, not a {t['type']}"
    if _same(t, rec):
        return f"its {_same(t, rec)} is not the record's"
    owner = ev.get("to") if ev["type"] == "message" else ev["agent"]   # a message is observed in the recipient's run
    if ev["type"] not in ("run.start", "run.end") and agent != owner:
        return f"run {t['run_id']} is agent {agent!r}'s, not {owner!r}'s"
    if ev["type"] == "agent.start" and (d.get("agent") or {}).get("name") != ev["agent"]:
        return f"the run was registered for agent {(d.get('agent') or {}).get('name')!r}"
    if ev["type"] in ("input", "message") and d["trust"] != ev["trust"]:
        return f"the record says {d['trust']}, the log {ev['trust']}"
    if ev["type"] == "input" and (ev.get("kind") == "task") != (d["source"] == "task" and d["trust"] == "trusted"):
        return "the log's kind is task and the record is not the run's task" if ev.get("kind") == "task" else \
            "the record is the run's task and the log's kind is not"
    if ev["type"] == "input" and d["source"] != ev["source"][:256]:
        return f"the record's source is {d['source']!r}"
    if ev["type"] == "decision" and d["model"] != ev["model"][:128]:
        return f"the record's model is {d['model']!r}"
    if ev["type"] == "held":
        call = at.get(t["run_seq"])
        if call is None or d.get("tool_use_id") != (t.get("tool_call_id") or ""):
            return f"the record is not about tool call {t.get('tool_call_id') or ''}"
        if e["type"] != "policy.decision" or d["decision"] != "ask" or call.get("approval") or "result" in call:
            return "the record says the call was answered or ran"
        if d["tool"] != ev["tool"]:
            return f"the record's tool is {d['tool']!r}"
    if ev["type"] == "action":
        tcid = t.get("tool_call_id") or ""
        call = at.get(t["run_seq"])
        if call is None or d.get("tool_use_id") != tcid:
            return f"the record is not about tool call {tcid}"
        if call["decision"]["event"]["data"]["tool"] != ev["tool"]:
            return f"the record's tool is {call['decision']['event']['data']['tool']!r}"
        if e["type"] == "tool.result":
            dc = t.get("decision") or {}
            if ev["status"] == "blocked":
                return "the record says the call ran"
            if (dc.get("run_id"), dc.get("run_seq")) != (t["run_id"], call["decision"]["event"]["run_seq"]):
                return "it does not cite the decision the call ran under"
            if _same(dc, call["decision"]):
                return f"its decision's {_same(dc, call['decision'])} is not the record's"
            if "error" in t and d["ok"]:
                return "the record says the call succeeded"
        elif ev["status"] != "blocked":
            return "the record says the call ran, and the log cites only its decision" if "result" in call \
                else "the signer recorded no outcome of the call"
        elif "result" in call and (t["run_id"], tcid) not in results:
            return "the record says the call ran"
    return None


def check(run: Run, records: Dict[str, List[Dict[str, Any]]]):
    """The why log `run` against the signed records of the runs it cites: (problem per event index, alerts on the log
    as a whole, the citations of the task's records). Each event's citation must match its record, belong to the
    agent the event is about and be cited once (a call held again, under the same tool call, cites its decision
    each time); an event the runtime cites must cite; every decision, result, observed input and model call of a
    cited run must be cited, so a log that drops one is caught."""
    index = {(r["event"]["run_id"], r["event"]["run_seq"]): r for recs in records.values() for r in recs}
    at = {rid: _at(_calls(recs)) for rid, recs in records.items()}
    cited = sorted({ev["tracekit"]["run_id"] for ev in run.events if ev.get("tracekit")})
    has_task = any(_is_task(ev) for ev in run.events)
    task = [cite(r) for rid in cited for r in records.get(rid, []) if _task_rec(r)] if has_task else []
    gateway = any(r["event"]["type"] == "model.exchange" and r["event"]["data"].get("upstream") != "tracekit-why"
                  for rid in cited for r in records.get(rid, []))
    results = {(ev["tracekit"]["run_id"], ev["tracekit"].get("tool_call_id")) for ev in run.events
               if (ev.get("tracekit") or {}).get("type") == "tool.result"}
    # the merged log is chained anew: a break in the original's chain must not vanish with it
    alerts = [{"title": "The why log failed its integrity check", "detail": p}
              for p in [p for p in verify(run) if not p.startswith(UNFINISHED)][:5]]
    alerts += [{"title": "A Tracekit run this log cites is not in the import",
                "detail": f"run {rid}: import the store or bundle that holds it"} for rid in cited if rid not in records]
    problems: Dict[int, str] = {}
    citers: Dict[tuple, List[int]] = {}
    for i, ev in enumerate(run.events):
        t = ev.get("tracekit")
        if "tracekit_task" in ev and ev["tracekit_task"] != task:
            problems[i] = "its citations are not the task's records"
        if not t:
            # lean: a decision is excused when a gateway recorded the run's model calls; match them by digest if needed
            if ev["type"] in _CITING and not _is_task(ev) and not (ev["type"] == "decision" and gateway):
                problems[i] = "it cites no signed record"
            continue
        for c in [t] + ([t["decision"]] if isinstance(t.get("decision"), dict) else []):
            citers.setdefault((c.get("run_id"), c.get("run_seq")), []).append(i)
        problem = _mismatch(ev, t, index, at.get(t["run_id"], {}), _agent(records.get(t["run_id"], [])), results)
        if problem:
            problems[i] = problem
    for (rid, seq), idx in citers.items():
        evs = [run.events[i] for i in idx]
        retried = all(e["type"] == "action" for e in evs) and len({e["tracekit"].get("tool_call_id") for e in evs}) == 1 \
            and sum(e["status"] != "blocked" for e in evs) <= 1
        if len(idx) > 1 and not retried:
            for i in idx:
                problems.setdefault(i, f"record {seq} of run {rid} is cited by {len(idx)} events")
    for rid in cited:
        for r in _owed(records.get(rid, []), has_task):
            e, d = r["event"], r["event"]["data"]
            if (rid, e["run_seq"]) not in citers:
                what = d.get("tool") or d.get("source") or d.get("model") or d.get("tool_use_id", "")
                alerts.append({"title": "A signed record no event of the why log cites",
                               "detail": f"{e['type']} {what} (run {rid} record {e['run_seq']}, log seq {e['seq']}): "
                                         "the why log leaves it out"})
    for i, p in sorted(problems.items()):
        ev = run.events[i]
        alerts.append({"title": f"{ev['type']} #{i} " + ("does not match the signed record it cites" if ev.get("tracekit")
                                                         else "cites no signed record"),
                       "detail": p + (f" (run {ev['tracekit']['run_id']} record {ev['tracekit']['run_seq']})"
                                      if ev.get("tracekit") else "")})
    return problems, alerts, task


def merge(run: Run, records: Dict[str, List[Dict[str, Any]]], out_dir: str,
          reasons: Dict[str, Dict[str, Dict[str, str]]]) -> str:
    """The why log `run` with each citation checked against `records` and the signed verdicts filled in."""
    problems, alerts, task = check(run, records)
    w = _Writer(out_dir, run.run_id)
    index = {(r["event"]["run_id"], r["event"]["run_seq"]): r for recs in records.values() for r in recs}
    at = {rid: _at(_calls(recs)) for rid, recs in records.items()}
    event_of = {(ev["tracekit"]["run_id"], ev["tracekit"]["run_seq"]): ev["id"]
                for ev in run.events if ev.get("tracekit")}
    cited = sorted({ev["tracekit"]["run_id"] for ev in run.events if ev.get("tracekit")})
    alerts = [a for rid in cited for a in _evidence(records.get(rid, []))] + alerts
    out = []
    for i, ev in enumerate(run.events):
        ev = {k: v for k, v in ev.items() if k not in ("schema", "seq", "prev_hash", "hash", "run_id")}
        t = ev.get("tracekit")
        if i in problems:
            ev["tracekit_mismatch"] = problems[i]
        elif t:
            rec = index[(t["run_id"], t["run_seq"])]
            ev["tracekit"] = {**cite(rec), **{k: t[k] for k in ("tool_call_id", "error") if k in t}}
            if ev["type"] in ("action", "held"):
                call = at[t["run_id"]][t["run_seq"]]
                if rec["event"]["type"] == "tool.result":
                    ev["tracekit"]["decision"] = cite(call["decision"])
                ev["policy"] = _policy(call, reasons)
                ev["provenance"] = _provenance(call, lambda rid, seq: event_of.get((rid, seq)))
        if _is_task(ev) and task:
            ev["tracekit_task"] = task
        out.append(ev)
    for v in run.blobs.values():
        w.blob(v)
    for ev in out:
        if ev["type"] == "run.start":
            ev["meta"] = {**(ev.get("meta") or {}), "source": "tracekit", "tracekit_runs": cited,
                          "merged_from": run.path, "evidence_alerts": alerts}
        w.emit(ev.pop("agent"), ev.pop("type"), ev.pop("ts"), **ev)
    return w.close()


def _plan(records: Dict[str, List[Dict[str, Any]]], out_dir: str):
    """(why logs to merge, runs to convert, imports already under out_dir that cite these records)."""
    merge_, rechecks, merged = [], [], set()
    for p in list_runs(out_dir) if os.path.isdir(out_dir) else []:
        run = load_run(p)
        cites = {ev["tracekit"]["run_id"] for ev in run.events if ev.get("tracekit")}
        if not cites & records.keys():
            continue
        if (run.start.get("meta") or {}).get("source") == "tracekit":
            rechecks.append(run)
        else:
            merge_.append(run)
            merged |= cites
    return merge_, [recs for rid, recs in records.items() if rid not in merged], rechecks


def recheck(records: Dict[str, List[Dict[str, Any]]], out_dir: str) -> List[tuple]:
    """(path, alerts) of each earlier import under out_dir (a log that says it is one) that cites these records,
    checked against them as a merge would: its citations are not taken on its word."""
    return [(run.path, a) for run in _plan(records, out_dir)[2] if (a := check(run, records)[1])]


def import_records(records: Dict[str, List[Dict[str, Any]]], out_dir: str,
                   reasons: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None) -> List[str]:
    """Merge every why log under out_dir that cites one of these runs; convert the others. Returns the run paths.
    Writes nothing when a run it would write exists (FileExistsError). `reasons`: view.policy_reasons(), computed here
    when not given (it compiles every shipped pack)."""
    if reasons is None:
        from ..view import policy_reasons
        reasons = policy_reasons()
    merge_, convert_, _ = _plan(records, out_dir)
    targets = [_target(out_dir, r.run_id) for r in merge_] + [_target(out_dir, recs[0]["event"]["run_id"],
                                                                       recs[0]["event"]["tenant"]) for recs in convert_]
    there = [t for t in targets if os.path.exists(os.path.join(t, "events.jsonl"))]
    if there:
        raise FileExistsError(f"{', '.join(there)} already exist{'s' if len(there) == 1 else ''}: remove "
                              f"{'it' if len(there) == 1 else 'them'} to re-import; nothing imported")
    os.makedirs(out_dir, exist_ok=True)
    return [merge(run, records, out_dir, reasons) for run in merge_] + [convert(recs, out_dir, reasons)
                                                                        for recs in convert_]


# --------------------------------------------------------------------------- content vs commitments

def _commitments(ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The citations of event `ev` that hold a commitment: its record's, an executed call's decision's (its
    arguments) and the task's records."""
    t = ev.get("tracekit") or {}
    out = [t] + ([t["decision"]] if isinstance(t.get("decision"), dict) else []) + list(ev.get("tracekit_task") or [])
    return [c for c in out if "commitment" in c]


def _digest(ev: Dict[str, Any], t: Dict[str, Any], run: Run) -> str:
    """The digest the signer committed to in the record `t` of event `ev`, recomputed from the why log's content."""
    if t["type"] == "input.observed":
        return jcs_hash(privacy.redact(run.value(ev["ref"]))[0])
    args = run.value(ev.get("args_ref"))
    if t["type"] == "tool.result":
        dotenv = isinstance(args, dict) and privacy.mentions_dotenv(*(args.get(k) for k in privacy.ACTION_FIELDS))
        sent = {"error": t["error"]} if "error" in t else {"result": run.value(ev["result_ref"])}
        return jcs_hash(privacy.redact(sent, dotenv)[0])
    if t["type"] == "policy.decision":
        return jcs_hash({"tool": ev["tool"], "args": args})
    return jcs_hash([run.value(c["ref"]) for c in ev["context"]])   # model.exchange: the exact context


def _salts(rows: List[Any]) -> Dict[int, Dict[str, Any]]:
    """log seq -> row of `tracekit signer reveal` rows; ValueError on a row that is not one."""
    out = {}
    for n, r in enumerate(rows, 1):
        if not (isinstance(r, dict) and type(r.get("seq")) is int and isinstance(r.get("type"), str)
                and isinstance(r.get("salt"), str) and re.fullmatch("[0-9a-f]{64}", r["salt"])):
            raise ValueError(f"salt row {n} is not a `tracekit signer reveal` line "
                             '({"seq": int, "type": record type, "salt": 64 hex digits})')
        out[r["seq"]] = r
    return out


def check_content(run: Run, salts: List[Any]) -> List[Dict[str, Any]]:
    """For each citation of a record with a commitment: matched, mismatched (content or salt does not match), not
    revealed (no salt for its record) or bad salt row (the row is for another type of record). Written to the run's
    content-check.json, where a mismatch becomes a high evidence alert. ValueError on a malformed row."""
    salt = _salts(salts)
    out = []
    for ev in run.events:
        for t in _commitments(ev):
            r = {"event": ev["id"], "seq": t["seq"], "type": t["type"], "agent": ev["agent"], "kind": ev["type"]}
            row = salt.get(t["seq"])
            if row is None:
                r["verdict"] = "not revealed"
            elif row["type"] != t["type"]:
                r["verdict"], r["detail"] = "bad salt row", f"the row is for a {row['type']} record"
            else:
                try:
                    digest = _digest(ev, t, run)
                except ValueError as e:   # content JCS can't encode: it cannot be what the signer committed to
                    digest, r["detail"] = "", str(e)
                mac = hmac.new(bytes.fromhex(row["salt"]), digest.encode(), "sha256").hexdigest()
                r["verdict"] = "matched" if digest and hmac.compare_digest(t["commitment"], "hmac-sha256:" + mac) \
                    else "mismatched"
                if r["verdict"] == "mismatched":
                    r.setdefault("detail", "content or salt does not match")
            out.append(r)
    if run.path:
        with open(os.path.join(run.path, CHECK_FILE), "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
    return out


def content_checks(run: Run) -> List[Dict[str, Any]]:
    p = os.path.join(run.path, CHECK_FILE) if run.path else ""
    if not p or not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as f:
        return json.load(f)
