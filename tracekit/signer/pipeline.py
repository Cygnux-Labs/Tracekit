"""The single writer of a record log (04-design §2.4, decision S1).

Handlers enqueue a function with a Reply and wait. One writer thread drains up to BATCH queued items (no linger) and
runs each against the cached run state: the request_id check, lifecycle and client counters here, then the item's own
checks and writes. A refused item is rolled back through the batch's undo log, so it leaves no state anywhere. The
writer assigns seq/prev_hash and run_seq/run_prev_hash, signs with the cached key and hands the whole batch to one
storage `append_batch` (which also appends the Merkle leaves); with ack-on-write the storage syncs in the background.

When the storage refuses a write (EIO, ENOSPC) the whole batch is rolled back and answered `unavailable`. The next item
after RECOVER_S reopens the storage, rebuilds the run state from it and writes a signed `signer_unavailable` gap first.
"""
import base64
import collections
import copy
import hashlib
import json
import logging
import queue
import re
import secrets
import threading
import time
import types
from collections import OrderedDict, deque

from tracekit import otel_agents
from tracekit.core import now_ts
from tracekit.format import registry
from tracekit.format.records import RecordError, RecordSigner, verify_record
from tracekit.schema import V2
from tracekit.signer import detect, labels, reconcile
from tracekit.signer.detect import epoch
from tracekit.signer.rpc_schema import RPCError
from tracekit.signer.runtoken import subject
from tracekit.storage.base import ZERO_HASH, StorageCorrupt, registry_tree

BATCH = 512
TAIL = 1024          # records whose signatures are checked on every open; `tracekit signer fsck` checks them all
RECOVER_S = 1.0
DONE_MAX = 100_000   # request_ids remembered for retries
DONE_PER_IDENTITY = 10_000   # of them, at most this many per identity, so no caller evicts another's
SPOOL_CALLS = 4096   # the calls of a run's spool lines remembered, for a late result's check (SignerService._spool)
SIGNER_RUN = ("tracekit", "tracekit/signer")   # signer-level records; "/" keeps it out of reach of client run_ids
# a tenant's signer records (content.accessed, content.erased) go in that tenant's run SIGNER_RUN[1]: never swept
EXPIRED = "the record key's certificate has expired and the issuer has not renewed it yet"
_MISSING = object()


def new_run(tenant, run_id):
    """`closed`: run.closing written, late records only; `final`: run.final written, nothing more. `active` and
    `closing_at` are monotonic times for the idle and grace clocks; `registered`, its run.registered's time (none in a
    snapshot before 1.4). `prov`: the run's provenance index (SignerService._index), memory only; None after a restart
    until SignerService._rebuild rebuilds it (unavailable: no content vault to rebuild it from). `writers`: who
    wrote each stream first (writer()), `tails`: the last client_seq a close_run said each stream ended at; both memory
    and snapshot only. `stream_ts`: the time of each stream's last client event (a client_counter_gap's from_ts);
    `spooled`: for each run a hook's spool was kept for, {next: the index the spool goes on at, from, to: its window,
    gap: the run_seq of the gap it came with, epoch, base, sealed: the line count its seal named; a flush is still going
    while sealed is past next} (SignerService._spool); `spool_next` and `spool_dropped` (set only when a window names the
    run): the index a spool kept for THIS run has reached and the events past the hook's caps it has counted (the sum of
    its windows' `dropped`: the seal says the total ever, each is counted once), wherever its
    windows were recorded (kept past run.final); `spool_calls`: the calls its spool lines
    name (the newest SPOOL_CALLS), which a late result may be of; all rebuilt from the records. `results`: tool_call_id -> [[decision_id, output hash, comparable, redacted, the form digest it
    matched or None], ...] of its tool.results (the newest RESULTS_PER_CALL: an id may be reused), which a gateway's
    tool result digests are checked against (SignerService._results_checked)."""
    return {"tenant": tenant, "run_id": run_id, "run_seq": 0, "head": ZERO_HASH, "streams": {}, "writers": {},
            "tails": {}, "stream_ts": {}, "spooled": {}, "spool_calls": {}, "closed": False, "results": {},
            "final": False, "calls": {}, "decisions": {}, "denied": {}, "states": {}, "owner": None, "source": "sdk",
            "principal": None, "people": (None, None), "harness": None, "active": time.monotonic(), "closing_at": None,
            "rec": reconcile.new(), "digests": {}, "prov": None, "replay": False}


# the streams: a gateway's close_run may still name one (SignerService._close_run); `replay`: a findings or replay run,
# which no findings or replay run may be about (SignerService._register_run)
FINAL_KEYS = ("tenant", "run_id", "run_seq", "head", "closed", "final", "owner", "source", "streams", "writers",
              "tails", "replay")
# a call as replay has it; `via`, `caller`: the gateway that decided it and the client it named (SignerService._hold);
# `refused`: the rule ids of a refused consume of its attempt; `ended`: [run_seq, ok] of its attempt's tool.result;
# `reason`: the one decide gave ("" for none), which call_state answers, None for a call replayed from its record, whose
# call_state reads `reasons` (its record's) and its policy's instead (SignerService._recorded_reason); `run_labels`: the
# run labels that made its run condition rules apply (a retry's decision records them again)
CALL_KEYS = ("tool_call_id", "attempt", "decision", "rule_ids", "decision_id", "commitment", "tool", "nondeterministic",
             "detect_ids", "via", "caller", "refused", "ended", "reason", "reasons", "policy_hash", "run_labels",
             "agent_id")
TENANT_GAPS = ("witness_failed", "witness_late", "clock_skew", "degraded_unanchored")
RESULTS_PER_CALL = 8   # tool.results kept per tool_call_id for checking what a gateway saw sent (an id may be reused)
# the AI approver (approver_state): how long a person's answer counts as a precedent; the circuit breaker's agreement of
# AI suggestions with people's answers, over the last AGREEMENT_PAIRS, read once there are AGREEMENT_MIN
PRECEDENT_S = 30 * 86400
AGREEMENT_PAIRS, AGREEMENT_MIN, AGREEMENT_BAR = 20, 10, 0.9
CHANGED = "the reviewer's model, its identity, version or prompt changed since its last answer"   # repinned
# the approvals of runs gone final that approval_get and approval_list still answer (RecordLog.ended): a day, the
# newest ENDED_MAX
ENDED_S, ENDED_MAX = 86400, 10000
NO_RESULT = len(b"{}")   # a tool.result output's size when complete sent neither result nor error


def prune_ended(pop, ended, now):
    """Drop from `ended` (approval id -> an approval of a final run, with `ended`: when its run went final) those past
    ENDED_S and the oldest past ENDED_MAX. `pop(d, k)`: the writer's undoable pop, or dict.pop."""
    # lean: insertion order is the order runs went final, so only the oldest go; a signer that ends more than
    # ENDED_MAX approvals a day keeps less than a day of them: raise ENDED_MAX if one does
    for aid, a in list(ended.items()):
        if a["ended"] >= now - ENDED_S and len(ended) <= ENDED_MAX:
            break
        pop(ended, aid)


def final_run(run):
    """What a final run keeps: enough to refuse late writes, check a token's run and answer its owner, and its labels'
    (a clear of one: labels.origin, labels.derived, and its requesters: labels.requesters)."""
    return {**{k: run[k] for k in FINAL_KEYS}, **{k: run[k] for k in ("caller", "labels", "label_src", "spool_next",
                                                                      "spool_dropped") if run.get(k)}}


def _monotonic(t):
    """The monotonic time of wall-clock time `t` (never in the future)."""
    return time.monotonic() - max(0.0, time.time() - t)


def _digest(identity, method, req):
    """A request's payload digest, which the request_id cache (RecordLog.done) keeps with its response. The tenant the
    identity acts in is part of it: a viewer answers as a person whose cache key has no tenant, and another tenant's
    request under the same id is a conflict, never the first one's answer."""
    return hashlib.sha256(_payload_json([method, req, identity.claims.get("tenant")]).encode()).hexdigest()


def since(ts):
    """The monotonic time at which a record with wall-clock `ts` was written (never in the future)."""
    return _monotonic(epoch(ts))


def approval(tenant, run_id, data, ts):
    """The signer's state for the approval an `approval.request` record (`data`, written at `ts`) opened. `agent`: the
    record's agent eligibility; `ai`: its `ai`, when the policy's approval_agent lists every rule it was held by (its
    precedent key); `via`: the gateway whose call it is; `escalated`: only people answer it now
    (`escalation`: by whom and why); a suggestion records `suggestion_mode` (enforce: the answer was held for an
    unfixed model, including one the record marks shadow because of that); an answer
    adds `answered` (by, kind) and `answer` (its self_approved and person,
    when the record has them); an agent approver's latest answer, deciding or not, `agent_answer` (decision, mode,
    by, its reason, an AI answer's `view`: the commitment to the view it answered, `precedent`: the first
    person's approval it named, and `answers`: the models' answers, and once a yes is taken back `revoked`: by whom,
    when and why); an agent's approval adds `kind`
    agent and the times it may be consumed between
    (`not_before`, `consume_by`), and a revoke `revoked` (by whom); an answer or a revoke sets `answer_seq` (its
    record's run_seq); one a later call of the same arguments consumed adds `used_by` (ran); one a root PCM grant was
    minted from adds `granted`."""
    b = data["binding"]
    return {"run_key": (tenant, run_id), "tool_call_id": b["tool_call_id"], "attempt": b["attempt"], "tool": b["tool"],
            "args_source": b["args_source"], "decision_id": data["decision_id"], "commitment": b["args_commitment"],
            "rule_ids": data["rule_ids"], "policy_hash": data["policy_hash"], "requester": data["requester"],
            "expires_at": data["expires_at"], "binding_digest": data["binding_digest"], "state": "requested",
            "executor": data.get("executor", "t1"), "passkey": data.get("passkey", False),
            "requester_person": data.get("requester_person"), "label": salt_label({"type": "approval.request", "data": data}),
            "agent": data.get("agent"), "escalated": False, "requested_at": ts, "incident_id": data.get("incident_id"),
            "via": data.get("via"), "ai": data.get("ai")}


APP_RAN = "the call ran after the app's own prompt allowed it: there is nothing left to approve"   # approval.abandoned's reason
APPROVAL_ENDS = {"approval.consumed": "consumed", "approval.expired": "expired", "approval.abandoned": "expired",
                 "approval.revoked": "rejected"}


def ran(a):
    """(tool_call_id, attempt, decision_id) of the call approval `a` lets run: its own, or the later call of the same
    tool and arguments in its run that consumed it (`used_by`: the agent's retry after a person approved)."""
    return tuple(a.get("used_by") or (a["tool_call_id"], a["attempt"], a["decision_id"]))


def outcome(calls, e):
    """What record `e` says of its call's latest attempt in `calls` (a run's): `ended`, [run_seq, ok] of its
    tool.result; `refused`, a refused consume's rule ids, which a consume that went through clears. The writer keeps
    them as it writes (SignerService._complete, _approval_consume), for call_state."""
    latest = calls.get(e.get("tool_call_id"))
    if not latest or latest["attempt"] != e.get("attempt", 0):
        return
    if e["type"] == "tool.result" and "decision_id" in e["data"]:
        latest["ended"] = [e["run_seq"], e["data"].get("ok") is True]
    elif e["type"] in ("approval.refused", "approval.binding_mismatch"):
        latest["refused"] = e["data"].get("rule_ids") or ["TK-APPROVAL-MISMATCH"]
    elif e["type"] == "approval.consumed":
        latest["refused"] = None


def person_only_keys(a):
    """The keys a call whose agent answer said no is a person's to answer by, in its run, from then on: the same tool
    with the same arguments (`args_key`), and the same tool call id in any attempt."""
    return [f"c:{a['tool']}:{a['tool_call_id']}"] + ([f"d:{a['tool']}:{a['agent']['args_key']}"]
                                                     if (a.get("agent") or {}).get("args_key") else [])


LOST = ": the signer never got those events, and an input observed or a tool's result in them is not in the index"


def last_seq(run, stream):
    """The last client_seq of `stream` the run has: recorded, or named by a close_run whose gap had the rest."""
    return max(run["streams"].get(stream, -1), run["tails"].get(stream, -1))


def skipped(run, req):
    """The client_counter_gap reason of client event `req` when it skips client_seq values of its stream, else None."""
    last = last_seq(run, req["stream"])
    if req["client_seq"] > last + 1:
        return f"stream {req['stream']} skipped client_seq {last + 1}..{req['client_seq'] - 1}"
    return None


def degrade(tx, prov, state, reason):
    """Set a run's provenance index `state` (partial, truncated) with its `reason`, unless it is degraded already."""
    if prov is not None and prov["state"] == "complete":
        tx.set(prov, "state", state)
        tx.set(prov, "reason", reason[:256])


def new_agent():
    """The agent-approval state (agent_state), empty."""
    return {"off": False, "uses": {}, "precedents": {}, "demoted": {}, "pairs": {}, "playbook": {}, "pins": {},
            "label_seqs": {}, "switch": {}, "lessons": {}, "dropped": {}, "tried": {}}


def agent_state(set_, log, run, e, pop=lambda d, k: d.pop(k, None)):
    """Follow record `e` of `run` in the agent-approval state that budgets, review caps and the person-only set are
    counted from: `log.agent` {off: the kill switch, uses: approval id -> {requested, tenant, requester, rules,
    approved, spent}} and the run's `person_only` and `agent_reviews`; and the AI approver's (approver_state). `set_(d,
    k, v)`: the writer's undoable set, or a plain one on replay; `pop(d, k)`: its pop of a key `d` has. Called after the
    record's own state change."""
    typ, d = e["type"], e["data"]
    a = log.approvals.get(d.get("approval_id"))
    approver_state(set_, log, run, e, a, pop)
    if typ == "approval.agents":
        set_(log.agent, "off", not d["enabled"])
    elif typ == "approval.request" and (d.get("agent") or {}).get("eligible"):
        set_(run, "agent_reviews", run.get("agent_reviews", 0) + 1)
        set_(log.agent["uses"], d["approval_id"], {"requested": epoch(e["ts"]), "tenant": e["tenant"],
                                                   "requester": d["requester"], "rules": d["agent"]["rules"],
                                                   "approved": None, "spent": {}})
    elif a is None:
        return
    elif typ == "approval" and d.get("approver_kind") == "agent" and d["decision"] == "approve":
        for k in ("not_before", "consume_by"):
            set_(a, k, d[k])
        set_(a, "kind", "agent")
        use = log.agent["uses"].get(d["approval_id"])
        if use is not None:
            set_(log.agent["uses"], d["approval_id"], dict(use, approved=epoch(e["ts"]), spent=d.get("spent", {})))
    elif typ == "approval.escalated":
        set_(a, "escalated", True)
        set_(a, "escalation", {k: d[k] for k in ("by", "reason") if k in d})
    elif typ == "approval.revoked":   # by whom, for the held message of a retry (SignerService._said_no)
        set_(a, "revoked", d["by"])
        if a.get("agent_answer"):   # and who took the agent's yes back, when and why, for people (SignerService._ai)
            set_(a, "agent_answer", {**a["agent_answer"], "revoked": {
                "by": d.get("person") or d["by"], "at": e["ts"], **({"reason": d["reason"]} if d.get("reason") else {})}})
    if typ in ("approval", "approval.suggested") and d.get("approver_kind") == "agent" or \
            typ == "approval.escalated" and d.get("by") == "agent":   # what it said, for people (SignerService._ai)
        who, x = d["approver_identity"], d.get("relied_on") or {}
        first = ((x.get("precedents") or {}).get("approve") or [None])[0]
        set_(a, "agent_answer", {"decision": d.get("decision", "escalate"), "by": f"{who['scheme']}:{who['subject']}",
                                 "mode": "shadow" if typ == "approval.suggested" else "enforce", "record": e["id"],
                                 **{k: v for k, v in (("reason", d.get("reason")), ("view", x.get("view")),
                                                      ("precedent", first), ("answers", x.get("answers"))) if v}})
    if typ == "approval":   # who answered, for the bridges; and as whom, for a root grant (SignerService._pcm_grant)
        set_(a, "answered", {"by": d["approver"], "kind": d.get("approver_kind", "person")})
        set_(a, "answer", {k: d[k] for k in ("self_approved", "person") if k in d})
        if d.get("break_glass"):   # for the person's notices: it was not an approver's ordinary answer
            set_(a, "break_glass", True)
    if typ in ("approval", "approval.revoked"):   # when, in its run: a call's latest answer is what counts (_said_no)
        set_(a, "answer_seq", e["run_seq"])
    if typ in ("approval.escalated", "approval.revoked") or typ == "approval" and d["decision"] != "approve":
        # anyone's reject sticks: a person's veto as much as an agent's
        set_(run, "person_only", {**run.get("person_only", {}), **{k: True for k in person_only_keys(a)}})


def approver_state(set_, log, run, e, a, pop):
    """Follow record `e` of `run` (`a`: the approval it names) in the AI approver's state (docs/approvals.md#the-ai-
    approver), in `log.agent`: `precedents` (approval id -> {tenant, requester, digest, key, rules, decision, at,
    run, reason?, bad?}: people's answers to approvals whose `ai` says the run was clean, not self-approved, for
    PRECEDENT_S; `key`, its precedent key as shown; `by`, the person); keyed by tenant and rule (joined by a NUL),
    `demoted` (why the circuit breaker dropped the rule to shadow), `pairs` (the last AGREEMENT_PAIRS agreements of
    an AI suggestion with the person's answer) and `pins` (the model, version, prompt hash and playbook digest of
    the AI's last answer, and each model's identity as its answers gave it: repinned); and `playbook` (tenant ->
    {version, entries: {id: {text, key}}}); `switch` (tenant -> a person's approver.switched: {on, rules?, by, at,
    reason?}; none: the policy and signer.yaml decide alone); and
    `label_seqs` (each identity a run.label's run has as a requester -> the seq of the last such record, an add or a
    clear, or of a decision that set a label for the run bound alone: SignerService._ai_state's label epoch); and
    `tried` (labels.tried_state: the labels calls that didn't run set for the run bound alone). A precedent goes bad
    when a person revokes it (precedent.revoked), an incident opens in its run, or a why finding is written about its
    run; a rule is demoted when a person revokes an AI approval of it, a precedent of it goes bad, agreement falls under
    AGREEMENT_BAR over AGREEMENT_MIN pairs or more, or an answer comes from another model, identity, version or prompt
    than its pin (a person's playbook change is no such change); a person's approver.enabled restores it (the pin stays
    the answer's that changed it)."""
    typ, d, ag, tenant = e["type"], e["data"], log.agent, e["tenant"]

    def demote(rules, why):
        for r in rules:
            if f"{tenant}\0{r}" not in ag["demoted"]:
                set_(ag["demoted"], f"{tenant}\0{r}", why[:1024])

    def spoil(found, why):   # precedents gone bad, and their rules demoted
        for aid in found:
            p = ag["precedents"][aid]
            if not p.get("bad"):
                set_(ag["precedents"], aid, dict(p, bad=why[:1024]))
                demote(p["rules"], f"the person's approval it matched ({aid}) no longer counts: {why}")
    ap = (a or {}).get("ai")
    if log.labels:
        labels.tried_state(set_, log, run, e)
    # each requester a run.label, or a call that sets a label for the run bound alone, reaches (labels.requesters,
    # labels_of's inputs): when, last
    if typ == "run.label" or log.labels and log.labels.tried(e):
        set_(ag, "label_seqs", {**ag.get("label_seqs", {}), **dict.fromkeys(labels.requesters(run), e["seq"])})
    # a held answer (no fixed model) is mode shadow with demoted naming why (alias_held): status still lists it
    # from suggestion_mode enforce, and it does not pin or drop the rule. A circuit-breaker suggestion is mode
    # shadow with another demoted, or none, and that one does pin.
    relied = d.get("relied_on") or {}
    mode = relied.get("mode") if typ == "approval.suggested" else None
    held = typ == "approval.suggested" and alias_held(relied.get("demoted"))
    if mode and a is not None:
        set_(a, "suggestion_mode", "enforce" if held else mode)
    if typ in ("approval", "approval.suggested") and ap and d.get("approver_kind") == "agent" and "relied_on" in d \
            and mode != "enforce" and not held:
        for r in ap["key"]["rules"]:   # what answered: a change of it runs in shadow until a person enables the rule
            k = f"{tenant}\0{r}"
            pin, changed = repinned(ag["pins"].get(k), pinned(d))
            if changed:
                demote([r], CHANGED)
            if ag["pins"].get(k) != pin:
                set_(ag["pins"], k, pin)
    if typ == "run.registered" and d.get("analyzes"):   # a findings run: its why findings are about that run
        set_(run, "analyzes", d["analyzes"])
    elif typ == "approval.suggested" and ap and d["decision"] in ("approve", "reject"):
        set_(a, "suggested", d["decision"])
    elif typ == "approval" and ap and d.get("approver_kind") != "agent" and d["decision"] in ("approve", "reject"):
        # a person's own answer in a run clean when asked and when answered (run_clean); never a self-approval or a
        # break-glass answer
        if ap["clean"] and d.get("run_clean") is True and not d.get("self_approved") and not d.get("break_glass"):
            for old in [k for k, p in ag["precedents"].items() if p["at"] < epoch(e["ts"]) - PRECEDENT_S]:
                pop(ag["precedents"], old)
            set_(ag["precedents"], d["approval_id"], {
                "tenant": tenant, "requester": a["requester"], "digest": ap["digest"], "key": ap["key"],
                "rules": ap["key"]["rules"], **({"wide_digest": ap["wide_digest"]} if "wide_digest" in ap else {}),
                "decision": d["decision"], "at": epoch(e["ts"]), "run": f"{tenant}\0{e['run_id']}",
                "by": d.get("person") or d["approver"], **({"reason": d["reason"]} if d.get("reason") else {})})
        if a.get("suggested"):   # the person's answer to a call the AI answered in shadow mode
            for r in ap["key"]["rules"]:
                k = f"{tenant}\0{r}"
                pairs = [*ag["pairs"].get(k, ()), a["suggested"] == d["decision"]][-AGREEMENT_PAIRS:]
                set_(ag["pairs"], k, pairs)
                if len(pairs) >= AGREEMENT_MIN and sum(pairs) < AGREEMENT_BAR * len(pairs):
                    demote([r], f"the AI agreed with people on {sum(pairs)} of the last {len(pairs)} calls")
            if a["suggested"] != d["decision"]:   # a disagreement: a lesson, for a person to accept or drop
                lesson(set_, ag, tenant, a, d, e, "rejected" if d["decision"] == "reject" else "approved")
        book = ag["playbook"].get(tenant)
        flagged = {k: dict(v, contradicted={"approval_id": d["approval_id"], "by": d.get("person") or d["approver"],
                                            "at": e["ts"], "decision": d["decision"]})
                   for k, v in (book or {"entries": {}})["entries"].items()
                   if v.get("digest") == ap["digest"] and v.get("decision") not in (None, d["decision"])}
        if flagged:   # a person decided a call like it the other way: the entry is flagged for review
            set_(ag["playbook"], tenant, {**book, "entries": {**book["entries"], **flagged}})
    elif typ == "approval.revoked" and ap and a.get("kind") == "agent" and d["by"] != "signer":
        demote(ap["key"]["rules"], f"{d.get('person') or d['by']} took back AI approval {d['approval_id']}")
        lesson(set_, ag, tenant, a, {**d, "decision": "reject"}, e, "took back")
    elif typ == "incident.opened":
        spoil([k for k, p in ag["precedents"].items() if p["run"] == f"{tenant}\0{e['run_id']}"],
              f"incident {d['incident_id']} opened in its run")
    elif typ == "why.finding" and run.get("analyzes"):
        spoil([k for k, p in ag["precedents"].items() if p["run"] == f"{tenant}\0{run['analyzes']}"],
              "a why finding was written about its run")
    elif typ == "precedent.revoked" and d["approval_id"] in ag["precedents"]:
        spoil([d["approval_id"]], f"{d['by']} took it back" + (f": {d['reason']}" if d.get("reason") else ""))
    elif typ == "approver.switched":
        set_(ag.setdefault("switch", {}), tenant, {"on": d["on"], "by": d["by"], "at": epoch(e["ts"]),
                                                   **{k: d[k] for k in ("rules", "reason", "person") if k in d}})
    elif typ == "approver.enabled":
        for r in d["rules"]:
            for table in ("demoted", "pairs"):
                if f"{tenant}\0{r}" in ag[table]:
                    pop(ag[table], f"{tenant}\0{r}")
    elif typ == "playbook.entry":
        if d["id"] in ag.get("lessons", {}):   # accepted or dropped: proposed no more
            pop(ag["lessons"], d["id"])
        if d["action"] == "drop":   # a proposal a person doesn't want: not proposed again
            set_(ag.setdefault("dropped", {}), tenant, sorted({*ag["dropped"].get(tenant, ()), d["id"]}))
            return
        book = ag["playbook"].get(tenant) or {"version": 0, "entries": {}}
        entries = {k: v for k, v in book["entries"].items() if k != d["id"]}
        if d["action"] == "accept":
            entries[d["id"]] = {"text": d["text"], "key": d["key"],
                                **{k: d[k] for k in ("digest", "decision", "evidence", "wide_digest") if k in d}}
        set_(ag["playbook"], tenant, {"version": book["version"] + 1, "entries": entries})


def lesson(set_, ag, tenant, a, d, e, did):
    """Draft a lesson, in `ag["lessons"]`, from a person's answer `d` (record `e`) that went against the AI's on
    approval `a`: what it holds in plain words, the precedent key and its digest (and the request's wide_digest: a no
    binds calls like it in any project), the people's decision, and the evidence (the AI's answer's record id and the
    person's). Its id is L- and 32 hex digits of its text and evidence's
    sha256. A person accepts it into the playbook, or drops it (playbook.entry)."""
    ap, ai = a["ai"], a.get("agent_answer") or {}
    what = "; ".join(" ".join(v) for v in ap["key"]["target"].values())[:200] or f"{ap['key']['tool'][:64]} calls"
    who, when = d.get("person") or d.get("approver") or d.get("by"), e["ts"][5:10]
    text = (f"don't approve {what} ({', '.join(ap['key']['rules'])}) without a person, in any project: {who} {did} one "
            f"on {when} that "
            f"the AI {'approved' if ai.get('mode') == 'enforce' else 'would have approved'}"
            if d["decision"] == "reject" else
            f"{who} approved {what} ({', '.join(ap['key']['rules'])}) on {when}, which the AI would have "
            f"{'rejected' if ai.get('decision') == 'reject' else 'handed to a person'}") + (
        f" ({d['reason'][:300]})" if d.get("reason") else "")
    evidence = [x for x in (ai.get("record"), e["id"]) if x]
    lid = "L-" + hashlib.sha256(json.dumps([text, evidence]).encode("utf-8", "surrogatepass")).hexdigest()[:32]
    set_(ag.setdefault("lessons", {}), lid, {
        "tenant": tenant, "text": text, "key": ap["key"], "digest": ap["digest"], "decision": d["decision"],
        **({"wide_digest": ap["wide_digest"]} if "wide_digest" in ap else {}), "evidence": evidence, "approval_id": a.get("id") or d["approval_id"], "by": who, "at": epoch(e["ts"])})


def pinned(d):
    """[model, version, prompt hash, playbook digest, {model name: its identity}] of an AI answer's record: what its
    circuit breaker pins. The identities are the reviewer's answers' (relied_on.answers), None for a model whose answer
    gave none."""
    asserted = d.get("asserted") or {}
    return [asserted.get("model"), asserted.get("version"), asserted.get("prompt_hash"),
            d["relied_on"]["playbook"]["digest"],
            {a["model"]: a.get("identity") for a in d["relied_on"].get("answers") or ()}]


def repinned(old, new):
    """(the pin after answer pin `new`, whether it changed pin `old`): another model, version or prompt, or another
    identity of a model both name: a change no person chose. The playbook digest is kept with it, never compared: a
    person changes the playbook (accept, retire) by a signed decision of their own, an entry that says people said no
    binds on the signer (SignerService._bound_by_lesson), and one that says yes can't widen a bound. A model the answer
    didn't ask (a no needs one answer) keeps its identity."""
    if old is None:
        return new, False
    ids = old[4] if len(old) > 4 else {}
    if old[:3] != new[:3] or any(m in ids and ids[m] != i for m, i in new[4].items()):
        return new, True
    return new[:4] + [{**ids, **new[4]}], False


# a hosted answer's model name. [0-9] and \Z: \d matches fullwidth digits, and $ a trailing newline.
_DATED = re.compile(r"-(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{8})\Z")
_NUMBERED = re.compile(r"-[0-9]{3}\Z")
# lean: families whose dateless id is the snapshot, from the 4.6 generation on. Update the families when Anthropic
# ships one. https://platform.claude.com/docs/en/about-claude/models/overview — dateless ids from 4.6 on are the
# snapshot (claude-fable-5-2, claude-opus-5-5, claude-sonnet-5-5, claude-haiku-5-5); before that the undated name
# (claude-sonnet-4-5, claude-opus-4-5, claude-haiku-4-5) aliases a dated id. The shape is
# claude-{family}-{major}[-{minor}]: https://platform.claude.com/docs/en/about-claude/models/model-ids-and-versions
# no IGNORECASE: Claude ids are lowercase. Python's re would also fold s to ſ (U+017F) and k to K (U+212A).
_CLAUDE_FIXED = re.compile(
    r"claude-(?:fable|haiku|mythos|opus|sonnet)-(?:(?:[5-9]|[1-9][0-9]+)(?:-[0-9]+)?|4-(?:[6-9]|[1-9][0-9]+))\Z")
# identity() joins the answer's model and system_fingerprint with one space. Direct.show's digest is
# "ollama:sha256:" and 64 hex digits, and that digest is also recorded on its own. Only those two strings.
_OLLAMA_IDENT = re.compile(r"(?:\S+ )?ollama:sha256:[0-9a-f]{64}\Z")
# OpenAI answers these with a dated snapshot (gpt-4o -> gpt-4o-2024-08-06). -latest is not one of them.
_OPENAI_ALIAS = re.compile(r"(?:gpt-4o|gpt-4\.1|gpt-5|o[1-9])(?:-(?:mini|nano|pro))?\Z")


def fixed_model(name):
    """Whether a hosted model name is a fixed snapshot: a `-YYYY-MM-DD` or `-YYYYMMDD` suffix, a `-NNN` suffix on a
    Gemini model, or a dateless Claude id from the 4.6 generation on (`claude-opus-5-5`, `claude-sonnet-4-6`: that id
    is the snapshot). A Claude alias of a dated id (`claude-sonnet-4-5`), `-latest`, a bare name and any shape this
    doesn't know are not. An Ollama model is pinned by its `/api/show` digest, not by this."""
    if not isinstance(name, str) or not name:
        return False
    if _DATED.search(name):
        return True
    base = name.rsplit("/", 1)[-1]
    if _CLAUDE_FIXED.fullmatch(base):
        return True
    return base.lower().startswith("gemini") and _NUMBERED.search(name) is not None


def openai_alias(name):
    """Whether `name` is an OpenAI alias the API answers with a dated snapshot (`gpt-4o` answers
    `gpt-4o-2024-08-06`), so configuring it is not an alias warning. `-latest` is a moving alias the answer may echo."""
    if not isinstance(name, str) or name.lower().endswith("-latest"):
        return False
    return _OPENAI_ALIAS.fullmatch(name.rsplit("/", 1)[-1]) is not None


def hosted_name(ident):
    """The model name a hosted answer's identity leads with, or None: no identity, an Ollama `/api/show` digest
    (the digest alone, or `model` then that digest, as identity() records it), a fingerprint with no model name, or
    a leading space. A fingerprint is never a model name: identity() returns None when the response has no model, so
    one such as `x-20250101` is not this string, and an `fp_` fingerprint that is the whole identity is not a name
    either. `ollama:` elsewhere in a fingerprint is still a hosted name."""
    if not isinstance(ident, str) or not ident or _OLLAMA_IDENT.fullmatch(ident):
        return None
    name, _, rest = ident.partition(" ")
    # no model half, and the whole string is a fingerprint (OpenAI's fp_ prefix). Any other fingerprint is not a
    # name either: identity() does not put it here when the response named no model.
    return None if not name or (not rest and name.startswith("fp_")) else name


# the escalation's reason and relied_on.demoted when a yes named no fixed model. Not a circuit-breaker sentence.
_HELD_FOR = (", not a fixed model: a person decides; name a fixed model or set "
             "`approval_agent.allow_alias`")


def alias_hold_reason(name):
    """Why a yes that named `name` ("" when it named no model) does not decide: the escalation's reason and
    `relied_on.demoted`. The circuit breaker's demoted text does not match (alias_held)."""
    return f"the answer named {name or 'nothing'}{_HELD_FOR}"


def alias_held(demoted):
    """Whether `demoted` is alias_hold_reason: the answer was held, so the rule stays unpinned."""
    return isinstance(demoted, str) and demoted.startswith("the answer named ") and demoted.endswith(_HELD_FOR)


def alias_name(demoted):
    """The model alias_hold_reason names, or None when `demoted` is not that sentence."""
    if not alias_held(demoted):
        return None
    return demoted[len("the answer named "):-len(_HELD_FOR)] or None


def hold_alias(answers, allow_alias=False):
    """None when an AI-approver answer may decide, else the model name that isn't a fixed snapshot (`""` when an
    answer named no model). Every answer must lead with a fixed model, or be exactly the Ollama digest form. A missing
    identity, a fingerprint alone and a leading space hold. No answers is not this hold (a yes still needs two).
    `allow_alias`: a name that is present may decide; a missing name still holds."""
    if not answers:
        return None
    for a in answers:
        ident = a.get("identity") if isinstance(a, dict) else None
        if isinstance(ident, str) and _OLLAMA_IDENT.fullmatch(ident):
            continue
        name = hosted_name(ident)
        if name and (allow_alias or fixed_model(name)):
            continue
        return name or ""
    return None


def new_contain():
    return {"incidents": {}, "cooldown": {}, "paused": {}, "enforcing": {}}


def cooldown_key(tenant, run):
    """Who a run's held successors are: its tenant, owner and attested principal (evasion: a new run inherits a hold)."""
    return f"{tenant}\0{run['owner']}\0{run['people'][1] or ''}"


def contain_state(set_, log, run, e, pop=lambda d, k: d.pop(k, None)):
    """Follow record `e` of `run` in the containment state (SignerService._respond), `log.contain`: each incident
    ({tenant, run_id, run_seq, ts, trigger, rule_ids, scope, mode, actions, state: open|resolved, runs: the runs it held
    or quarantined}), the holds new runs inherit by cooldown_key ({incident id: [until ts, held|quarantined]}, an
    incident leaving once resolved), the tenants whose response engine is paused and the suspension entries this signer
    enforces; and the run's `held` (the incident ids holding it, in order, or None), `quarantined` incident id and
    `quarantine_denies`. `set_`: as agent_state's."""
    c, typ, d = log.contain, e["type"], e["data"]
    inc = c["incidents"].get(d.get("incident_id"))
    if typ == "incident.opened":
        set_(c["incidents"], d["incident_id"], {"tenant": e["tenant"], "run_id": e["run_id"], "run_seq": e["run_seq"],
                                                "ts": e["ts"], "state": "open", "runs": [],
                                                **{k: d[k] for k in ("trigger", "rule_ids", "scope", "mode", "actions")}})
    elif typ in ("run.held", "run.quarantined"):
        kind = "held" if typ == "run.held" else "quarantined"
        if kind == "quarantined":
            set_(run, "quarantined", d["incident_id"])
            set_(run, "held", None)
        else:
            set_(run, "held", [*(run.get("held") or ()), d["incident_id"]])
        if inc is not None:
            set_(inc, "runs", inc["runs"] + [e["run_id"]])
        if d.get("inherit_until"):   # the key's expired holds go as a new one comes
            k = cooldown_key(e["tenant"], run)
            live = {i: x for i, x in (c["cooldown"].get(k) or {}).items() if x[0] > e["ts"]}
            set_(c["cooldown"], k, {**live, d["incident_id"]: [d["inherit_until"], kind]})
    elif typ == "run.resumed":
        set_(run, "held", [x for x in run.get("held") or () if x != d["incident_id"]] or None)
    elif typ == "incident.resolved" and inc is not None:
        set_(inc, "state", "resolved")
        for k, v in list(c["cooldown"].items()):
            if d["incident_id"] in v:
                rest = {i: x for i, x in v.items() if i != d["incident_id"] and x[0] > e["ts"]}
                set_(c["cooldown"], k, rest) if rest else pop(c["cooldown"], k)
    elif typ == "incident.response":
        set_(c["paused"], e["tenant"], not d["enabled"])
    elif typ == "identity.suspension":
        set_(c["enforcing"], f"{e['tenant']}\0{d['identity']}", d["state"] != "lifted")
    elif typ == "policy.decision" and "TK-QUARANTINE" in d["rule_ids"]:
        set_(run, "quarantine_denies", run.get("quarantine_denies", 0) + 1)


def salt_label(e):
    """What the salt of event `e`'s commitments is derived from; None when it has none. A record with a `salt_id` (one
    the signer chose for that record alone) uses it; records written before `salt_id` keep their old labels."""
    d = e["data"]
    if "salt_id" in d:
        return f"{e['type']}:{d['salt_id']}"
    if e["type"] in ("policy.decision", "approval.request", "approval.binding_mismatch"):
        return d.get("decision_id")
    if e["type"] == "tool.result":
        return "result:" + d["decision_id"]
    if e["type"] in ("model.exchange", "state.write"):
        return f"{e['type']}:{e['tenant']}:{e['run_id']}:{e['request_id']}"
    return None


def constraint_state(e):
    """A live constraint as a run's state keeps it (SignerService._constrained), from its constraint.added `e`:
    [kind, the salt label of its object's commitment, that commitment or None, its run_seq]."""
    return [e["data"]["kind"], salt_label(e), e["data"].get("object_commitment"), e["run_seq"]]


def grant_state(set_, run, e):
    """Follow record `e` of `run` in its intent grants (docs/intent-grants.md), `run["grants"]`: grant id -> {grant,
    tools, limits, used, revoked, self_approved, description?}. An `intent.grant` record adds one, an `intent.revoked` record
    ends it, and a decision a grant released (`ext.grant`) sets its totals. `set_`: as agent_state's."""
    typ, d, x = e["type"], e["data"], (e.get("ext") or {}).get("grant")
    gs = run.get("grants") or {}
    if typ == "ext" and d.get("name") == "intent.grant":
        # a grant without `tools` (before grants named them) covers no tool: it releases nothing
        set_(run, "grants", {**gs, d["id"]: {"grant": d["grant"], "tools": d.get("tools", []), "limits": d["limits"],
                                             "used": d["used"],
                                             "revoked": False, "self_approved": d["self_approved"],
                                             **({"description": d["description"]} if "description" in d else {})}})
    elif typ == "ext" and d.get("name") == "intent.revoked" and d.get("id") in gs:
        set_(gs[d["id"]], "revoked", True)
    elif typ == "policy.decision" and isinstance(x, dict) and x.get("id") in gs:
        set_(gs[x["id"]], "used", x["used"])


def writer(identity, req):
    """Who writes a stream: the caller, and whether through a gateway (a request with `caller`)."""
    return subject(identity) + (" through a gateway" if "caller" in req else "")


def owner(identity):
    """A run's owner as run.registered records it, so the signer answers the same after a restart."""
    # lean: identities whose first 256 subject characters agree count as one owner; record a digest of the full
    # subject in run.registered if such subjects appear
    return f"{identity.scheme}:{identity.subject[:256]}"


class Tx:
    """One batch: the records to append and an undo log covering every state change made while building them."""

    def __init__(self, log):
        self.log, self.records, self.undo = log, [], []

    def set(self, d, k, v):
        self.undo.append((d, k, d.get(k, _MISSING)))
        d[k] = v

    def pop(self, d, k):
        self.undo.append((d, k, d.pop(k)))

    def mark(self):
        return len(self.undo), len(self.records)

    def rollback(self, mark):
        while len(self.undo) > mark[0]:
            d, k, old = self.undo.pop()
            if old is _MISSING:
                del d[k]
            else:
                d[k] = old
        del self.records[mark[1]:]

    def new_run(self, tenant, run_id):
        run = new_run(tenant, run_id)
        self.set(self.log.runs, (tenant, run_id), run)
        if run_id != SIGNER_RUN[1]:
            self.set(self.log.live, (tenant, run_id), True)
        return run

    def emit(self, run, typ, data, source=None, digests=None, **top):
        """Sign one event into `run` (source: the run's unless given) and feed it to the run's reconcile index
        (`digests`: see reconcile.observe) and the detector, whose incident records follow it; returns its run_seq.
        Nothing follows log.closed."""
        log = self.log
        if log.head["closed"]:
            raise RPCError("unavailable", "the log is closed (log.closed): it takes no more records")
        if log.cert and time.time() >= log.cert["certificate"]["cert"]["not_after"]:   # epoch() sets a new cert first
            raise RPCError("unavailable", EXPIRED)
        if typ == "log.closed":
            self.set(log.head, "closed", True)
        e = {"schema_version": V2, "id": secrets.token_hex(16), "seq": log.head["seq"], "prev_hash": log.head["prev"],
             "ts": now_ts(), "run_id": run["run_id"], "agent_id": "main", "parent_id": None, "source": source or run["source"],
             "type": typ, "data": data, "tenant": run["tenant"], "log_id": log.log_id, "run_seq": run["run_seq"],
             "run_prev_hash": run["head"], **top}
        view, incidents = log.detector.observe(self, log.det, e) if log.detector else (None, ())
        if view is not None:
            e["data"] = {**data, "detect": view}
        r = log.sign(e)
        self.records.append(r)
        self.set(log.head, "seq", e["seq"] + 1)
        self.set(log.head, "prev", r["hash"])
        self.set(run, "run_seq", e["run_seq"] + 1)
        self.set(run, "head", r["hash"])
        if typ == "run.registered":
            self.set(run, "registered", e["ts"])
        found = reconcile.observe(self.set, run, e, digests, log.handoff)
        agent_state(self.set, log, run, e, self.pop)
        contain_state(self.set, log, run, e, self.pop)
        grant_state(self.set, run, e)
        labels.state(self.set, run, e)
        labels.carry(self.set, log, run, e, self.pop)
        # the run labels this record sets, each a signer's run.label right after it, before the run's next call (a
        # final run's state keeps no calls: nothing it records runs a call)
        new = log.labels.sets(e, log.approvals.get, run["calls"].get) - set(run.get("labels") or ()) \
            if log.labels and "calls" in run else ()
        is_harness = typ == "ext" and e.get("source") == "signer" and data.get("name") == "approval.harness" \
            and data.get("in_place_of_gap") is True
        for label in sorted(new):
            ld = {"label": label, "action": "add", "by": "signer", "source": e["run_seq"]}
            if is_harness:
                ld["app_allowed"] = True
            self.emit(run, "run.label", ld, source="signer")
            labels.unseen(log, run, e, label)
        for t, d in incidents:   # first, as detect.backtest feeds them; an enforced incident is the responder's to write
            if t == "incident.opened" and d["mode"] == "enforce" and log.respond:
                log.respond(self, run, e, d)
            else:
                self.emit(run, t, d, source="signer")
        if view is not None and view["state"] == "unavailable" and log.respond:
            log.respond(self, run, e, None)
        for kind, tcid, layers, detail in found:
            self.emit(run, "reconcile." + kind, {"layers": layers, "detail": detail}, source="signer", tool_call_id=tcid)
        self.last_ts = e["ts"]   # (the record's own: what the records emitted after it leave out)
        return e["run_seq"]

    def event(self, run, req, typ, data, digests=None, gap_ts=None, **top):
        """A client event call: skipped client_seq values first become a signer-written gap, and make the run's
        provenance index partial. An event given its `ts` gives its gap the same, so no ts goes back; `gap_ts`: the gap's
        alone (a spool's window says it as its bound)."""
        stream, cseq, gap = req["stream"], req["client_seq"], skipped(run, req)
        if gap:
            now = gap_ts or top.get("ts") or now_ts()
            self.emit(run, "capture.gap", {"kind": "client_counter_gap", "reason": gap,
                                           "missed_events": cseq - last_seq(run, stream) - 1,
                                           "from_ts": run["stream_ts"].get(stream) or run.get("registered"), "to_ts": now},
                      source="signer", stream=stream, ts=now)
            degrade(self, run.get("prov"), "partial", gap + LOST)
        self.set(run["streams"], stream, cseq)
        seq = self.emit(run, typ, data, digests=digests, request_id=req["request_id"], stream=stream, client_seq=cseq,
                        **top)
        self.set(run["stream_ts"], stream, self.last_ts)
        self._overlap(run)
        return seq

    def _overlap(self, run):
        """concurrent_run: a run registered from a harness process while another of its owner's runs, in another
        session, was open there (SignerService._register_run) gets the gap once both have recorded an event since."""
        # lean: which runs overlap is memory and snapshot state; a restart with no snapshot since forgets it
        if run.get("overlap") and run["overlap"][1]:   # the newer run, and the older one has recorded an event
            self._concurrent(run, run["overlap"][0])
        for newer in run.get("overlapped_by", ()):   # the older run
            n = self.log.runs[(run["tenant"], newer)]
            if not n.get("overlap"):
                continue
            if n["streams"]:   # it recorded an event already
                self._concurrent(n, run["run_id"])
            else:
                self.set(n, "overlap", [run["run_id"], True])

    def _concurrent(self, run, other):
        self.set(run, "overlap", None)
        self.emit(run, "capture.gap", {
            "kind": "concurrent_run", "run_id": other,
            "reason": f"run {other} of the same owner and harness process, in another session, was open when this run "
                      "registered, and both recorded events since: one harness process drives one session at a time, "
                      "so one of the two may not be what it says. Read which of them the harness's transcripts "
                      "show; a sub-agent's run passes `parent`"}, source="signer")

    def closing(self, run, reason, **top):
        reason = "quarantine" if run.get("quarantined") else reason
        self.set(run, "closed", True)
        count = run.get("quota", run["owner"])   # a gateway's run for a client counts in their entry (_register_run)
        n = self.log.open_runs[count] - 1
        if n:
            self.set(self.log.open_runs, count, n)
        else:
            self.pop(self.log.open_runs, count)
        self.set(run, "closing_at", time.monotonic())
        return self.emit(run, "run.closing", {"reason": reason}, **top)

    def gap(self, kind, reason, **data):
        """A signer-level gap; one of TENANT_GAPS is marked `tenant_level` and gets a leaf in every tenant's registry."""
        if kind in TENANT_GAPS:
            data["tenant_level"] = True
        return self.emit(self.log.signer_run(self), "capture.gap", {"kind": kind, "reason": reason, **data},
                         source="signer")


class Reply:
    """The writer's answer to one queued item: set once, by the writer; result() waits for it (a Future's condition
    variable and callbacks cost more per item than the item's own handler)."""
    __slots__ = ("_ready", "_value", "_error")

    def __init__(self):
        self._ready = threading.Lock()
        self._ready.acquire()
        self._value = self._error = None

    def set_result(self, value):
        self._value = value
        self._ready.release()

    def set_exception(self, error):
        self._error = error
        self._ready.release()

    def result(self):
        self._ready.acquire()
        if self._error is not None:
            raise self._error
        return self._value


_payload_json = json.JSONEncoder(sort_keys=True, default=repr).encode   # not built per request


class RecordLog:
    def __init__(self, storage, open_storage, sign, quotas, salt, metrics, bridge=None, certify=None, detector=None,
                 labels=None):
        """`storage` is open (and holds its lock); `open_storage()` reopens it after a disk error. `sign` is a
        format.records.RecordSigner; `salt` the secret the registry's per-tenant salts derive from; `metrics` a
        signer.metrics.SignerMetrics. `bridge`: the v1 ledger this log continues (signer.epoch `bridge`), refused
        unless the log is empty or already starts with it. `certify(log_id)` -> (RecordSigner, issuance entry): a
        fresh certified record key (tracekit.issuer.certify), taken instead of `sign` once the log is replayed; its
        signer.epoch retires the key before it. `detector`: a detect.Detector, or None when the policy detects nothing.
        `labels`: a labels.Sources, or None when the policy reads no label (its runs carry none).
        `respond(tx, run, e, incident)`, set by the service: writes an enforced incident.opened that record `e` fired
        and acts on it, or (incident None) acts on a decision `e` whose detection state is unavailable."""
        self.detector, self.labels, self.respond = detector, labels, None
        self.said = collections.OrderedDict()   # (run_id, label) -> what set it, for a person (labels.what, labels.unseen)
        self.storage, self.open_storage, self.sign, self.quotas, self.salt = storage, open_storage, sign, quotas, salt
        self.metrics = metrics
        self.observers = []   # f(records), called on the writer once storage has taken a batch: must not block
        self.bridge, self.certify, self.cert = bridge, certify, None
        self.log_id = None
        self.done = OrderedDict()   # (scheme, subject, request_id) -> (payload digest, response)
        self._done_by = {}   # (scheme, subject) -> deque of its keys in `done`, oldest first
        self.refuse_writes = None   # a reason to answer client writes `unavailable`, e.g. an unacknowledged rollback
        # run key -> [first, last, {method: count}] of writes refused because the run was final, until
        # SignerService.flush_refusals writes them as late_activity (memory only)
        self.late = {}
        self.handoff = lambda tool: False   # the policy's handoffs (SignerService sets it): see reconcile.observe
        self.down, self._last_try = None, 0.0
        self._replay()
        if bridge and self.head["seq"]:
            first = next(storage.iter_range(0, 1))["event"]
            if first["type"] != "signer.epoch" or first["data"].get("bridge") != bridge:
                raise ValueError("the v2 store already has records: the format bridge must be its first record")
        if certify:
            self.sign, self.cert = certify(self.log_id)
        self._q, self._closed, self._closing = queue.SimpleQueue(), False, threading.Lock()
        self._writer = threading.Thread(target=self._loop, name="tracekit-signer-writer", daemon=True)
        self._writer.start()
        self.write(self._startup_records)

    # --- state from storage ---

    def _state(self):
        """The run state as replay rebuilds it, as JSON: no deny sets, args digests, pending arguments or claims
        (SignerService._call_claim); monotonic times as wall clock times; and a call's reason as decide gave it, which
        replay can't (CALL_KEYS)."""
        wall, runs = time.time() - time.monotonic(), []
        for run in self.runs.values():
            r = {k: v for k, v in run.items() if k not in ("denied", "digests", "prov", "claims")}
            if "calls" in r:
                r["calls"] = {t: {k: c.get(k) for k in CALL_KEYS} for t, c in run["calls"].items()}
                r["decisions"] = {d: c and {k: c.get(k) for k in CALL_KEYS} for d, c in run["decisions"].items()}
            for k in ("active", "closing_at"):
                if r.get(k) is not None:
                    r[k] += wall
            runs.append(r)
        return {"log_id": self.log_id, "closed": self.head["closed"], "runs": runs, "tenants": sorted(self.tenants),
                "open_runs": self.open_runs, "approvals": self.approvals, "index": [[*k, a] for k, a in
                                                                                   self.approval_index.items()],
                "ended": self.ended,
                "registry": {t: size for t, (size, _) in self.storage.tail_state()["registry"].items()},
                "keys": self.keys, "agent": self.agent, "contain": self.contain, "carry": self.carry,
                **({"detect": self.det} if self.detector else {})}

    def snapshot(self):
        """Have the storage snapshot its indexes and the run state, unless a write is in flight or the storage is
        down (the next snapshot covers it)."""
        # lean: serialised and written on the writer, pausing writes for O(state); copy the state on the writer and
        # write it off it once snapshots take more than a few hundred ms
        def fn(tx):
            if not tx.records and not self.down:
                if self.detector:
                    self.detector.prune(self.det, time.time())
                labels.prune(self, time.time())
                self.storage.snapshot_put(self._state())
        self.write(fn)

    def _replay(self):
        """Rebuild the run state from the storage's snapshot and the log after it (the whole log without one), checking
        every chain link replayed, the snapshot's last record and the signatures of the last TAIL records, and append
        the registry leaves a crash or disk error left out."""
        s = self.storage
        tail = s.tail_state()
        size = tail["tree_size"]
        runs, prev, leaves, approvals, index, tenants, closed, ended = {}, ZERO_HASH, {}, {}, {}, set(), False, {}
        open_runs, by_run, start, base, keys = {}, {}, 0, {}, []   # owner -> runs not closing; run key -> its approval ids
        unsnapped = set()   # the runs the snapshot doesn't hold: registered since it (all of them without one)
        agent, contain, carry = new_agent(), new_contain(), {}
        policy = self.detector and self.detector.engine.policy_hash
        det = detect.new(policy)

        def spkis():   # the keys replayed records verify under: certified keys the log declared, else the file key
            return [base64.b64decode(k) for _, k in keys] if self.certify else [self.sign.spki]
        if s.snapshot:
            st, start, prev = s.snapshot["state"], s.snapshot["size"], s.snapshot["hash"]
            keys = st.get("keys", [])
            # a snapshot written without detection, or under another policy, can't say what came before it
            det = st.get("detect")
            if not det or det.get("policy") != policy:
                det = detect.new(policy, self.detector and time.time() + self.detector.window)
            try:
                verify_record(next(s.iter_range(start - 1, start)), spkis(), {RecordSigner.alg})
            except RecordError as x:
                raise StorageCorrupt(f"seq {start - 1}: {x}; run `tracekit signer fsck`") from None
            for r in st["runs"]:
                for k in ("active", "closing_at"):
                    if r.get(k) is not None:
                        r[k] = _monotonic(r[k])
                if "states" in r:
                    r["denied"], r["digests"], r["prov"] = {}, {}, None
                    r.setdefault("writers", {})   # a snapshot written before 1.2
                    r.setdefault("tails", {})
                    r.setdefault("stream_ts", {})   # before 1.9
                    r.setdefault("spooled", {})
                    r.setdefault("spool_calls", {})
                    r.setdefault("results", {})   # before 1.3: results recorded since the snapshot are checked
                    r.setdefault("replay", False)   # before 1.4: set already in a findings or replay run's state
                    if r["source"] == "import":
                        r.setdefault("refs", {})   # before the OTel agent tree: nothing names a parent span in it
                    calls = [c for c in (*r["calls"].values(), *r["decisions"].values())
                             if c and not {"tool", "policy_hash", "reasons"} <= c.keys()]
                    if calls:   # before 1.7 a call had no tool or policy_hash, up to 1.7.2 no reasons: its record has them
                        named = {x["event"]["data"].get("decision_id"): x["event"]["data"]
                                 for x in s.iter_run(r["tenant"], r["run_id"]) if x["event"]["type"] == "policy.decision"}
                        for c in calls:
                            d = named.get(c["decision_id"]) or {}
                            c["tool"], c["policy_hash"], c["reasons"] = (d.get("tool"), d.get("policy_hash"),
                                                                         d.get("reasons"))
                    if any("ended" not in c for c in r["calls"].values()):   # before call_state (RPC 24)
                        for x in s.iter_run(r["tenant"], r["run_id"]):
                            outcome(r["calls"], x["event"])
                runs[(r["tenant"], r["run_id"])] = r
            approvals = {aid: dict(a, run_key=tuple(a["run_key"])) for aid, a in st["approvals"].items()}
            ended = {aid: dict(a, run_key=tuple(a["run_key"])) for aid, a in st.get("ended", {}).items()}   # 1.8
            agent, contain, carry = {**agent, **st.get("agent", {})}, st.get("contain", contain), st.get("carry", carry)
            index = {tuple(k[:4]): k[4] for k in st["index"]}
            for aid, a in approvals.items():
                by_run.setdefault(a["run_key"], []).append(aid)
            self.log_id, closed, tenants, open_runs, base = (st["log_id"], st["closed"], set(st["tenants"]),
                                                             st["open_runs"], st["registry"])
        for r in s.iter_range(start, size):
            e = r["event"]
            run = runs.get((e["tenant"], e["run_id"]))
            if run is None:
                run = runs[(e["tenant"], e["run_id"])] = new_run(e["tenant"], e["run_id"])
                unsnapped.add((e["tenant"], e["run_id"]))
            if (e["prev_hash"], e["run_seq"], e["run_prev_hash"]) != (prev, run["run_seq"], run["head"]):
                raise StorageCorrupt(f"seq {e['seq']} breaks the chain; run `tracekit signer fsck`")
            if e["type"] == "signer.epoch":
                keys = keys + [[k["kid"], k["spki"]] for k in e["data"]["keys"]]
            if e["seq"] >= size - TAIL:
                try:
                    verify_record(r, spkis(), {RecordSigner.alg})
                except RecordError as x:
                    raise StorageCorrupt(f"seq {e['seq']}: {x}; run `tracekit signer fsck`") from None
            self.log_id = self.log_id or e["log_id"]
            run["run_seq"], run["head"], prev = e["run_seq"] + 1, r["hash"], r["hash"]
            if "client_seq" in e:
                run["streams"][e["stream"]] = max(e["client_seq"], run["streams"].get(e["stream"], -1))
                run["stream_ts"][e["stream"]] = e["ts"]
            if e["type"] == "ext" and e["data"].get("name") == "spool.window":
                run["spooled"][e["data"]["spooled_under"]] = {
                    "next": e["data"]["next"], "from": e["data"]["from_ts"], "to": e["data"]["to_ts"],
                    "gap": e["data"]["gap_seq"], "epoch": e["data"]["epoch"], "base": e["data"]["base"],
                    "sealed": e["data"]["sealed"]}
                own = runs.get((e["tenant"], e["data"]["spooled_under"]))   # the spool's own run: where its next is kept
                if own is not None:
                    own["spool_next"] = max(own.get("spool_next", 0), e["data"]["next"])
                    own["spool_dropped"] = own.get("spool_dropped", 0) + e["data"]["dropped"]
            if e["type"] == "ext" and e["data"].get("name") == "spool.event" and e["data"].get("event") == "pre":
                run["spool_calls"][e["data"]["tool_call_id"]] = e["data"]["decision"]
                if len(run["spool_calls"]) > SPOOL_CALLS:
                    del run["spool_calls"][next(iter(run["spool_calls"]))]
            elif e["type"] == "capture.gap" and e["data"].get("kind") == "client_counter_gap" and "stream" in e:
                # what a gap already covers, so values still arriving after a restart are no second gap
                run["tails"][e["stream"]] = last_seq(run, e["stream"]) + e["data"].get("missed_events", 0)
            for tenant, leaf in self.leaves(r, tenants):
                leaves.setdefault(tenant, []).append(leaf)
            closed = closed or e["type"] == "log.closed"
            if self.detector:
                self.detector.observe(detect.Plain, det, e)
            if not run["final"]:
                run["active"] = since(e["ts"])
                reconcile.observe(dict.__setitem__, run, e)
            if "span_id" in e:   # an imported record: its span and type are written once per run
                run["spans"][f"{e['span_id']}:{e['type']}"] = True
                if fp := otel_agents.fingerprint(e):   # what the span said it was, to refuse a second span id as another
                    run["spans"].setdefault(f"{e['span_id']}:@", fp)
                if parent := otel_agents.parent_of(e):   # the spans a later request may need to record as links
                    run["refs"][parent] = True
            if e["type"] == "run.registered":
                run["owner"], run["source"] = detect.recorded_owner(e), e["source"]
                run["agent"] = (e["data"].get("agent") or {}).get("name")
                run["registered"] = e["ts"]
                run["principal"] = e.get("principal")
                run["people"] = (e["data"]["identity"].get("person"), e.get("principal") if e.get("principal_attested") else None)
                if "caller" in e["data"]:   # a gateway's run of a client (SignerService._register_run)
                    run["caller"], run["quota"] = e["data"]["caller"], json.dumps([run["owner"], e["data"]["caller"]])
                h = e["data"].get("harness")
                run["harness"] = (h["pid"], h["start_time"]) if h else None   # the process its owner's calls come from
                if "session" in e["data"]:
                    run["session"] = e["data"]["session"]
                if "box" in (e.get("ext") or {}):   # the box label (SignerService._register_run)
                    run["box"] = e["ext"]["box"]
                if {"replay_of", "analyzes"} & e["data"].keys():
                    run["replay"] = True
                open_runs[run.get("quota", run["owner"])] = open_runs.get(run.get("quota", run["owner"]), 0) + 1
                if e["source"] == "import":   # not reconciled: no layer gates or reports its calls
                    run["rec"], run["spans"], run["refs"] = None, {}, {}
                    if "request_id" in e:   # an importer's over RPC (tracekit follow, not OTLP): watched for its beats
                        run["tailed"] = True
                elif "replay_of" in e["data"]:   # not reconciled: a tracekit why replay run has no decisions by design
                    run["rec"] = None
            elif e["type"] == "run.closing":
                run["closed"], run["closing_at"] = True, run["active"]
                open_runs[run.get("quota", run["owner"])] -= 1
            elif e["type"] == "run.final":
                run["final"] = True
                key = (e["tenant"], e["run_id"])
                runs[key] = final_run(run)
                for aid in by_run.pop(key, ()):
                    a = approvals.pop(aid)
                    del index[(*key, a["tool_call_id"], a["attempt"])]
                    if a.get("used_by"):
                        del index[(*key, *ran(a)[:2])]
                    if epoch(e["ts"]) >= time.time() - ENDED_S:   # a log replayed whole keeps only the last day's
                        ended[aid] = dict(a, ended=epoch(e["ts"]))
            elif e["type"] == "policy.decision":
                d = e["data"]
                call = {"tool_call_id": e["tool_call_id"], "attempt": e.get("attempt", 0), "decision": d["decision"],
                        "rule_ids": d["rule_ids"], "decision_id": d.get("decision_id"),
                        "commitment": d.get("args_commitment"), "tool": d.get("tool"), "via": d.get("via"),
                        "caller": d.get("caller"), "nondeterministic": bool(d.get("nondeterministic")),
                        "detect_ids": d.get("detect", {}).get("rule_ids"), "policy_hash": d.get("policy_hash"),
                        "reasons": d.get("reasons"), "run_labels": d.get("run_labels"),
                        **({"agent_id": e["agent_id"]} if e.get("agent_id", "main") != "main" else {})}
                run["calls"][e["tool_call_id"]] = call
                if call["decision_id"]:
                    run["decisions"][call["decision_id"]] = call
            elif e["type"] == "state.write":
                run["states"][e["data"]["key"]] = (salt_label(e), e["data"]["digest"])
            elif e["type"] == "constraint.added":
                run["constraints"] = [*(run.get("constraints") or ()), constraint_state(e)]
            elif e["type"] == "ext" and e["data"].get("name") == "constraint.lifted":   # SignerService._constraint_lift
                run["constraints"] = [c for c in run.get("constraints") or () if c[3] != e["data"]["constraint_seq"]]
            elif e["type"] == "capture.gap" and e["data"].get("kind") == "constraint_refused":
                run["constraints_full"] = True   # SignerService._constraint_add: every write is held
            elif e["type"] == "capture.gap" and e["data"].get("kind") == "executed_against_policy" \
                    and (run.get("ran_under") or (None,))[0] == e.get("tool_call_id"):
                del run["ran_under"]   # the result ran without the approval: the decision that consumed it stays open
            elif e["type"] == "tool.result" and "decision_id" in e["data"]:
                if run.get("ran_under"):   # the result before this one had no executed_against_policy gap
                    run["decisions"].pop(run.pop("ran_under")[1], None)
                d, out = e["data"], e["data"].get("output") or {}
                if out.get("hash") and e.get("tool_call_id"):
                    # lean: an ok result that also carried `error` counts as comparable after a restart (no shipped
                    # client sends both); record whether it is comparable in tool.result if one ever does
                    run["results"][e["tool_call_id"]] = run["results"].get(e["tool_call_id"], [])[1 - RESULTS_PER_CALL:] + [
                        [d["decision_id"], out["hash"], d.get("ok") is True and out.get("size") != NO_RESULT,
                         out.get("redacted") is True, None]]
                call = run["decisions"].pop(e["data"]["decision_id"], None)
                used = (e["tool_call_id"], e.get("attempt", 0))
                a = approvals.get(index.get((e["tenant"], e["run_id"], *used)))
                if a and a["state"] == "consumed" and ran(a)[:2] == used and (call or {}).get("decision") == "ask":
                    # Service._complete also ends the decision that consumed the approval when this result ran under
                    # it, which only its arguments say: an ask's did unless its executed_against_policy gap follows.
                    # lean: an allow, flag or deny of a call whose approval was consumed (a grant, a hold or a policy
                    # change since) keeps that decision open on replay, so the run ends with a decided_not_completed
                    # gap the writer may not have written; record in tool.result the approval it ran under if one
                    # such run appears
                    run["ran_under"] = (used[0], ran(a)[2])
            elif e["type"] == "approval.request":
                a = approvals[e["data"]["approval_id"]] = approval(e["tenant"], e["run_id"], e["data"], e["ts"])
                index[(e["tenant"], e["run_id"], a["tool_call_id"], a["attempt"])] = e["data"]["approval_id"]
                by_run.setdefault(a["run_key"], []).append(e["data"]["approval_id"])
            elif e["type"] == "approval":
                approvals[e["data"]["approval_id"]]["state"] = ("approved" if e["data"]["decision"] == "approve"
                                                                 else "rejected")
            elif e["type"] in APPROVAL_ENDS:
                a = approvals[e["data"]["approval_id"]]
                a["state"] = APPROVAL_ENDS[e["type"]]
                if e["type"] == "approval.consumed":
                    a["consumed_at"] = e["seq"]   # SignerService._approval_consume
                if e["data"].get("reason") == APP_RAN and e.get("source") == "signer":   # SignerService._complete; a client may write the text
                    a["app_ran"] = True
                used = [e.get("tool_call_id"), e.get("attempt", 0)]
                if e["type"] == "approval.consumed" and used != [a["tool_call_id"], a["attempt"]]:   # a later call's
                    a["used_by"] = [*used, (run["calls"].get(used[0]) or {}).get("decision_id")]     # (ran)
                    index[(e["tenant"], e["run_id"], *used)] = e["data"]["approval_id"]
            elif e["type"] == "ext" and e["data"].get("name") == "pcm.grant" and e["data"].get("approval_id"):
                approvals[e["data"]["approval_id"]]["granted"] = True   # Service._pcm_grant: one grant per approval
            if "calls" in run:   # a final run's state keeps none
                outcome(run["calls"], e)
            if not run["final"]:
                agent_state(dict.__setitem__, types.SimpleNamespace(approvals=approvals, agent=agent,
                                                                    labels=self.labels), run, e)
                contain_state(dict.__setitem__, types.SimpleNamespace(contain=contain), run, e)
                grant_state(dict.__setitem__, run, e)
                labels.state(dict.__setitem__, run, e)
                labels.carry(dict.__setitem__, types.SimpleNamespace(carry=carry, labels=self.labels, runs=runs), run,
                             e, lambda d, k: d.pop(k, None))
            if e["type"] == "run.writer":   # after labels.carry, which carries the run's labels to the new writer
                run["writers"][e["data"]["stream"]] = e["data"]["identity"] + (
                    " through a gateway" if e["data"].get("gateway") else "")
        for run in runs.values():   # a run's last result had no executed_against_policy gap after it
            if run.get("ran_under"):
                run["decisions"].pop(run.pop("ran_under")[1], None)
        self.log_id = self.log_id or secrets.token_hex(16)
        self.agent, self.contain, self.carry = agent, contain, carry   # carry: labels.carry's
        self.runs, self.head, self.tenants, self.keys = runs, {"seq": size, "prev": prev, "closed": closed}, tenants, keys
        for (tenant, run_id), r in runs.items():   # open runs a fresh detection state never saw registered
            k = f"{tenant}\0{run_id}"
            if self.detector and not r["final"] and r["owner"] and k not in det["runs"]:
                det["runs"][k] = detect.run_entry(r.get("session", run_id), r["owner"], r["people"][1])
        self.det = det
        self.unsnapped = unsnapped   # SignerService._rebuilt: memory state of theirs a crash may have lost
        # lean: final runs stay in `runs` as final_run stubs, so tokens, run_exists and late writes answer from memory;
        # look them up in storage instead once a signer holds millions of runs
        self.live = {k: True for k, r in runs.items() if not r["final"] and k[1] != SIGNER_RUN[1]}   # the runs sweep visits
        self.approvals, self.approval_index = approvals, index   # approval_id -> state; (tenant, run, call, attempt) -> id
        self.ended = ended   # approval_id -> the state of an approval of a final run, for people to read (prune_ended)
        prune_ended(dict.pop, self.ended, time.time())
        self.open_runs = {k: n for k, n in open_runs.items() if n}
        keep, missing = {}, {}   # keep: past it, leaves of records a power loss lost (none under a note); set aside
        for tenant in sorted(set(leaves) | set(tail["registry"])):
            ls, stored = leaves.get(tenant, []), list(s.registry_iter(tenant, base.get(tenant, 0)))
            n, note = base.get(tenant, 0) + len(ls), s.checkpoint_latest(registry_tree(tenant))
            if (len(stored) > len(ls) and stored[:len(ls)] == ls and (note is None or note[0] <= n)
                    and all(registry.parse(x)[3] >= size for x in stored[len(ls):])):
                keep[tenant] = n
            elif stored != ls[:len(stored)]:
                raise StorageCorrupt(f"the registry log of tenant {tenant[:64]!r} holds leaves its records do not give")
            missing[tenant] = ls[len(stored):]
        if keep:
            s.registry_set_aside(keep)
        for tenant, ls in missing.items():
            for leaf in ls:
                s.registry_append(tenant, leaf)

    def tenant_salt(self, tenant):
        return registry.tenant_salt(self.salt, tenant)

    def leaf(self, r, tenant=None):
        """The registry leaf of a lifecycle record (format.registry) in `tenant`'s registry (default: its own)."""
        return registry.leaf(r, self.tenant_salt(tenant or r["event"]["tenant"]))

    def leaves(self, r, tenants):
        """[(tenant, leaf)] of record `r`: none, its tenant's (added to `tenants`, the tenants with a registry), or
        for a signer-level record (a gap or tamper record only when marked `tenant_level`) one in every registry. A gap
        in a tenant's signer run (late_activity) is in that tenant's registry only."""
        typ, tenant = r["event"]["type"], r["event"]["tenant"]
        if typ == "capture.gap" and r["event"]["run_id"] == SIGNER_RUN[1] and tenant != SIGNER_RUN[0]:
            tenants.add(tenant)
            return [(tenant, self.leaf(r))]
        if typ in registry.GAP_LEAVES and not r["event"]["data"].get("tenant_level"):
            return []
        if typ in registry.SIGNER_LEAVES:
            return [(t, self.leaf(r, t)) for t in sorted(tenants)]
        if typ not in registry.LEAF_TYPES:
            return []
        tenants.add(tenant)
        return [(tenant, self.leaf(r))]

    def _startup_records(self, tx):
        if self.head["seq"] == 0 or self.cert and self.keys[-1][0] != self.sign.kid:
            self.epoch(tx, self.sign, self.cert)
        for t in self.storage.torn:
            tx.gap("signer_unavailable", f"torn last line of {t['log']} set aside to {t['path']} "
                                         f"({t['length']} bytes at offset {t['offset']}): a write cut short")

    def epoch(self, tx, sign, cert=None):
        """signer.epoch declaring `sign`'s key (with `cert`, its issuance entry) and signed by it, then key.retire of
        the key declared before it, whose last record is the one before the epoch."""
        last, key = self.head["seq"] - 1, {"kid": sign.kid, "alg": sign.alg,
                                           "spki": base64.b64encode(sign.spki).decode("ascii")}
        tx.set(vars(self), "sign", sign)
        tx.set(vars(self), "cert", cert)
        tx.emit(self.signer_run(tx), "signer.epoch", {"keys": [{**key, **({"cert": cert} if cert else {})}],
                                                      **({"bridge": self.bridge} if self.bridge else {})},
                source="signer")
        if self.keys:
            tx.emit(self.signer_run(tx), "key.retire", {"kid": self.keys[-1][0], "last_seq": last}, source="signer")
        tx.set(vars(self), "keys", self.keys + [[key["kid"], key["spki"]]])

    def signer_run(self, tx, tenant=SIGNER_RUN[0]):
        """The signer-level run, or with `tenant` that tenant's signer run."""
        return self.runs.get((tenant, SIGNER_RUN[1])) or tx.new_run(tenant, SIGNER_RUN[1])

    # --- handlers ---

    def submit(self, identity, method, req, fn, run_key=None, late=False):
        """Run `fn(tx, run)` for a client request on the writer and return its response; refusals raise RPCError.
        `late`: also accepted while the run is closing (a late record), not only while it is open."""
        if self.refuse_writes:
            raise RPCError("unavailable", self.refuse_writes)
        digest = _digest(identity, method, req)
        start = time.monotonic()
        out = self._wait(lambda tx: self._item(tx, identity, method, req, digest, fn, run_key, late))
        self.metrics.ack_seconds.observe(time.monotonic() - start)
        return out

    def cached(self, identity, method, req):
        """(True, the response) when `identity` already sent `req`'s request id with this payload, else (False, None); a
        conflict for another payload. A retry gets its answer here even once its run is final, which submit refuses."""
        digest, rid = _digest(identity, method, req), (identity.scheme, identity.subject, req["request_id"])

        def fn(tx):
            item = self.done.get(rid)
            if item is None:
                return False, None
            if item[0] != digest:
                raise RPCError("conflict", f"request_id {rid[2]} was used with another payload")
            return True, copy.deepcopy(item[1])
        return self.write(fn)

    def write(self, fn):
        """Run `fn(tx)` on the writer: the signer's own records, which no refuse_writes holds back."""
        return self._wait(fn)

    def _wait(self, fn):
        fut = Reply()
        with self._closing:   # nothing is queued behind close()'s None, which the writer never reads past
            if self._closed:
                raise RPCError("unavailable", "the signer is shutting down")
            self._q.put((fn, fut))
        return fut.result()

    def _item(self, tx, identity, method, req, digest, fn, run_key, late):
        rid = (identity.scheme, identity.subject, req["request_id"]) if "request_id" in req else None
        if rid in self.done:
            if self.done[rid][0] != digest:
                raise RPCError("conflict", f"request_id {rid[2]} was used with another payload")
            return copy.deepcopy(self.done[rid][1])
        run = None
        if run_key is not None:
            run = self.runs.get(run_key)
            if run is None:
                raise RPCError("unknown_run", run_key[1])
            if run["final"] and method != "close_run":
                # a client learns from its first write after run.final that its run ended (the idle timeout) and moves
                # to a new run: each identity's and stream's first one is not counted (up to streams_per_run of them)
                seen = run.setdefault("late_from", {})
                who = f"{identity.scheme}:{identity.subject}/{req.get('stream', '')}"
                if who in seen or len(seen) >= self.quotas.limits.streams_per_run:
                    now = time.time()
                    first, _, by = self.late.get(run_key) or (now, now, {})
                    self.late[run_key] = [first, now, {**by, method: by.get(method, 0) + 1}]
                else:
                    seen[who] = True
            if run["final"] or (run["closed"] and not late):
                raise RPCError("run_closed", run_key[1])
            tx.set(run, "active", time.monotonic())
            if "client_seq" in req:
                last = run["streams"].get(req["stream"])
                if last is None:
                    self.quotas.check_count("streams_per_run", len(run["streams"]))
                    if req["stream"] not in run["writers"]:
                        if owner(identity) != run["owner"]:   # a requester of the run (labels.requesters): recorded
                            tx.emit(run, "run.writer", {"identity": owner(identity), "stream": req["stream"],
                                                        **({"gateway": True} if "caller" in req else {})},
                                    source="signer")
                        tx.set(run["writers"], req["stream"], writer(identity, req))
                elif req["client_seq"] <= last:
                    raise RPCError("client_seq_reused", f"{req['stream']}/{req['client_seq']}")
        try:
            out = fn(tx, run)
        except RPCError as e:
            if run is not None and "client_seq" in req:
                stream, cseq = req["stream"], req["client_seq"]
                if cseq == max(run["streams"].get(stream, -1), run["tails"].get(stream, -1)) + 1:
                    # the signer saw this value and refused it (the refusal is its record): not a gap at close. Only
                    # the next value: one that skipped others leaves them to a later client_counter_gap.
                    # lean: kept in the run's state and snapshots, not in a record: a replay from records forgets it;
                    # record it if restarts without a snapshot become common
                    e.keep = lambda t: t.set(run["tails"], stream, cseq)
            raise
        if rid is not None:
            tx.set(self.done, rid, (digest, copy.deepcopy(out)))
        return out

    # --- the writer thread ---

    def _loop(self):
        while True:
            batch = [self._q.get()]
            if batch[0] is None:
                return
            while len(batch) < BATCH:
                try:
                    item = self._q.get_nowait()
                except queue.Empty:
                    break
                if item is None:
                    self._q.put(None)
                    break
                batch.append(item)
            if self.down and not self._recover():
                for _, fut in batch:
                    fut.set_exception(self._unavailable())
                continue
            self._commit(batch)

    def _unavailable(self):
        return RPCError("unavailable", f"storage refused writes since {self.down[0]}: {self.down[1]}",
                        retry_after_ms=int(RECOVER_S * 1000))

    def queue_depth(self):
        return self._q.qsize()

    def _commit(self, batch):
        self.metrics.batch_size.observe(len(batch))
        tx, done = Tx(self), []
        for fn, fut in batch:
            mark = tx.mark()
            try:
                done.append((fut, fn(tx)))
            except Exception as e:   # a refusal, or a bug in one handler: either way the item leaves nothing
                tx.rollback(mark)
                if hasattr(e, "keep"):   # but what a refusal says the signer saw (_item)
                    e.keep(tx)
                fut.set_exception(e)
        if tx.records:
            try:
                self.storage.append_batch(tx.records)
            except Exception as e:   # StorageUnavailable, or anything else that leaves the disk state unknown
                tx.rollback((0, 0))
                self.down, self._last_try = (now_ts(), str(e) or type(e).__name__), time.monotonic()
                for fut, _ in done:
                    fut.set_exception(self._unavailable())
                return
            self.metrics.written(tx.records)
            for f in self.observers:   # the records are written: an observer's failure must not touch them or the writer
                try:
                    f(tx.records)
                except Exception:
                    logging.getLogger(__name__).exception("tracekit signer: an observer of written records failed")
            try:
                for r in tx.records:
                    for tenant, leaf in self.leaves(r, self.tenants):
                        self.storage.registry_append(tenant, leaf)
            except Exception as e:   # the records are written; the recovery's replay appends the missing leaves
                self.down, self._last_try = (now_ts(), str(e) or type(e).__name__), time.monotonic()
        for d, rid, _ in tx.undo:   # the request_ids this batch answered, oldest first
            if d is self.done:
                mine = self._done_by.setdefault(rid[:2], deque())
                mine.append(rid)
                if len(mine) > DONE_PER_IDENTITY:
                    del self.done[mine.popleft()]
        while len(self.done) > DONE_MAX:   # the oldest entry overall is also the oldest of its identity
            rid, _ = self.done.popitem(last=False)
            mine = self._done_by[rid[:2]]
            mine.popleft()
            if not mine:
                del self._done_by[rid[:2]]
        for fut, out in done:
            fut.set_result(out)

    def _recover(self):
        """Reopen the storage and rebuild the run state from it; the first record written is the outage's gap."""
        if time.monotonic() - self._last_try < RECOVER_S:
            return False
        self._last_try = time.monotonic()
        try:
            self.storage.close()
        except Exception:
            pass
        # the provenance indexes and the claims (SignerService._call_claim) live in memory only, so they are kept over
        # the replay: each index holds what its run's records up to the head it saw carried. A write the storage
        # reported failed may still have reached it: records past that head, which the replay brings back, were never
        # indexed
        kept = {k: ({f: r[f] for f in ("prov", "claims") if r.get(f) is not None}, r["run_seq"])
                for k, r in self.runs.items()}
        try:
            self.storage = self.open_storage()
            self._replay()
        except Exception:
            return False
        finally:   # a replay that failed partway may have rebuilt the runs already: the next attempt starts from them
            for k, (fields, seen) in kept.items():
                run = self.runs.get(k)
                if run and not run["final"]:
                    run.update(fields)
                    if "prov" in fields and run["run_seq"] > seen:
                        degrade(types.SimpleNamespace(set=dict.__setitem__), fields["prov"], "partial",
                                f"run_seq {seen}..{run['run_seq'] - 1} reached the store in a write it reported "
                                "failed, so the index never read them")
        since, err = self.down
        self.down = None
        fut = Reply()
        self._commit([(lambda tx: (tx.gap("signer_unavailable", f"storage refused writes: {err}", from_ts=since,
                                          to_ts=now_ts()), self._startup_records(tx)), fut)])
        return self.down is None

    def close(self):
        with self._closing:
            self._closed = True
            self._q.put(None)
        self._writer.join()
        self.storage.close()
