"""`tracekit report --sample [N] [--seed S]`: the runs worth reviewing in the report's window, each with why (#1380).

Of N runs (default 5), one in five is drawn at random, and at least one once N is 2 or more; the rest are picked by
reason, in rounds: each round goes through REASONS in order and each reason takes its highest-ranked run not picked
yet, until the slots are full or no reason has a run left (a slot no reason fills is drawn at random too). A run is
picked once, under the first reason that took it; its other reasons are listed with it. The random draw is from every
candidate not picked, flagged or not, so it samples the runs nothing flagged as well.

Every reason is read from records report.build verified, in the window, as it counts them: data seen leaving the
machine (effect.observed hosts an egress observer or sensor reported; then calls that ran under a rule the policy
labels egress, asked and not seen), a held call whose first answer came from an agent approver (report._tally's), gaps
(capture.gap and reconcile.*, as view.review counts them), findings (review records of a verified findings run,
tracekit analyze --v2's, about the run: signed findings only; the analyzer is never run, and a run nobody analysed is
counted as unanalysed, not clean), and the window's one run with the most file changes (the hook's report), the
longest (its first call to its last: an idle close would otherwise win) and the most tokens, or cost with --prices
(report._work_done's). No call content is read, so no content.accessed record is written.

Candidates are the runs that verify, as report places them in the window, findings runs and the signer's run apart; a
run that fails, isn't covered by a checkpoint yet or couldn't be checked is listed apart (report's Integrity lines).
Ties, and the random draw, go by each run's key, sha256("tracekit-sample\\n{seed}\\n{tenant}\\n{run_id}"): never by
run id, which a client can choose, nor by hash(), set or dict order, so a seed gives the same pick on any Python. The
default seed is drawn with `secrets` each time and printed, as are the window in whole UTC seconds and `inputs`, a
digest of the candidates and their measures: the same seed and inputs give the same pick.
"""

import collections
import hashlib
import json
import secrets
import shlex

from . import fleet, report
from .policy2 import compile as policy_compile
from .tips import _dur
from .why.core import ts_seconds
from .why.import_v2 import _calls

# in the order they take slots: what the record can't otherwise tell a person first (#1380)
REASONS = ("egress", "agent_approver", "gaps", "findings", "files", "longest", "tokens")
EXTREMES = ("files", "longest", "tokens")   # the window's one run each
RANK = {"egress": lambda v: (bool(v["seen"]), v["bytes_out"], len(v["seen"]), v["asked"]),   # seen before asked
        "agent_approver": lambda v: (v["approved"], v["answered"]),
        "gaps": lambda v: (v["count"],),
        "findings": lambda v: (v["high"], v["medium"], v["low"]),
        "files": lambda v: (v["changes"],),
        "longest": lambda v: (v["seconds"],),
        "tokens": lambda v: (v["cost"] or 0, v["tokens"])}
N, SHOWN = 5, 5   # SHOWN: the runs not picked with a reason the page names


def random_slots(n):
    """How many of `n` slots are drawn at random: one in five, and at least one once n >= 2."""
    return max(1, n // 5) if n > 1 else 0


def run_key(seed, tenant, run_id):
    """The run's place in ties and in the random draw: `printf 'tracekit-sample\\n%s\\n%s\\n%s' SEED TENANT RUN |
    shasum -a 256`."""
    return hashlib.sha256(f"tracekit-sample\n{seed}\n{tenant}\n{run_id}".encode()).hexdigest()


def measures(row, key, records, mine, waits, tr, prices=None):
    """What verified run `key` gives the sample to pick by: from `mine`, its records in the window, and `waits`, its
    holds' first answers (report._tally's); `records` (all it verified) only for its run.registered. `tr`:
    report.build's view.Translator, whose readable policies label rules egress."""
    first = records[0]["event"] if records else {}
    analyzes = (first.get("data") or {}).get("analyzes") if first.get("type") == "run.registered" else None
    seen, by, bytes_out, gaps, findings, calls = set(), set(), 0, collections.Counter(), [], []
    for x in mine:
        e = x["event"]
        t, d = e["type"], e.get("data") or {}
        if t == "effect.observed" and d.get("kind") in ("net", "connect") and isinstance(d.get("host"), str) \
                and d["host"]:   # as --data reads the hosts seen
            seen.add(d["host"])
            by.add("an egress observer" if d.get("kind") == "net" and not d.get("sensor") else "a sensor")
            bytes_out += d["bytes_out"] if type(d.get("bytes_out")) is int and d["bytes_out"] > 0 else 0
        elif t == "capture.gap" or t.startswith("reconcile."):
            gaps[d.get("kind") or t] += 1
        elif t == "review" and (d.get("verdict") or {}).get("kind") == "finding":
            findings.append((fleet.SEVERITY.get(d["verdict"].get("severity"), "low"), str(d["verdict"].get("rule"))))
        if t in ("policy.decision", "tool.result"):
            calls.append(ts_seconds(e["ts"]))
    policies, labels, asked = getattr(tr.reasons, "policies", {}), {}, 0
    for c in _calls(mine).values():
        d = c["decision"]["event"].get("data") or {}
        if c.get("result") is None or d.get("policy_hash") not in policies:   # an unread policy's rules aren't placed
            continue
        if d["policy_hash"] not in labels:
            labels[d["policy_hash"]] = policy_compile.subject_labels(policies[d["policy_hash"]])
        asked += any(labels[d["policy_hash"]].get(i) == "egress" for i in d.get("rule_ids") or ())
    agent = [w for w in waits if w["by"] == "agent"]
    work = report._work_done([(key, None, None, mine)], {}, prices)
    files = sum(work["files"][k] for k in ("created", "modified", "deleted", "more"))
    reasons = {}
    if seen or asked:
        reasons["egress"] = {"seen": sorted(seen), "bytes_out": bytes_out, "by": sorted(by), "asked": asked}
    if agent:
        reasons["agent_approver"] = {"answered": len(agent), "approved": sum(w["approved"] for w in agent),
                                     "approvers": sorted({w["approver"] for w in agent})}
    if gaps:
        reasons["gaps"] = {"count": sum(gaps.values()), "kinds": dict(sorted(gaps.items()))}
    if files:
        reasons["files"] = {"changes": files}
    if calls and max(calls) > min(calls):
        reasons["longest"] = {"seconds": round(max(calls) - min(calls), 3)}
    if work["tokens"]:
        reasons["tokens"] = {"tokens": work["tokens"], "cost": work["cost"],
                             "currency": prices.currency if prices else None,
                             "unpriced": work["unpriced_tokens"] if prices else 0,
                             "at_least": work["model_turns_without_usage"] > 0}
    return {"tenant": key[0], "run_id": key[1], "agent": row["agent"], "open": row["state"] != "final",
            "analyzes": analyzes if isinstance(analyzes, str) else None, "findings": findings, "reasons": reasons}


def pick(measured, n=N, seed=None):
    """The sample (what --json adds as "sample") of `measured`, measures' list of the report's verified runs: `n`
    runs, by reason then at random under `seed` (default: drawn now, with `secrets`)."""
    seed = secrets.randbelow(2 ** 32) if seed is None else seed
    found = collections.defaultdict(list)   # (tenant, run id) -> the findings its verified findings runs signed
    for m in measured:
        if m["analyzes"]:
            found[m["tenant"], m["analyzes"]] += m["findings"]
    cands = {(m["tenant"], m["run_id"]): {**m, "reasons": dict(m["reasons"])} for m in measured if not m["analyzes"]}
    keys = sorted(cands, key=lambda k: run_key(seed, *k))
    order = {"high": 0, "med": 1, "low": 2}
    for k in keys:
        if found.get(k):
            severity = collections.Counter(s for s, _ in found[k])
            cands[k]["reasons"]["findings"] = {
                "high": severity["high"], "medium": severity["med"], "low": severity["low"],
                "rules": list(dict.fromkeys(r for _, r in sorted(found[k], key=lambda f: (order[f[0]], f[1]))))}
    usage = sum("tokens" in cands[k]["reasons"] for k in keys)
    ranked = {}
    for reason in REASONS:   # each reason's runs, highest first, ties by key (sorted is stable)
        ranked[reason] = sorted((k for k in keys if reason in cands[k]["reasons"]),
                                key=lambda k: tuple(-v for v in RANK[reason](cands[k]["reasons"][reason])))
        for k in ranked[reason][1:] if reason in EXTREMES else ():   # the most of the window: one run
            del cands[k]["reasons"][reason]
        ranked[reason] = ranked[reason][:1] if reason in EXTREMES else ranked[reason]
    by, queues, slots = {}, {r: list(ks) for r, ks in ranked.items()}, n - random_slots(n)
    while len(by) < slots and any(queues.values()):
        for reason in REASONS:
            queue = queues[reason]
            while queue and queue[0] in by:
                queue.pop(0)
            if queue and len(by) < slots:
                by[queue.pop(0)] = reason
    for k in [k for k in keys if k not in by][:n - len(by)]:
        by[k] = "random"
    read = [[*k, cands[k]["open"], cands[k]["reasons"], k in found] for k in sorted(cands)]   # what picked them
    inputs = hashlib.sha256(json.dumps(read, sort_keys=True).encode()).hexdigest()[:12]

    def shown(k):
        m = cands[k]
        return {"tenant": k[0], "run_id": k[1], "agent": m["agent"], "open": m["open"],
                **({"picked_by": by[k]} if k in by else {}), "reasons": m["reasons"]}
    return {"n": n, "seed": seed, "inputs": inputs, "candidates": len(cands),
            "by_reason": sum(r != "random" for r in by.values()), "at_random": sum(r == "random" for r in by.values()),
            "picked": [shown(k) for k in by],
            "not_picked": [shown(k) for k in dict.fromkeys(k for r in REASONS for k in ranked[r] if k not in by)],
            "findings_runs": sum(bool(m["analyzes"]) for m in measured), "analysed": sum(k in found for k in keys),
            "observed": sum(bool(cands[k]["reasons"].get("egress", {}).get("seen")) for k in keys), "usage": usage}


def _few(names, most=3):
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _s(n, word):
    return f"{n:,} {word}{'s' * (n != 1)}"


def why(reason, v):
    """Reason `reason` of a run, as the page says it."""
    if reason == "egress":
        asked = f"{_s(v['asked'], 'call')} labelled egress ran"
        if not v["seen"]:
            return f"{asked} (asked: no observer or sensor reported a host for it)"
        return (f"data seen leaving the machine: {_few(v['seen'])}" +
                (f", {v['bytes_out']:,} bytes out" if v["bytes_out"] else "") +
                f" (reported by {' and '.join(v['by'])})" + (f"; and {asked}" if v["asked"] else ""))
    if reason == "agent_approver":
        answers = {"approved": v["approved"], "rejected": v["answered"] - v["approved"]}
        return (f"an agent approver, {_few(v['approvers'])}, gave the first answer to "
                f"{_s(v['answered'], 'held call')}: " + ", ".join(f"{k} {c:,}" for k, c in answers.items() if c))
    if reason == "gaps":
        return (f"{_s(v['count'], 'gap')} (signed records that something may be missing): " +
                ", ".join(f"{k} {c:,}" for k, c in v["kinds"].items()))
    if reason == "findings":
        severity = ", ".join(f"{v[k]:,} {k}" for k in ("high", "medium", "low") if v[k])
        return (f"{_s(v['high'] + v['medium'] + v['low'], 'signed finding')} (tracekit analyze --v2): {severity} "
                f"({_few(v['rules'], 5)})")
    if reason == "files":
        return f"the most file changes in the window: {v['changes']:,} (the hook's report)"
    if reason == "longest":
        return "the longest in the window: its calls spanned " + (_dur(v["seconds"]) if v["seconds"] >= 1 else
                                                                   "under 1 s")
    tokens = ("at least " if v["at_least"] else "") + _s(v["tokens"], "token")
    unpriced = f", {v['unpriced']:,} of them unpriced" if v["unpriced"] else ""
    if v["cost"] is not None:
        return f"the most expensive in the window: {v['currency']} {report._money(v['cost'])} ({tokens}{unpriced})"
    return f"the most tokens in the window: {tokens}" + (" (not priced in --prices)" if v["currency"] else
                                                         " (no --prices: tokens, not cost)")


def text(rep, config=None, data_dir=None, log_vkey=None, prices=None):
    """The sample page: `rep` is report.build's with "sample" (pick's). `config`, `data_dir`, `log_vkey`, `prices`: as
    the report was given them, for the commands it prints."""
    s, w = rep["sample"], rep["window"]
    flags = report.store_flags(config, data_dir) + (f" --log-vkey {shlex.quote(log_vkey)}" if log_vkey else "")
    tenant = f" --tenant {shlex.quote(rep['tenant'])}" if rep["tenant"] else ""
    out = [f"Runs worth reviewing: {report._when(w['since'])} to {report._when(w['until'])}",
           f"Source: {rep['source']}" + (f" (tenant {rep['tenant']})" if rep["tenant"] else ""), ""]
    if not s["candidates"]:
        out.append("No run that verifies can be picked in this window.")
    else:
        out += [f"Picked {len(s['picked'])} of {_s(s['candidates'], 'candidate')} (the runs that verify, findings "
                f"runs apart): {s['by_reason']:,} for a reason, {s['at_random']:,} at random (seed {s['seed']}, "
                f"inputs {s['inputs']})", ""]
    for i, x in enumerate(s["picked"], 1):
        rest = [r for r in REASONS if r in x["reasons"] and r != x["picked_by"]]
        out += [f"{i}. {x['agent'] or '?'}  run {x['run_id']}" + (" (open)" if x["open"] else ""),
                "   " + ("at random" if x["picked_by"] == "random" else why(x["picked_by"],
                                                                         x["reasons"][x["picked_by"]])),
                *(["   also: " + "; ".join(why(r, x["reasons"][r]) for r in rest)] if rest else []),
                f"   open: tracekit postmortem {x['run_id']}{flags}{tenant}"]
    if s["not_picked"]:
        out += ["", "Not picked, with a reason:"]
        out += [f"  {x['agent'] or '?'}  run {x['run_id']}: " + "; ".join(why(r, x["reasons"][r]) for r in REASONS
                                                                         if r in x["reasons"])
                for x in s["not_picked"][:SHOWN]]
        if len(s["not_picked"]) > SHOWN:
            out.append(f"  and {len(s['not_picked']) - SHOWN:,} more (--json lists them)")
    out += ["", "What this can't show:",
            f"  findings: {s['analysed']:,} of {s['candidates']:,} analysed (tracekit analyze --v2 signed them); "
            f"{s['candidates'] - s['analysed']:,} unanalysed, not clean" +
            (f"; findings runs ({s['findings_runs']:,}) aren't candidates: theirs count for the run each analyzes"
             if s["findings_runs"] else ""),
            f"  data seen leaving the machine: only where an egress observer or sensor reported a host "
            f"({s['observed']:,} of {s['candidates']:,}); elsewhere only calls labelled egress, asked and not seen",
            f"  tokens: only where a model turn carried usage ({s['usage']:,} of {s['candidates']:,})" +
            ("" if prices else "; no cost without --prices"),
            "  longest: first call to last call, not FLEET's first record to last"]
    out += ["", *report._integrity_lines(rep), "",
            f"Same pick: tracekit report{flags}{tenant} --since {w['since']} --until {w['until']}" +
            (f" --prices {shlex.quote(prices)}" if prices else "") + f" --sample {s['n']} --seed {s['seed']}",
            f"  (while inputs are still {s['inputs']}: a run a checkpoint newly covers, or findings signed since, "
            "change them)"]
    return "\n".join(report._escaped(line) for line in out)
