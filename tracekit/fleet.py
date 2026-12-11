"""The viewer's FLEET page: what a store's agents did over 24 hours, 7 days or 30 days, against the range before it
(docs/viewer.md#fleet, experimental). `tracekit view` answers /api/fleet from here.

Every number comes from the signed records of runs the viewer verified, up to the checkpoint that covers them. A run
that fails, is not covered by a checkpoint yet or is checked again after a store change is never counted: the answer
lists it. `summarize` keeps what one verified run adds, once, as the viewer verifies it (StoreFeed._verify); `build`
adds the summaries up for a range.

How a call is counted. A call is a policy.decision record, with the agent's retry of a held call (the one that ran
under that call's approval) counted as the held call (why.import_v2._calls). It is in one of the three chart classes
by the first that holds: errored (its tool.result says ok false), denied (decided deny), held (decided ask), else ok.
The Held, Denied and Errors tiles and every table count each call in each of them it belongs to, so a call held and
then errored is in Held and in Errors, and in the per-day chart's errors alone. A call is placed in a day by its
policy.decision's time.

Latency is the signer's own: the time of a call's tool.result record less the time of its policy.decision record, both
stamped by the signer when it recorded them, never the tool.result's duration_ms, which the agent reports. A call that
was held, denied or has no result is not in the latency numbers: a hold's wait is a person's.

Tokens come from model.exchange responses' usage, each model turn once (as the live view counts it). Dollars only from
a price table the person passes (`tracekit view --prices FILE`, as `tracekit cost` takes it): Tracekit ships no prices
here, and a model the table doesn't name has none, never a guess. The month total uses only the verified runs this
viewer holds; its projection carries the days so far forward at the same rate, and is never an invoice.
"""
import collections
import datetime
import functools
import json
import math
import threading
import time

from .why.core import ts_seconds
from .why.import_v2 import _calls, _call_id, held_calls

HELD, DENIED, ERROR = 1, 2, 4   # a call's flags
RUNS_MAX = 500   # run ids one link carries: a link past it names its first RUNS_MAX
ISSUES_MAX = 30
TOOLS_MAX = 25
RANGES = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
SEVERITY = {"critical": "high", "high": "high", "medium": "med"}
MATCH_S = 300   # a signed model turn and one the other source signed with the same token counts this close are one
PROJECT_AFTER_S = 86400   # less than one day of a month is noise, not a useful projection
# a run's usual range: the agent's last USUAL_RUNS final runs; under USUAL_LEAST no range, under USUAL_WIDE the 10th and
# 90th percentiles by nearest rank are the smallest and largest run, so the range is what those runs spanned and a run
# past it is not marked (a new run falls outside n runs' extremes 2 times in n + 1)
USUAL_RUNS, USUAL_LEAST, USUAL_WIDE = 20, 5, 10
MEASURES = ("calls", "held", "denied", "errors", "files", "tokens", "duration")


def _turns(records):
    """A run's model turns as (t, model, input, output, cache read, cache write), each counted once: a response signed
    twice, or by the LLM gateway and the transcript tailer under ids of their own (joined by its exchange id, a tool_use
    id, or the same counts within MATCH_S), is one turn, with the gateway's counts. Records come in time order, so each
    pool of turns waiting for the other source's record drops those older than MATCH_S as it is read."""
    turns, seen, pool = [], {}, collections.defaultdict(collections.deque)   # pool: (counts, gw) -> turns not joined yet
    for r in records:
        e, d = r["event"], r["event"].get("data") or {}
        u = d.get("usage")
        if e["type"] != "model.exchange" or d.get("phase") != "response" or not isinstance(u, dict):
            continue
        t, gw = ts_seconds(e["ts"]), e.get("source") == "gateway"
        counts = tuple(u.get(k) or 0 for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens"))
        keys = [k for k in ["x" + str(d["exchange_id"]) if d.get("exchange_id") is not None else None,
                            *("t" + str(x["id"]) for x in d.get("tool_uses") or ())] if k]
        turn = next((seen[k] for k in keys if k in seen), None)
        if turn is not None:
            turn["joined"] = turn["joined"] or turn["gw"] != gw   # the other source's record: this turn is taken
        else:
            other = pool[counts, not gw]
            while other and (other[0]["joined"] or t - other[0]["t"] > MATCH_S):
                other.popleft()
            if other:
                turn = other.popleft()
                turn["joined"] = True
        if turn is None:
            turn = {"t": t, "model": d.get("model") or "?", "n": counts, "gw": gw, "joined": False}
            turns.append(turn)
            pool[counts, gw].append(turn)
        elif gw and not turn["gw"]:
            turn.update(t=t, model=d.get("model") or turn["model"], n=counts, gw=True)
        for k in keys:
            seen[k] = turn
    return [(x["t"], x["model"], *x["n"]) for x in turns]


def _why(rules, section):
    """The rules a deny (`section` "deny") or a hold ("ask") is filed under: those of that section of the policy it was
    decided under. A flag or a note on the same call is no reason for it. Rules with no section (an engine check such as
    TK-SHELL-PARSE, or a policy the viewer doesn't have) stand for it only when no rule of its section does; with no
    rule at all it is filed as "no rule"."""
    mine = [r for r in rules if r.get("section") == section] or [r for r in rules if r.get("section") is None]
    return mine or [{"id": "no rule", "reason": ""}]


def summarize(records, rules):
    """What one verified run adds to the page, from its `records` (as the viewer verified them): its agent, when it
    began and was last written, whether it is final, its calls (time, tool, flags, signer-observed milliseconds or
    None), the held and denied calls by rule (`marks`), its model turns, the holds an AI approver and a person both
    answered (`pairs`), its file changes the hook reported (`files`, None with no workspace.effect) and, for a findings
    run, its signed findings (about `analyzes`). `rules(decision data)`: its
    rules as [{"id", "reason", "section"}] (view.Translator.verdicts)."""
    evs = [r["event"] for r in records]
    out = {"count": len(records), "agent": None, "analyzes": None, "replay_of": None, "final": False, "first": ts_seconds(evs[0]["ts"]),
           "last": ts_seconds(evs[-1]["ts"]), "calls": [], "marks": [], "tokens": _turns(records), "pairs": [],
           "findings": [], "files": None}
    verdicts = {}   # approval id -> {"agent": verdict, "person": verdict, "t": when}
    for e in evs:
        t, d = e["type"], e.get("data") or {}
        if t == "run.registered":
            name = (d.get("agent") or {}).get("name")
            out["agent"], out["analyzes"] = name if isinstance(name, str) else None, d.get("analyzes")
            out["replay_of"] = d.get("replay_of")
        elif t == "run.final":
            out["final"] = True
        elif t == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            # each change a look lists, then those it found past them (`more`, never one it lists): file changes, not
            # distinct files, as the paths are commitments under a salt of each record's own
            more = d["more"] if type(d.get("more")) is int and d["more"] > 0 else 0
            out["files"] = (out["files"] or 0) + more + sum(
                isinstance(c, dict) and c.get("op") in ("created", "modified", "deleted") for c in d["changes"])
        elif t in ("approval", "approval.suggested") and d.get("decision") in ("approve", "reject"):
            who = "agent" if d.get("approver_kind") == "agent" else "person"
            if t == "approval" or who == "agent":
                v = verdicts.setdefault(d.get("approval_id"), {})
                v.setdefault(who, d["decision"])
                v["t"] = ts_seconds(e["ts"])
        elif t == "review" and (d.get("verdict") or {}).get("kind") == "finding":
            v = d["verdict"]
            out["findings"].append((ts_seconds(e["ts"]), v.get("rule"), SEVERITY.get(v.get("severity"), "low"),
                                    v.get("title") or ""))
    owners = held_calls(records)[1]   # approval id -> the run_seq of the decision it was asked for
    decided = {e["run_seq"]: e["data"] for e in evs if e["type"] == "policy.decision"}
    for aid, v in verdicts.items():
        if "agent" in v and "person" in v:   # filed under the ask rules of the held call, not the flags on it
            ids = [r["id"] for r in _why(rules(decided[owners[aid]]), "ask")] if owners.get(aid) in decided else ["no rule"]
            out["pairs"].append((v["t"], ids, v["agent"] == v["person"]))
    calls = _calls(records)
    ran_by = {(c.get("approval") or {}).get("ran_by"): c for c in calls.values()}
    result = {}   # a held call's -> the result of the retry that ran under its approval
    for c in calls.values():
        if (c.get("approval") or {}).get("retry_of") and (held := ran_by.get(_call_id(c["decision"]))):
            result[held["seq"]] = c.get("result")
    for c in calls.values():
        if (c.get("approval") or {}).get("retry_of"):
            continue   # the held call's retry: that call
        e = c["decision"]["event"]
        d, res = e["data"], c.get("result") or result.get(c["seq"])
        t, flags = ts_seconds(e["ts"]), (d["decision"] == "ask") * HELD | (d["decision"] == "deny") * DENIED
        flags |= ERROR * (bool(res) and res["event"]["data"].get("ok") is False)
        ms = None
        if res and not flags & (HELD | DENIED):
            ms = max(0, round((ts_seconds(res["event"]["ts"]) - t) * 1000))
        out["calls"].append((t, d.get("tool") or "?", flags, ms))
        for kind, section in (("held" * bool(flags & HELD), "ask"), ("denied" * bool(flags & DENIED), "deny")):
            for rule in kind and _why(rules(d), section):
                out["marks"].append((t, kind, rule["id"], rule.get("reason") or "", d.get("tool") or "?"))
    return out


def findings(alerts, records):
    """A run's findings from the viewer's analysis of it (StoreFeed._findings' alerts), as summarize keeps signed ones:
    (time, rule, severity, title), placed at the first record each cites, else the run's last."""
    when = {r["event"]["run_seq"]: ts_seconds(r["event"]["ts"]) for r in records}
    out = []
    for a in alerts:
        v, cites = ((a.get("v2") or {}).get("finding")), (a.get("v2") or {}).get("cites") or ()
        if v:
            out.append((when.get(cites[0]["run_seq"] if cites else None, when[max(when)]), v["rule"],
                        SEVERITY.get(v["severity"], "low"), v.get("title") or ""))
    return out


@functools.lru_cache(maxsize=1)
def _zones():
    import zoneinfo
    return zoneinfo.available_timezones()


def _tz(name):
    """(the zone, its name): `name` only if it is one this machine has under that exact name, else UTC."""
    if name in _zones():
        import zoneinfo
        return zoneinfo.ZoneInfo(name), name
    return datetime.timezone.utc, "UTC"   # lean: UTC too when this machine has no tz data


def window(now, span, tz):
    """(start, previous start, bucket starts) of the range `span` ending at `now`: the last 24 hours (24h, in clock hours,
    the first and last partial), or the last N local days, today so far (7d and 30d). The previous range is as long as
    this one is so far, directly before it, so a trend compares like with like."""
    if span == "24h":
        since = now - 86400
        return since, since - 86400, [(int(since // 3600) + i) * 3600 for i in range(25)]
    n = RANGES[span] // 86400
    today = datetime.datetime.fromtimestamp(now, tz).date()
    day = lambda i: datetime.datetime.combine(today - datetime.timedelta(days=n - 1 - i), datetime.time(), tz).timestamp()   # noqa: E731
    return day(0), day(0) - (now - day(0)), [day(i) for i in range(n)]


def _pct(sorted_ms, p):
    return sorted_ms[math.ceil(p * len(sorted_ms)) - 1] if sorted_ms else None


def _usd(prices, model, n):
    """The cost of one turn's counts `n`, None when there is no price table or it has no price for `model`."""
    return prices and prices.cost(model, dict(zip(("input_tokens", "output_tokens", "cache_read_tokens",
                                                   "cache_write_tokens"), n)))


def _status(first, times, since, prev):
    """An issue's status: new when first seen in the range, ongoing when seen in the range before it, else (seen
    before that, absent in it, and now again) regressed."""
    if first >= since:
        return "new"
    return "ongoing" if any(prev <= t < since for t in times) else "regressed"


def build(runs, now, span, tz_name, prices=None):
    """The page's data over range `span` (RANGES) ending at `now` for `runs`, {(tenant, run_id): summary} of the runs
    that verified; days in the IANA time zone `tz_name` (UTC when this machine does not know it); `prices`: a
    usage.Prices or None. A link is {"n": runs, "runs": [index into "names"]} of the runs a number counts."""
    import bisect

    from .findings_v2 import TITLES
    tz, tz_name = _tz(tz_name)
    since, prev, starts = window(now, span, tz)
    until = now
    today = datetime.datetime.fromtimestamp(now, tz).date()
    m0_date = today.replace(day=1)
    m1_date = (m0_date.replace(day=28) + datetime.timedelta(days=4)).replace(day=1)
    m0 = datetime.datetime.combine(m0_date, datetime.time(), tz).timestamp()
    m1 = datetime.datetime.combine(m1_date, datetime.time(), tz).timestamp()
    bisect_right, n_buckets = bisect.bisect_right, len(starts)
    mine = {k: s for k, s in runs.items() if not s["analyzes"] and not s["replay_of"]}   # no agent's runs: analysis and replay
    last_of = {k: -s["last"] for k, s in runs.items()}
    sets, names, at = collections.defaultdict(set), [], {}   # (what, *scope) -> the runs it counts; the runs linked

    def link(*key):
        got = sets.get(key)
        if not got:
            return None
        keys = sorted(got, key=last_of.__getitem__)[:RUNS_MAX]
        for k in keys:
            if k not in at:
                at[k] = len(names)
                names.append({"id": k[1], "tenant": k[0]})
        return {"n": len(got), "runs": [at[k] for k in keys]}

    # fixed-slot counters [calls, held, denied, errors] avoid per-call Counter churn on large stores
    buckets = [[0, 0, 0, 0, 0, 0, 0, 0] for _ in starts]   # calls, held, denied, errors, ok, err, den, hld
    agents = {}   # agent -> [calls, held, denied, errors, runs, last, tokens]
    tools = {}   # tool -> [calls, held, denied, errors]
    total, before, latency = [0, 0, 0, 0], [0, 0, 0, 0], collections.defaultdict(list)
    # token counts: by model, agent and bucket in this range, by model and agent before it, and this calendar month
    by_model, by_agent, by_day, before_model, before_agent, by_month = \
        (collections.defaultdict(lambda: [0, 0, 0, 0]) for _ in range(6))
    turns = collections.Counter()
    for k, s in runs.items():
        if s["replay_of"] and s["first"] < until and s["last"] >= since:
            sets["replays",].add(k)
    for k, s in mine.items():
        a = s["agent"] or "?"
        ag = agents.get(a)
        if ag is None:
            ag = agents[a] = [0, 0, 0, 0, 0, 0, 0]
        if s["first"] < until and s["last"] >= since:
            ag[4] += 1
            last_t = s["last"] if s["last"] < until else until
            if last_t > ag[5]:
                ag[5] = last_t
            sets["runs",].add(k)
            sets["runs", a].add(k)
            if not s["final"]:
                sets["open",].add(k)
        # aggregate this run's calls into local counts and per-tool/day bitmasks so each set gets `k` once per run
        r_calls = r_held = r_denied = r_errors = r_mask = 0
        run_tools, run_days = {}, {}
        b_idx, b_lo, b_hi, b, b_mask = -1, 1.0, 0.0, None, 0
        last_tool, tc, t_mask = None, None, 0
        for t, tool, flags, ms in s["calls"]:
            if since <= t < until:
                if not (b_lo <= t < b_hi):
                    if b_idx >= 0:
                        run_days[b_idx] = run_days.get(b_idx, 0) | b_mask
                    b_idx = bisect_right(starts, t) - 1
                    b_lo = starts[b_idx]
                    b_hi = starts[b_idx + 1] if b_idx + 1 < n_buckets else until
                    b = buckets[b_idx]
                    b_mask = 0
                if tool != last_tool:
                    if last_tool is not None:
                        run_tools[last_tool] = run_tools.get(last_tool, 0) | t_mask
                    last_tool = tool
                    tc = tools.get(tool)
                    if tc is None:
                        tc = tools[tool] = [0, 0, 0, 0]
                    t_mask = 0
                r_calls += 1
                b[0] += 1
                tc[0] += 1
                if flags:
                    r_mask |= flags
                    b_mask |= flags
                    t_mask |= flags
                    h = 1 if flags & HELD else 0
                    dn = 1 if flags & DENIED else 0
                    er = 1 if flags & ERROR else 0
                    r_held += h
                    r_denied += dn
                    r_errors += er
                    b[1] += h
                    b[2] += dn
                    b[3] += er
                    b[5 if er else 6 if dn else 7] += 1
                    tc[1] += h
                    tc[2] += dn
                    tc[3] += er
                else:
                    b[4] += 1
                if ms is not None:
                    latency[tool].append(ms)
            elif prev <= t < since:
                before[0] += 1
                if flags:
                    if flags & HELD:
                        before[1] += 1
                    if flags & DENIED:
                        before[2] += 1
                    if flags & ERROR:
                        before[3] += 1
        if b_idx >= 0:
            run_days[b_idx] = run_days.get(b_idx, 0) | b_mask
        if last_tool is not None:
            run_tools[last_tool] = run_tools.get(last_tool, 0) | t_mask
        if r_calls:
            total[0] += r_calls
            total[1] += r_held
            total[2] += r_denied
            total[3] += r_errors
            ag[0] += r_calls
            ag[1] += r_held
            ag[2] += r_denied
            ag[3] += r_errors
            sets["calls",].add(k)
            sets["calls", "agent", a].add(k)
            if r_mask:
                if r_mask & HELD:
                    sets["held",].add(k)
                    sets["held", "agent", a].add(k)
                if r_mask & DENIED:
                    sets["denied",].add(k)
                    sets["denied", "agent", a].add(k)
                if r_mask & ERROR:
                    sets["errors",].add(k)
                    sets["errors", "agent", a].add(k)
            for tool, m in run_tools.items():
                sets["calls", "tool", tool].add(k)
                if m:
                    if m & HELD:
                        sets["held", "tool", tool].add(k)
                    if m & DENIED:
                        sets["denied", "tool", tool].add(k)
                    if m & ERROR:
                        sets["errors", "tool", tool].add(k)
            for i, m in run_days.items():
                sets["calls", "day", i].add(k)
                if m:
                    if m & HELD:
                        sets["held", "day", i].add(k)
                    if m & DENIED:
                        sets["denied", "day", i].add(k)
                    if m & ERROR:
                        sets["errors", "day", i].add(k)
        in_month = False
        r_turns = 0
        r_tok = 0
        run_models = set()
        for t, model, n0, n1, n2, n3 in s["tokens"]:
            if m0 <= t < until:
                acc = by_month[model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
                in_month = True
            if prev <= t < since:
                acc = before_model[model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
                acc = before_agent[a, model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
            elif since <= t < until:
                acc = by_model[model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
                acc = by_agent[a, model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
                if not (b_lo <= t < b_hi):
                    b_idx = bisect_right(starts, t) - 1
                    b_lo = starts[b_idx]
                    b_hi = starts[b_idx + 1] if b_idx + 1 < n_buckets else until
                acc = by_day[b_idx, model]
                acc[0] += n0; acc[1] += n1; acc[2] += n2; acc[3] += n3
                r_turns += 1
                r_tok += n0 + n1 + n2 + n3
                run_models.add(model)
        if in_month:
            sets["month",].add(k)
        if r_turns:
            turns["all"] += r_turns
            turns[a] += r_turns
            ag[6] += r_tok
            sets["model", "all"].add(k)
            sets["agent", a, "tokens"].add(k)
            for model in run_models:
                sets["model", model].add(k)
    # issues: a finding, or a held or denied call, grouped across runs by its rule; a findings run's findings are about
    # the run it analyzes, which must be counted
    seen, reasons = collections.defaultdict(list), {}
    for k, s in runs.items():
        about = (k[0], s["analyzes"]) if s["analyzes"] else k
        if about not in mine:
            continue
        for t, kind, rule, reason, tool in s["marks"]:
            seen[kind, rule].append((t, about, mine[about]["agent"] or "?", reason, "high" if kind == "denied" else "med"))
            reasons[rule] = reasons.get(rule) or reason
        for t, rule, sev, title in s["findings"]:
            seen["finding", rule].append((t, about, mine[about]["agent"] or "?", title or TITLES.get(rule, rule), sev))
    issues, rank = [], {"high": 0, "med": 1, "low": 2}
    for (kind, rule), xs in seen.items():
        here = [x for x in xs if since <= x[0] < until]
        if not here:
            continue
        for x in here:
            sets["issue", kind, rule].add(x[1])
        title = max(here)[3] or rule
        issues.append({"kind": kind, "rule": rule, "severity": min((x[4] for x in here), key=rank.get),
                       "title": title if kind == "finding" else f"{kind.capitalize()}: {title}",
                       "status": _status(min(x[0] for x in xs), [x[0] for x in xs], since, prev),
                       "n": len(here), "agents": sorted({x[2] for x in here})[:3], "runs": link("issue", kind, rule)})
    for x in issues:
        x["examples"] = x["runs"]["runs"][:3]
    issues.sort(key=lambda x: (rank[x["severity"]], -x["runs"]["n"], x["rule"]))
    pairs, agree, both = collections.defaultdict(lambda: [0, 0]), 0, 0
    for k, s in mine.items():
        for t, rules, same in s["pairs"]:
            if since <= t < until:
                both += 1
                agree += same
                sets["pairs",].add(k)
                if not same:
                    sets["disagree",].add(k)
                for r in rules:
                    pairs[r][0] += 1
                    pairs[r][1] += same
    usd = lambda model, n: _usd(prices, model, n)   # noqa: E731

    def priced(table):
        """(dollars of `table` ({model or (key, model): counts}) by its first key part, tokens of models with no price)."""
        out, unpriced = collections.Counter(), collections.Counter()
        for key, n in table.items():
            model, group = (key[-1], key[0]) if isinstance(key, tuple) else (key, None)
            c = usd(model, n)
            if c is None:
                unpriced[group] += sum(n)
            else:
                out[group] += c
        return out, unpriced
    cost, unpriced = priced(by_model)
    by_cost, by_unpriced = priced(by_agent)
    day_cost, _ = priced(by_day)
    prev_cost, _ = priced(before_model)
    before_cost, _ = priced(before_agent)
    month_cost, month_unpriced = priced(by_month)
    month_elapsed = until - m0
    rate = lambda m: prices and prices.rate(m)   # noqa: E731
    out = {
        "range": {"span": span, "since": since, "until": until, "previous": prev, "tz": tz_name, "starts": starts,
                  "bucket": "hour" if span == "24h" else "day"},
        "totals": {"calls": total[0], "held": total[1], "denied": total[2], "errors": total[3]},
        "previous": {"calls": before[0], "held": before[1], "denied": before[2], "errors": before[3]},
        "buckets": [{"calls": b[0], "held": b[1], "denied": b[2], "errors": b[3],
                     "ok": b[4], "err": b[5], "den": b[6], "hld": b[7],
                     "cost": day_cost[i] if prices else None, "runs": link("calls", "day", i)}
                    for i, b in enumerate(buckets)],
        "links": {k: link(k) for k in ("calls", "held", "denied", "errors", "runs")},
        "agents": sorted(({"agent": a, "runs": link("runs", a), "last": c[5], "turns": turns[a],
                           "cost": by_cost[a] if prices and a in by_cost else None, "unpriced": by_unpriced[a],
                           "previous_cost": before_cost[a] if prices and a in before_cost else None,
                           "previous_tokens": sum(sum(n) for (agent, _), n in before_agent.items() if agent == a),
                           "calls": c[0], "held": c[1], "denied": c[2], "errors": c[3], "tokens": c[6],
                           "links": {k: link(k, "agent", a) for k in ("calls", "held", "denied", "errors")}}
                          for a, c in agents.items() if a is not None and (c[4] or c[0])),
                         key=lambda x: (-x["calls"], x["agent"])),
        "tools": [], "models": [], "issues": issues[:ISSUES_MAX], "issues_total": len(issues),
        "approver": {"both": both, "agree": agree, "holds": total[1],
                     "rules": [{"rule": r, "reason": reasons.get(r, ""), "n": n, "agree": g}
                               for r, (n, g) in sorted(pairs.items(), key=lambda x: (-x[1][0], x[0]))[:8]],
                     "disagree": link("disagree")},
        "tokens": {"turns": turns["all"], "total": sum(sum(n) for n in by_model.values()),
                   "cost": cost[None] if prices else None, "previous_cost": prev_cost[None] if prices else None,
                   "unpriced": unpriced[None], "link": link("model", "all")},
        "month": {"since": m0, "until": m1, "elapsed": month_elapsed,
                  "tokens": sum(sum(n) for n in by_month.values()),
                  "cost": month_cost[None] if prices and None in month_cost else None,
                  "unpriced": month_unpriced[None],
                  "projection": month_cost[None] * (m1 - m0) / month_elapsed
                  if prices and None in month_cost and month_elapsed >= PROJECT_AFTER_S else None,
                  "link": link("month")},
        "names": names}   # filled as the links below are made
    for tool, c in sorted(tools.items(), key=lambda x: (-x[1][0], x[0])):
        ms = sorted(latency.get(tool, ()))
        out["tools"].append({"tool": tool, "calls": c[0], "held": c[1], "denied": c[2], "errors": c[3],
                             "p50": _pct(ms, .5), "p99": _pct(ms, .99), "timed": len(ms),
                             "links": {k: link(k, "tool", tool) for k in ("calls", "held", "denied", "errors")}})
    for model, n in sorted(by_model.items(), key=lambda x: -sum(x[1])):
        out["models"].append({"model": model, "tokens": n, "cost": usd(model, n), "priced": rate(model) is not None,
                              "runs": link("model", model)})
    out["tools_total"] = len(out["tools"])
    out["tools"] = out["tools"][:TOOLS_MAX]
    out["timed"] = sum(len(v) for v in latency.values())
    out["findings"] = sum(len([x for x in v if since <= x[0] < until]) for k, v in seen.items() if k[0] == "finding")
    inrange = [s for s in mine.values() if s["first"] < until and s["last"] >= since]
    out.update(runs=len(inrange), records=sum(s["count"] for s in inrange), open=link("open"), replays=link("replays"))
    return out


def _measures(s):
    """The numbers of a run's summary `usual` compares: calls in each class as build counts them, file changes (None
    where no look was recorded), tokens (None where no model turn was recorded) and seconds from its first record to its
    last."""
    flags = [c[2] for c in s["calls"]]
    return {"calls": len(flags), "held": sum(bool(f & HELD) for f in flags), "denied": sum(bool(f & DENIED) for f in flags),
            "errors": sum(bool(f & ERROR) for f in flags), "files": s["files"],
            "tokens": sum(sum(n) for _, _, *n in s["tokens"]) if s["tokens"] else None,
            "duration": round(s["last"] - s["first"])}


def usual(runs, key):
    """Where run `key` sits against its agent's usual range, from `runs` ({(tenant, run_id): summary} of the runs that
    verified, as build takes them); None when `key` is not one of them or is no agent's run (analysis or replay). The
    baseline is the last USUAL_RUNS final runs of its tenant registered under its agent name that began before it. Each
    measure gets the baseline's median and 10th to 90th percentile by nearest rank, and `outside` "above" or "below"
    when the run is past them and USUAL_WIDE or more runs have the measure; with fewer than USUAL_LEAST, none. It only
    informs."""
    s = runs.get(key)
    if s is None or s["analyzes"] or s["replay_of"]:
        return None
    base = sorted((k for k, x in runs.items() if k[0] == key[0] and k != key and x["agent"] == s["agent"] and x["final"]
                   and not x["analyzes"] and not x["replay_of"] and x["first"] < s["first"]),
                  key=lambda k: -runs[k]["first"])[:USUAL_RUNS]
    mine, theirs = _measures(s), [_measures(runs[k]) for k in base]
    out = {"agent": s["agent"], "final": s["final"], "runs": [k[1] for k in base], "least": USUAL_LEAST,
           "wide": USUAL_WIDE, "measures": []}
    for m in MEASURES:
        xs, v = sorted(x[m] for x in theirs if x[m] is not None), mine[m]
        row = {"measure": m, "value": v, "n": len(xs), "median": None, "low": None, "high": None, "outside": None}
        if len(xs) >= USUAL_LEAST:
            row.update(median=_pct(xs, .5), low=_pct(xs, .1), high=_pct(xs, .9))
            if v is not None and len(xs) >= USUAL_WIDE:
                row["outside"] = "above" if v > row["high"] else "below" if v < row["low"] else None
        out["measures"].append(row)
    return out


class Page:
    """/api/fleet's answer: build() over the runs `feed` (a view.StoreFeed) has verified, with what it left out. Reused
    while `feed.fleet_version` does not change, for up to `ttl` seconds for each range and time zone asked for, one
    request at a time."""

    def __init__(self, feed, prices=None, source=None, ttl=60):
        self.feed, self.prices, self.source, self.ttl = feed, prices, source, ttl
        self.lock, self.kept = threading.Lock(), {}

    def __call__(self, span="7d", tz="UTC"):
        span, tz = span if span in RANGES else "7d", _tz(tz)[1]
        with self.lock:
            now = time.monotonic()
            version = getattr(self.feed, "fleet_version", None)
            self.kept = {k: v for k, v in self.kept.items() if now - v[0] < self.ttl and v[1] == version}
            hit = self.kept.get((span, tz)) if self.ttl > 0 else None
            if hit is not None:
                return hit[2]
            runs, rest = self.feed.fleet_state()
            out = build(runs, time.time(), span, tz, self.prices)
            out["not_counted"] = rest
            out["seal"] = {"chain": rest.pop("chain"), "runs": out["runs"], "records": out["records"]}
            out["prices"] = self.prices and {"source": self.source, "currency": self.prices.currency,
                                             "models": len(self.prices.models)}
            body = json.dumps(out, ensure_ascii=False)
            if self.ttl > 0:
                self.kept[span, tz] = now, version, body
            return body

    def usual(self, tenant, run_id):
        """/api/usual's answer: usual() of a run over the runs `feed` has verified, with the runs of its tenant FLEET
        leaves out and how many of the store's runs it has not checked yet; None when the run is not one FLEET counts."""
        runs, rest = self.feed.fleet_state()
        out = usual(runs, (tenant, run_id))
        if out is None:
            return None
        out["not_counted"] = {k: [x for x in rest[k] if x["tenant"] == tenant] for k in ("failed", "pending", "unread")}
        out["unchecked"] = rest["unchecked"]   # runs the viewer has not checked yet: the baseline may grow
        return json.dumps(out, ensure_ascii=False)
