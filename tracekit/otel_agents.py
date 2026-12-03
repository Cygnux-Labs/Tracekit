"""The agent tree of an imported OpenTelemetry trace, read from the records of its run (docs/otel.md).

The signer records an OTLP trace in one run and never places a span by the agent above it: an exporter sends a span when
it ends, so an agent's calls arrive before the agent span and any placement made at write time depends on arrival order.
It records what each span says about its parent instead, and this module builds the tree when the records are read:

- a call's `tool.call` or `model.exchange` record carries `ext: {"otel": {"parent": <parent span id>}}`;
- an agent span is an `ext` record `{name: otel, kind: agent, agent, agent_id?, operation, parent_span_id}`;
- a span of no kind the signer records, which a recorded span hangs under, is an `ext` record
  `{name: otel, kind: link, parent_span_id}`, so the walk goes through it;
- each of them names its span in the record's `span_id`.

Everything here is what the application reported (T3 import), not a finding.
"""
import json

EXT = "otel"
MAX_DEPTH = 32    # nesting of agents the tree keeps: an agent nested deeper is shown at this depth
MAX_SHOWN = 100   # agents `summary` lists


def span_id_ok(v):
    return isinstance(v, str) and len(v) == 16 and all(c in "0123456789abcdef" for c in v)


def info(e):
    """(kind, what the record says) of an imported record `e`, an event dict: ("call", {parent}) for a tool.call or
    model.exchange, ("agent", data) or ("link", data) for an `otel` ext record; None for any other record."""
    t, d = e.get("type"), e.get("data")
    if not isinstance(d, dict):
        return None
    if t == "ext":
        if d.get("name") == EXT and d.get("kind") in ("agent", "link"):
            return d["kind"], d
        return None
    if t in ("tool.call", "model.exchange"):
        x = e.get("ext")
        x = x.get(EXT) if isinstance(x, dict) else None
        return "call", {"parent_span_id": x.get("parent") if isinstance(x, dict) else None}
    return None


def fingerprint(e):
    """What an imported record `e` says its span is, as a list (a JSON array in the run's state) of the record's type (an
    agent or a link is "ext.agent" or "ext.link"), the agent's name (null for the rest) and the parent span id (null for
    a root); None for a record that is no part of the tree. A span id that arrives again as something else, another kind,
    name or parent, is a conflict, not a copy."""
    got = info(e) if isinstance(e.get("span_id"), str) else None
    if got is None:
        return None
    kind, d = got
    return [e["type"] if kind == "call" else f"ext.{kind}", str(d.get("agent"))[:128] if kind == "agent" else None,
            parent_of(e)]


def stored(fp):
    """A fingerprint as the run state holds it: the array, or None. A state written while the fingerprint was a JSON
    string (`'["tool.call",null,"ab"]'`) is read as the array it holds; any other string is no fingerprint."""
    if isinstance(fp, str):
        try:
            fp = json.loads(fp)
        except ValueError:
            return None
    return fp if isinstance(fp, list) and len(fp) == 3 else None


def conflict(had, now):
    """The words for a span id recorded as `had` that comes again as `now` (two `fingerprint` arrays): what each says, and
    the parent only when it is all that differs."""
    a, b = had, now
    names = {"tool.call": "a tool call", "model.exchange": "a model call", "ext.link": "a span of no kind"}

    def say(f, with_parent):
        what = f"agent {f[1]!r}" if f[0] == "ext.agent" else names.get(f[0], f[0])
        return what + (f" under {f[2]}" if with_parent and f[2] else "")
    both = a[:2] == b[:2]
    return f"already recorded in this trace as {say(a, both)}, not as {say(b, both)}"


def parent_of(e):
    """The parent span id an imported record `e` names (see `info`), or None."""
    got = info(e) if isinstance(e.get("span_id"), str) else None
    p = got[1].get("parent_span_id") if got else None
    return p if span_id_ok(p) else None


def build(events):
    """The tree of one run's records `events` (event dicts). Returns {agents, calls, links}:

    - `agents`: {span id: {name, agent_id, operation, parent (the span id of the agent above it, or None), depth, calls}}
      in the order the records are in; `calls` counts the calls directly in the agent;
    - `calls`: {span id: (where, id)} for each recorded call: ("agent", the span id of its nearest agent above), ("top",
      None) (a chain of parents that reaches the trace's root with no agent on it), ("unseen", the span id the chain
      stopped at: a span that was not received) or ("lost", the span id it came back to) for a loop of parents;
    - `links`: how many spans of no kind are recorded as links.

    Walks are iterative, each span is walked once (memoised), so the cost is linear in the spans whatever the trace is and the
    result does not depend on the order of the records. A create_agent span builds an agent rather than runs one: it is an agent only when a call or an agent is
    under it. Agents past MAX_DEPTH, and agents that name each other as parents, are shown at the cap or beside the agent above, never at the top."""
    kind, parent, data = {}, {}, {}
    for e in events:
        sid = e.get("span_id")
        got = info(e) if isinstance(sid, str) else None
        if got is None or sid in kind:
            continue
        kind[sid], data[sid] = got[0], got[1]
        p = got[1].get("parent_span_id")
        parent[sid] = p if span_id_ok(p) else None
    memo = {}

    def above(sid):   # what the chain of parents above `sid` reaches; each span is walked once, whatever the order
        p, trail, seen, res = parent[sid], [], set(), None
        while res is None:
            if p is None:
                res = ("top", None)
            elif kind.get(p) == "agent":
                res = ("agent", p)
            elif p not in kind:
                res = ("unseen", p)
            elif p in memo:
                res = memo[p]
            elif p in seen:   # a loop of parents
                res = ("lost", p)
            else:
                trail.append(p)
                seen.add(p)
                p = parent[p]
        for t in trail:
            memo[t] = res
        return res
    where = {s: above(s) for s in kind if kind[s] != "link"}
    counting, todo = set(), [s for s, k in kind.items() if k == "agent" and data[s].get("operation") != "create_agent"]
    todo += [w[1] for s, w in where.items() if kind[s] == "call" and w[0] == "agent"]
    while todo:   # a create_agent span that no call or agent is under builds an agent, runs none
        s = todo.pop()
        if s in counting:
            continue
        counting.add(s)
        if where[s][0] == "agent":
            todo.append(where[s][1])
    agents = {}
    for s in kind:
        if s in counting:
            up = where[s][1] if where[s][0] == "agent" else None
            d = data[s]
            agents[s] = {"name": str(d.get("agent") or "agent")[:128], "agent_id": d.get("agent_id"),
                         "operation": d.get("operation"), "parent": up, "depth": 0, "calls": 0}
    depth = {}
    for start in agents:   # iteratively: an agent is one deeper than the one above it
        trail, on, s = [], set(), start
        while s is not None and s not in depth:
            if s in on:   # agents that name each other as parents: the last one is cut loose
                agents[trail[-1]]["parent"] = None
                break
            trail.append(s)
            on.add(s)
            s = agents[s]["parent"]
        for t in reversed(trail):
            up = agents[t]["parent"]
            depth[t] = 0 if up is None else depth[up] + 1
            if depth[t] > MAX_DEPTH:   # deeper than the cap: beside the agent above it, at the cap
                depth[t], agents[t]["parent"] = MAX_DEPTH, agents[up]["parent"]
    for s, a in agents.items():
        a["depth"] = depth[s]
    calls = {}
    for s, w in where.items():
        if kind[s] == "call":
            calls[s] = w
            if w[0] == "agent":
                agents[w[1]]["calls"] += 1
    return {"agents": agents, "calls": calls, "links": sum(1 for k in kind.values() if k == "link")}


def summary(tree):
    """What the run list shows of `build`'s tree: the first MAX_SHOWN agents (in record order, each with the agents
    above it in the list or at the top), and how many calls are in no agent: {agents, more, top, unseen}."""
    listed = list(tree["agents"].items())[:MAX_SHOWN]
    shown = {s for s, _ in listed}
    where = [w[0] for w in tree["calls"].values()]
    return {"agents": [{"id": s, "name": a["name"], "parent": a["parent"] if a["parent"] in shown else None,
                        "depth": a["depth"] if a["parent"] in shown else 0, "calls": a["calls"]} for s, a in listed],
            "more": max(0, len(tree["agents"]) - MAX_SHOWN),
            "top": sum(1 for w in where if w in ("top", "lost")), "unseen": where.count("unseen")}
