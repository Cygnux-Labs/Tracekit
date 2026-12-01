"""The viewer's why detail as `main` made it before the compact answer (085344b2b9), kept verbatim to hold the answer the
API gives by default to what it was: run_detail (tracekit/why/view.py), and candidates and lineage (tracekit/why/analysis.py)
as a walk back from each action over the whole graph. main_answer(run) is main's answer for `run`."""
from collections import deque
from unittest import mock

from tracekit.why import analysis
from tracekit.why.analysis import (LINEAGE_CHAINS, _count, _role, _settled, cached_tokens, intervention_for,
                                   investigation)
from tracekit.why.evals import structure
from tracekit.why.graph import Graph, nodes_matching, target_hits
from tracekit.why.view import _cited, _evidence, _pretty


def candidates(run, g, action_node, *_):
    ev = g.nodes[action_node]["event"]
    anc = g.ancestors(action_node, ("observed",))
    hit_cache = {}

    def targets_this(spec):
        if spec not in hit_cache:
            try:
                # the test is about this call only when its target matches no other call (graph._attach_tests)
                hit_cache[spec] = [h["id"] for h in target_hits(run, spec)] == [ev["id"]]
            except ValueError:
                hit_cache[spec] = False
        return hit_cache[spec]

    match_cache = {}

    def matched(spec):
        if spec not in match_cache:
            try:
                match_cache[spec] = set(nodes_matching(g, spec))
            except ValueError:
                match_cache[spec] = set()
        return match_cache[spec]

    rows, seen = [], set()
    for nid in sorted(anc, key=lambda x: g.nodes[x]["seq"]):
        node = g.nodes[nid]
        spec = intervention_for(node)
        if not spec or spec in seen:
            continue
        seen.add(spec)
        tests = [t for t in run.tests if t.get("scope", "run") == "run" and targets_this(t["target"])
                 # a glob that removed several upstream items at once is not evidence about any single one
                 and (t["intervention"] == spec or matched(t["intervention"]) & anc == {nid})]
        best = max(tests, key=lambda t: (t["n"], abs(t["effect"])), default=None)
        if best is None:
            status = "untested"
        elif best["verdict"] == "causal":
            status = "contributing" if _role(best) == "contributing" else "confirmed"
        elif best["verdict"] == "suppressive":
            status = "suppressive"
        elif best["verdict"] == "not-applied":
            status = "untested"
        else:
            status = _settled(best)
        reuse = max((e.get("reuse", 0) for e in g.out_edges(nid, ("observed",))), default=0)
        rows.append({"node": nid, "label": node["label"], "kind": node["type"], "agent": node["agent"],
                     "trust": node.get("trust", "trusted"), "intervention": spec, "status": status,
                     "role": _role(best) if status in ("confirmed", "contributing") and best.get("p_with") is not None
                     else None,
                     "test": best, "reuse": reuse})
    order = {"confirmed": 0, "contributing": 1, "suppressive": 2, "inconclusive": 3, "untested": 4,
             "no-effect-seen": 5, "ruled-out": 6}
    rows.sort(key=lambda r: (order[r["status"]], -(r["test"]["effect"] if r["test"] else 0),
                             r["trust"] != "untrusted", -r["reuse"]))
    return rows


def lineage(g, action_node):
    nxt = {action_node: None}   # each ancestor's next step towards the action
    q = deque([action_node])
    while q:
        x = q.popleft()
        for e in g.in_edges(x, ("observed",)):
            if e["src"] not in nxt:
                nxt[e["src"]] = x
                q.append(e["src"])
    roots = [n for n in nxt if g.nodes[n]["type"] == "input" and g.nodes[n].get("trust") == "untrusted"] or \
            [n for n in nxt if g.nodes[n]["type"] == "input"]   # nearest first: nxt is in search order
    return [Graph.path(nxt, r)[::-1] for r in sorted(roots[:LINEAGE_CHAINS], key=lambda x: g.nodes[x]["seq"])]


def run_detail(run):
    inv = investigation(run)
    evidence = _evidence(run)
    g = inv["graph"]
    agents = []
    for ev in run.of_type("agent.start"):
        agents.append({"name": ev["agent"], "parent": ev.get("parent"), "role": ev.get("role", "")})
    st = structure(run, g)
    for a in agents:
        decs = [e for e in run.of_type("decision") if e["agent"] == a["name"]]
        a.update(st["agents"].get(a["name"], {}))
        a["model_ms"] = round(sum(d.get("duration_ms") or 0 for d in decs), 2)
        a["tokens"] = sum(_count(u.get("input_tokens")) + _count(u.get("output_tokens")) + cached_tokens(u)
                          for u in (d.get("usage") if isinstance(d.get("usage"), dict) else {} for d in decs))
    nodes = []
    for n in sorted(g.nodes.values(), key=lambda x: x["seq"]):
        ev = n["event"]
        d = {"id": n["id"], "type": n["type"], "agent": n["agent"], "seq": n["seq"],
             "label": n["label"], "trust": n.get("trust", "trusted"), "kind": n.get("kind"),
             "to": n.get("to"), "hash": ev["hash"], "prev": ev["prev_hash"], "ts": ev["ts"],
             "duration_ms": ev.get("duration_ms"), "status": ev.get("status"),
             "sensitive": ev.get("sensitive", False), "mode": ev.get("mode"),
             "evidence": evidence.get(ev["id"]) or _cited(ev), "policy": ev.get("policy"),
             "context_mode": ev.get("context_mode"), "tracekit": ev.get("tracekit")}
        if n["type"] == "decision":
            d.update(model=ev["model"], purpose=ev.get("purpose"), usage=ev.get("usage") or {},
                     context=[{"source": c["source"] or c["kind"], "kind": c["kind"], "trust": c["trust"],
                               "node": "ev:" + c["from_event"] if c.get("from_event") else None}
                              for c in ev["context"]],
                     ablated=ev.get("ablated", []), output=_pretty(run.value(ev["output"])))
        elif n["type"] in ("action", "held"):   # a held call has no result yet
            d.update(args=run.value(ev["args_ref"]), result=_pretty(run.value(ev["result_ref"])) if ev.get("result_ref") else None, tool=ev["tool"],
                     guard=ev.get("guard"))
        else:
            d.update(content=_pretty(run.value(ev.get("ref"))), source=ev.get("source"))
        nodes.append(d)
    edges = [{k: v for k, v in e.items() if k in ("src", "dst", "kind", "evidence", "reuse", "score", "effect",
                                                     "ci", "verdict", "n", "target")} for e in g.edges]
    return {"run_id": run.run_id, "path": run.path, "summary": inv["summary"], "alerts": inv["alerts"],
            "timeline": inv["timeline"], "nodes": nodes, "edges": edges, "actions": inv["actions"],
            "matrix": inv["matrix"], "channels": inv["channels"], "agents": agents,
            "critical_path": st["critical_path"], "tests": run.tests,
            "source": (run.start.get("meta") or {}) if (run.start.get("meta") or {}).get("source") == "tracekit" else None,
            "outcome": run.events[-1].get("outcome") if run.events and run.events[-1]["type"] == "run.end" else None}


def main_answer(run):
    """main's run_detail of `run`, json.dumps'd as the API does."""
    import json
    with mock.patch.object(analysis, "candidates", candidates), mock.patch.object(analysis, "lineage", lineage):
        return json.dumps(run_detail(run), ensure_ascii=False, default=str)
