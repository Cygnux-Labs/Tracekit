"""What the viewer's why views show of one run (served by why.server.Store.detail), and the static report: the viewer's
page with every run embedded (render_report)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

from .analysis import _count, cached_tokens, investigation
from .core import Run
from .evals import structure


def _pretty(v: Any, limit: int = 4000) -> str:
    s = v if isinstance(v, str) else json.dumps(v, indent=2, ensure_ascii=False, default=str)
    return s if len(s) <= limit else s[:limit] + "\n…"


def _evidence(run: Run) -> Dict[str, Any]:
    """Signed Tracekit records behind each event, when the run was imported from Tracekit."""
    p = os.path.join(run.path, "tracekit-map.json") if run.path else ""
    if not p or not os.path.exists(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f).get("events") or {}
    except (OSError, ValueError):
        return {}


def _cited(ev: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The signed record an event of the signer-backed runtime (or a v2 import) cites, as the drawer lists them: its
    log seq and hash once imported, else run and run_seq."""
    t = ev.get("tracekit")
    if not t:
        return None
    return [{"seq": t.get("seq", f"{t['run_seq']} of run {t['run_id']}"), "hash": t.get("hash", ""),
             "type": t["type"] + (f" · log {t['log_id']}" if t.get("log_id") else "")
             + (" · DOES NOT MATCH: " + ev["tracekit_mismatch"] if ev.get("tracekit_mismatch") else "")}]


def _context_edges(ctx: List[Dict[str, Any]], dst: str, nodes: Any) -> List[tuple]:
    """(index, src, kind) of the edges build_graph draws into decision `dst` from the context items that name their
    event: the page draws the same from the items (expandRun in terminal.html)."""
    seen, out = set(), []
    for j, c in enumerate(ctx):
        src = "ev:" + c["from_event"] if c.get("from_event") else None
        key = (src, "context:" + c["kind"])
        if src in nodes and src != dst and key not in seen:
            seen.add(key)
            out.append((j, *key))
    return out


def _shared_candidates(actions: Dict[str, Any]) -> tuple:
    """(one row for each node any action lists as a candidate cause, `actions` with each one's `candidates` as the
    indexes of those rows in its order, and `candidate_status`: by position, the rows that are not untested). A row
    says the same of a node whatever the action, but for its status, role and test."""
    rows: List[Dict[str, Any]] = []
    at: Dict[str, int] = {}
    out = {}
    for nid, a in actions.items():
        idx, tested = [], {}
        for j, r in enumerate(a["candidates"]):
            if r["node"] not in at:
                at[r["node"]] = len(rows)
                rows.append({**r, "status": "untested", "role": None, "test": None})
            idx.append(at[r["node"]])
            if (r["status"], r["role"], r["test"]) != ("untested", None, None):
                tested[j] = {k: r[k] for k in ("status", "role", "test")}
        out[nid] = {**a, "candidates": idx, "candidate_status": tested}
    return rows, out


def run_detail(run: Run, compact: bool = False) -> Dict[str, Any]:
    """What the viewer's API says of one run. A model call that saw everything before it lists it all, so the answer
    grows with the square of the run. `compact` (the page asks for it, and the static report holds it) refers instead
    of copying: a decision's `context` holds only the items after the first `context_base[1]` of decision
    `context_base[0]`'s; the edges from its context items to it are one `{"context_of": decision}` where they were,
    and `reuse` (the nonzero ones, by item index) completes them; an action's `candidates` are indexes into
    `candidate_rows`, with `candidate_status` for the rows that are not untested. expandRun (terminal.html) puts all
    of it back, as the answer without `compact` has it."""
    inv = investigation(run)
    evidence = _evidence(run)
    g = inv["graph"]
    agents: List[Dict[str, Any]] = []
    for ev in run.of_type("agent.start"):
        agents.append({"name": ev["agent"], "parent": ev.get("parent"), "role": ev.get("role", "")})
    st = structure(run, g)
    for a in agents:
        decs = [e for e in run.of_type("decision") if e["agent"] == a["name"]]
        a.update(st["agents"].get(a["name"], {}))
        a["model_ms"] = round(sum(d.get("duration_ms") or 0 for d in decs), 2)
        a["tokens"] = sum(_count(u.get("input_tokens")) + _count(u.get("output_tokens")) + cached_tokens(u)
                          for u in (d.get("usage") if isinstance(d.get("usage"), dict) else {} for d in decs))
    into: Dict[str, List[Dict[str, Any]]] = {}
    at = {id(e): i for i, e in enumerate(g.edges)} if compact else {}
    for e in g.edges if compact else ():
        if e["evidence"] == "observed" and e["kind"].startswith("context:"):
            into.setdefault(e["dst"], []).append(e)
    first, left, last = {}, set(), {}   # the page's context edges: the first of each decision's, the rest; each agent's latest decision
    nodes = []
    for n in sorted(g.nodes.values(), key=lambda x: x["seq"]):
        ev = n["event"]
        d: Dict[str, Any] = {"id": n["id"], "type": n["type"], "agent": n["agent"], "seq": n["seq"],
                             "label": n["label"], "trust": n.get("trust", "trusted"), "kind": n.get("kind"),
                             "to": n.get("to"), "hash": ev["hash"], "prev": ev["prev_hash"], "ts": ev["ts"],
                             "duration_ms": ev.get("duration_ms"), "status": ev.get("status"),
                             "sensitive": ev.get("sensitive", False), "mode": ev.get("mode"),
                             "evidence": evidence.get(ev["id"]) or _cited(ev), "policy": ev.get("policy"),
                             "context_mode": ev.get("context_mode"), "tracekit": ev.get("tracekit")}
        if n["type"] == "decision":
            ctx, before = ev["context"], last.get(n["agent"])
            m = 0
            while compact and before and m < min(len(ctx), len(before[1])) and ctx[m] == before[1][m]:
                m += 1
            if m:
                d["context_base"] = [before[0], m]
            last[n["agent"]] = n["id"], ctx
            d.update(model=ev["model"], purpose=ev.get("purpose"), usage=ev.get("usage") or {},
                     context=[{"source": c["source"] or c["kind"], "kind": c["kind"], "trust": c["trust"],
                               "node": "ev:" + c["from_event"] if c.get("from_event") else None}
                              for c in ctx[m:]],
                     ablated=ev.get("ablated", []), output=_pretty(run.value(ev["output"])))
            mine = into.get(n["id"], []) if compact else []
            found = _context_edges(ctx, n["id"], g.nodes) if mine else []
            where = [at[id(e)] for e in mine]
            if mine and [(s, k) for _, s, k in found] == [(e["src"], e["kind"]) for e in mine] \
                    and all("reuse" in e for e in mine) and where == list(range(where[0], where[0] + len(where))):
                d["reuse"] = {j: e["reuse"] for (j, _, _), e in zip(found, mine) if e["reuse"]}
                first[id(mine[0])] = n["id"]
                left.update(map(id, mine[1:]))
        elif n["type"] in ("action", "held"):   # a held call has no result yet
            d.update(args=run.value(ev["args_ref"]), result=_pretty(run.value(ev["result_ref"])) if ev.get("result_ref") else None, tool=ev["tool"],
                     guard=ev.get("guard"))
        else:
            d.update(content=_pretty(run.value(ev.get("ref"))), source=ev.get("source"))
        nodes.append(d)
    edges = [{"context_of": first[id(e)]} if id(e) in first else
             {k: v for k, v in e.items() if k in ("src", "dst", "kind", "evidence", "reuse", "score", "effect",
                                                  "ci", "verdict", "n", "target")}
             for e in g.edges if id(e) not in left]
    rows, actions = _shared_candidates(inv["actions"]) if compact else (None, inv["actions"])
    return {"run_id": run.run_id, "path": run.path, "summary": inv["summary"], "alerts": inv["alerts"],
            "timeline": inv["timeline"], "nodes": nodes, "edges": edges, "actions": actions,
            **({"candidate_rows": rows} if compact else {}),
            "matrix": inv["matrix"], "channels": inv["channels"], "agents": agents,
            "critical_path": st["critical_path"], "tests": run.tests,
            "source": (run.start.get("meta") or {}) if (run.start.get("meta") or {}).get("source") == "tracekit" else None,
            "outcome": run.events[-1].get("outcome") if run.events and run.events[-1]["type"] == "run.end" else None}


# The page's API answered from the data embedded below, since a static report has no server: GET api/snapshot,
# api/why/workspace and api/why/runs/<id> (compact, as the page asks); anything else (a replay) gets an error the page shows.
SHIM = """<script>
(() => {
  const D = __DATA__;
  const answer = (status, body) => Promise.resolve(new Response(JSON.stringify(body), { status }));
  window.fetch = path => {
    const p = String(path), run = p.startsWith("api/why/runs/") && D.runs[decodeURIComponent(p.slice(13).split("?")[0])];
    return p === "api/snapshot" ? answer(200, D.snapshot) : p === "api/why/workspace" ? answer(200, D.workspace)
      : run ? answer(200, run) : answer(404, { error: "this is a static report: replay with tracekit view --why DIR" });
  };
  window.EventSource = class { close() {} };
})();
</script>
"""


def _inline_scripts(page):
    """The bodies of the page's <script> elements: the shim's and terminal.html's, both written here in lowercase. The
    run data in them is JSON with < escaped (_script_json), so no </script> can come from a run."""
    bodies, i = [], page.find("<script>")
    while i != -1:
        j = page.index("</script>", i)
        bodies.append(page[i + len("<script>"):j])
        i = page.find("<script>", j)
    return bodies


def render_report(root: str) -> str:
    """The viewer's page with every why run under `root` (or the run `root` itself) embedded, as `tracekit view --why
    ROOT` shows them: it opens from a file, with no server and no network. It runs no replays."""
    from ..observe import _page, _script_json
    from ..replay import CSP_META
    from .server import Store
    if not os.path.isdir(root):
        raise FileNotFoundError(f"no folder {root}")
    store = Store(root, tape=True)
    store.scan(announce=False)
    runs = {}
    for p in store.paths():
        run = store.analysed(p).get("run")
        if run is not None:   # a broken run: the workspace lists it with why
            rel = os.path.relpath(p, root)   # never this machine's absolute path: the report is shared
            runs[run.run_id] = {**run_detail(run, compact=True), "path": rel if rel != "." else os.path.basename(os.path.abspath(p)),
                                "replay": {"program": run.start.get("program"), "allowed": False}}
    data = {"snapshot": {"records": store.out.records, "next": len(store.out.records)},
            "workspace": store.workspace(), "runs": runs}
    page = _page().replace("<script>", SHIM.replace("__DATA__", _script_json(data)) + "<script>", 1)
    # only these scripts run: each one's hash, not 'unsafe-inline'; no <base>, no form posts
    hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(m.encode()).digest()).decode() + "'"
                      for m in _inline_scripts(page))
    csp = CSP_META.replace("script-src 'unsafe-inline'", "script-src " + hashes).replace(
        "connect-src 'none'", "connect-src 'none'; base-uri 'none'; form-action 'none'")
    return page.replace("<head>", "<head>" + csp, 1)
