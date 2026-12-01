"""A run's detail for the viewer (tracekit.why.view.run_detail) does not list a model call's whole context again for each
call: the data grew with the square of a run whose calls each see everything before them. The page puts it back
(expandRun in terminal.html) and shows what it always did.

    python3 -m pytest tests/test_why_view_size.py -q
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from collections import deque
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_view import page_js  # noqa: E402
from tracekit.why import build_graph, load_run  # noqa: E402
from tracekit.why.analysis import LINEAGE_CHAINS, _upstream, candidates, investigation, lineage  # noqa: E402
from tracekit.why.core import Runtime  # noqa: E402
from tracekit.why.graph import Graph  # noqa: E402
from tracekit.why.server import DETAILS_KEPT, Store  # noqa: E402
from tracekit.why.view import run_detail  # noqa: E402

EDGE_KEYS = ("src", "dst", "kind", "evidence", "reuse", "score", "effect", "ci", "verdict", "n", "target")


def long_run(out_dir, calls, trust="untrusted", run_id="long"):
    """A run whose model calls each see everything before them: the task, every page read, every call's output and every
    result; its outputs quote the last item seen, so some edges carry a reuse; a second agent sees the task and its own."""
    rt = Runtime({"m": lambda ctx, **k: f"acting on {ctx[-1]}"}, {"read": lambda **a: "page"},
                 task="Fix the login bug", signer=False, out_dir=out_dir, run_id=run_id, untrusted_tools=["read"])
    dev, rev = rt.agent("dev"), rt.agent("rev")
    seen, mine = [rt.task_ref], [rt.task_ref]
    for i in range(calls):
        seen.append(dev.observe(f"note {i} from the web page", source=f"web:{i}", trust=trust))
        out = dev.decide(list(seen), model="m")
        seen += [out, dev.act("read", {"i": i}, decision=out)]
        if i % 5 == 0:
            mine.append(rev.decide(list(mine), model="m"))
    return rt.finish().path


def old_lineage(g, action_node):
    """lineage() as it was: a search back from the action over the whole graph, then the nearest inputs."""
    nxt = {action_node: None}
    q = deque([action_node])
    while q:
        x = q.popleft()
        for e in g.in_edges(x, ("observed",)):
            if e["src"] not in nxt:
                nxt[e["src"]] = x
                q.append(e["src"])
    roots = [n for n in nxt if g.nodes[n]["type"] == "input" and g.nodes[n].get("trust") == "untrusted"] or \
            [n for n in nxt if g.nodes[n]["type"] == "input"]
    return [Graph.path(nxt, r)[::-1] for r in sorted(roots[:LINEAGE_CHAINS], key=lambda x: g.nodes[x]["seq"])]


def old_upstream(g):
    """_upstream() as candidates() had it: a walk back from each node (g.ancestors), and a look at its edges for each row."""
    order = sorted(g.nodes, key=lambda x: g.nodes[x]["seq"])
    pos = {x: i for i, x in enumerate(order)}
    return (order, lambda x: sum(1 << pos[y] for y in g.ancestors(x, ("observed",))),
            lambda x: max((e.get("reuse", 0) for e in g.out_edges(x, ("observed",))), default=0))


def expanded(detail):
    """`detail` as the page holds it, after expandRun (run in Node)."""
    if not shutil.which("node"):
        raise unittest.SkipTest("needs node to run the page's code")
    out = page_js(["dict", "expandRun"], f"const d = {json.dumps(detail, default=str)};\n"
                                 "process.stdout.write(JSON.stringify(expandRun(d)));")
    return json.loads(out)


def whole(run):
    """What run_detail listed before: each decision's context in full, and every edge of the graph."""
    nodes = {"ev:" + ev["id"]: [{"source": c["source"] or c["kind"], "kind": c["kind"], "trust": c["trust"],
                                 "node": "ev:" + c["from_event"] if c.get("from_event") else None}
                                for c in ev["context"]] for ev in run.of_type("decision")}
    return nodes, by_ends([{k: v for k, v in e.items() if k in EDGE_KEYS} for e in build_graph(run).edges])


def by_ends(edges):
    return sorted(edges, key=lambda e: (e["src"], e["dst"], e["kind"], e["evidence"]))


class Detail(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def check(self, run):
        """The page's contexts and edges are those of the graph, edge for edge."""
        detail = expanded(run_detail(run))
        nodes, edges = whole(run)
        self.assertEqual({n["id"]: n["context"] for n in detail["nodes"] if n["type"] == "decision"}, nodes)
        self.assertEqual(by_ends(detail["edges"]), edges)
        was = investigation(run)["actions"]
        self.assertEqual({k: {x: y for x, y in v.items() if x != "candidate_status"} for k, v in detail["actions"].items()},
                         was)   # each action's candidates in the same order, each row as it was
        return detail

    def test_the_page_expands_the_detail_to_what_the_graph_has(self):
        run = load_run(long_run(self.tmp, 30))
        detail = self.check(run)
        self.assertTrue(any(n.get("context_base") for n in detail["nodes"]))
        self.assertTrue(any(e["reuse"] for e in detail["edges"]))

    def test_the_candidates_of_tested_inputs_keep_their_status_and_test(self):
        run = load_run(long_run(self.tmp, 12))
        run.add_test({"intervention": "input:web:3", "target": 'tool=read,arg~{"i":5}', "effect": 0.7, "ci": [0.5, 0.85],
                      "verdict": "causal", "n": 40})
        run.add_test({"intervention": "input:web:4", "target": 'tool=read,arg~{"i":5}', "effect": 0.0, "ci": [-0.1, 0.1],
                      "verdict": "ruled-out", "n": 80})
        detail = self.check(run)
        got = {c["status"] for a in detail["actions"].values() for c in a["candidates"]}
        self.assertEqual(got, {"confirmed", "ruled-out", "untested"})

    def test_a_context_item_with_no_event_keeps_its_edge_in_the_detail(self):
        """An item that names no event has the edge of whatever made its content, which the page can't work out."""
        run = load_run(long_run(self.tmp, 8))
        dec = [e for e in run.of_type("decision") if e["agent"] == "dev"][4]
        del dec["context"][2]["from_event"]
        detail = self.check(run)
        self.assertNotIn("reuse", next(n for n in detail["nodes"] if n["id"] == "ev:" + dec["id"]))

    def test_candidates_and_lineage_are_what_a_walk_from_each_action_gave(self):
        """For every call, in the same order: runs of 30 and 200 model calls (the lineage keeps the nearest 20 untrusted
        inputs), one of 6 with a few untrusted inputs and one with none."""
        for calls, trust in ((30, "untrusted"), (200, "untrusted"), (6, "untrusted"), (6, "trusted")):
            with self.subTest(calls=calls, trust=trust):
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, True)
                run = load_run(long_run(tmp, calls, trust))
                g = build_graph(run)
                acts = [n for n, v in g.nodes.items() if v["type"] == "action"]
                self.assertEqual(len(acts), calls)
                up, old = _upstream(g), old_upstream(g)
                for a in acts:
                    self.assertEqual(candidates(run, g, a, up), candidates(run, g, a, old))
                    self.assertEqual(lineage(g, a), old_lineage(g, a))

    def test_a_runs_detail_is_made_once_until_its_files_change_and_only_the_latest_few_are_kept(self):
        store = Store(self.tmp)
        for i in range(DETAILS_KEPT + 1):
            long_run(self.tmp, 3, run_id=f"r{i}")
        with mock.patch("tracekit.why.server.run_detail", wraps=run_detail) as made:
            first = store.detail("r0")
            self.assertIs(store.detail("r0"), first)
            self.assertEqual(made.call_count, 1)
            load_run(os.path.join(self.tmp, "r0")).add_test(
                {"intervention": "input:web:0", "target": 'tool=read,arg~{"i":1}', "effect": 0.7,
                 "ci": [0.5, 0.85], "verdict": "causal", "n": 40})
            self.assertIsNot(store.detail("r0"), first)
            self.assertEqual(made.call_count, 2)
            for i in range(1, DETAILS_KEPT + 1):
                store.detail(f"r{i}")
            self.assertEqual(len(store._details), DETAILS_KEPT)
            store.detail("r0")   # the oldest was let go
            self.assertEqual(made.call_count, DETAILS_KEPT + 3)

    def test_the_detail_of_a_long_run_does_not_grow_with_the_square_of_its_calls(self):
        run = load_run(long_run(self.tmp, 150))
        detail = run_detail(run)
        listed = len(json.dumps({"nodes": detail["nodes"], "edges": detail["edges"]}, default=str))
        self.assertLess(listed, 1_000_000)   # 9.1 MB when each call listed what it saw
