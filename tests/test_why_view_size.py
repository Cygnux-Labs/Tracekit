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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_view import page_js  # noqa: E402
from tracekit.why import build_graph, load_run  # noqa: E402
from tracekit.why.core import Runtime  # noqa: E402
from tracekit.why.view import run_detail  # noqa: E402

EDGE_KEYS = ("src", "dst", "kind", "evidence", "reuse", "score", "effect", "ci", "verdict", "n", "target")


def long_run(out_dir, calls):
    """A run whose model calls each see everything before them: the task, every page read, every call's output and every
    result; its outputs quote the last item seen, so some edges carry a reuse; a second agent sees the task and its own."""
    rt = Runtime({"m": lambda ctx, **k: f"acting on {ctx[-1]}"}, {"read": lambda **a: "page"},
                 task="Fix the login bug", signer=False, out_dir=out_dir, run_id="long", untrusted_tools=["read"])
    dev, rev = rt.agent("dev"), rt.agent("rev")
    seen, mine = [rt.task_ref], [rt.task_ref]
    for i in range(calls):
        seen.append(dev.observe(f"note {i} from the web page", source=f"web:{i}"))
        out = dev.decide(list(seen), model="m")
        seen += [out, dev.act("read", {"i": i}, decision=out)]
        if i % 5 == 0:
            mine.append(rev.decide(list(mine), model="m"))
    return rt.finish().path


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
        return detail

    def test_the_page_expands_the_detail_to_what_the_graph_has(self):
        run = load_run(long_run(self.tmp, 30))
        detail = self.check(run)
        self.assertTrue(any(n.get("context_base") for n in detail["nodes"]))
        self.assertTrue(any(e["reuse"] for e in detail["edges"]))

    def test_a_context_item_with_no_event_keeps_its_edge_in_the_detail(self):
        """An item that names no event has the edge of whatever made its content, which the page can't work out."""
        run = load_run(long_run(self.tmp, 8))
        dec = [e for e in run.of_type("decision") if e["agent"] == "dev"][4]
        del dec["context"][2]["from_event"]
        detail = self.check(run)
        self.assertNotIn("reuse", next(n for n in detail["nodes"] if n["id"] == "ev:" + dec["id"]))

    def test_the_detail_of_a_long_run_does_not_grow_with_the_square_of_its_calls(self):
        run = load_run(long_run(self.tmp, 150))
        detail = run_detail(run)
        listed = len(json.dumps({"nodes": detail["nodes"], "edges": detail["edges"]}, default=str))
        self.assertLess(listed, 1_000_000)   # 9.1 MB when each call listed what it saw
