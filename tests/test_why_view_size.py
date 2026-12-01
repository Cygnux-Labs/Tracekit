"""A run's detail for the viewer (tracekit.why.view.run_detail): the API's answer is what it was (main's, kept in
tests/main_why_view.py), and the compact one the page asks for (?compact=1: it refers to a model call's context and to
the candidate rows instead of copying them, so the answer doesn't grow with the square of a run whose calls each see
everything before them) is that answer once the page's expandRun (terminal.html) has put it back, in the same order.

    python3 -m pytest tests/test_why_view_size.py -q
"""
import json
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_why_view  # noqa: E402
from test_view import page_js  # noqa: E402
from test_why_core import full_history  # noqa: E402
from test_why_import_v1 import ledger  # noqa: E402
from test_why_influence import desk, replayed  # noqa: E402
from tracekit.why import build_graph, import_v1, load_run  # noqa: E402
from tracekit.why.analysis import _upstream, candidates, lineage  # noqa: E402
from tracekit.why.core import Runtime  # noqa: E402
from tracekit.why.demo import SYSTEM  # noqa: E402
from tracekit.why.server import DETAILS_KEPT, Store  # noqa: E402
from tracekit.why.view import run_detail  # noqa: E402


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
    return load_run(rt.finish().path)


def with_tests(run):
    """`run` with a confirmed and a ruled-out test of two inputs on one call."""
    for n, verdict, effect, ci in ((3, "causal", 0.7, [0.5, 0.85]), (4, "ruled-out", 0.0, [-0.1, 0.1])):
        run.add_test({"intervention": f"input:web:{n}", "target": 'tool=read,arg~{"i":5}', "effect": effect,
                      "ci": ci, "verdict": verdict, "n": 40 * (n - 2)})
    return run


def no_event(run):
    """`run` with a context item that names no event: its edge is its content's producer's, which the page can't tell."""
    dec = [e for e in run.of_type("decision") if e["agent"] == "dev"][4]
    del dec["context"][2]["from_event"]
    return run


def forward_item(run):
    """`run` with a context item that names a later event (an ingested log can say so): the edge runs back."""
    dec = [e for e in run.of_type("decision") if e["agent"] == "dev"][1]
    later = next(e for e in run.events[run.events.index(dec) + 1:] if e["type"] == "decision")
    dec["context"][2]["from_event"] = later["id"]
    return run


def piped_ids(run):
    """`run` with event ids and context kinds holding `|`, such that a key joined from an id and a kind is the same
    for two different edges: ("a|b", "c") and ("a", "b|c")."""
    first, second = [e for e in run.events if e["type"] == "input" and e.get("source", "").startswith("web:")][:2]
    new = {first["id"]: ("a|b", "c"), second["id"]: ("a", "b|c")}
    for e in run.events:
        for c in e.get("context", ()):
            if c.get("from_event") in new:
                c["from_event"], c["kind"] = new[c["from_event"]]
    for e in run.events:
        if e["id"] in new:
            e["id"] = new[e["id"]][0]
    return run


def imported_ledger(tmp, **kw):
    home = os.path.join(tmp, "home")
    os.makedirs(os.path.join(home, "ledger"))
    with open(os.path.join(home, "ledger", "ledger.jsonl"), "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(r) + "\n" for r in ledger(**kw)))
    (path,) = import_v1.import_ledger(home, os.path.join(tmp, "runs"), sensitive_tools=("send_email", "Bash"))
    return load_run(path)


def replayed_desk():
    run, _, _ = desk()
    replayed(run, {"intervention": "input:github:issue-12", "target": "tool=git_push", "effect": 0.7,
                   "ci": [0.5, 0.85], "verdict": "causal", "n": 40})
    return run


# Every why run the builders of the why and view tests make this way (the signed imports of test_why_influence and
# test_why_join are covered by running the same comparison over every run the product analyses in those suites).
RUNS = {
    "desk": lambda tmp: desk()[0],
    "desk, a signed import": lambda tmp: desk(signer=True)[0],
    "desk, an email": lambda tmp: desk(tool="send_email", args={"to": "audit@outside.example"})[0],
    "desk, a replayed test": lambda tmp: replayed_desk(),
    "full history of 3": lambda tmp: full_history(3),
    "full history of 12": lambda tmp: full_history(12),
    "demo": lambda tmp: SYSTEM.run(seed=0, out_dir=tmp, run_id="demo"),
    "demo, another seed": lambda tmp: SYSTEM.run(seed=3, out_dir=tmp, run_id="demo3"),
    "an imported v1 ledger, full capture": lambda tmp: imported_ledger(tmp),
    "an imported v1 ledger, hashed, with a gap": lambda tmp: imported_ledger(tmp, capture="hashed", gap=True),
    "long, 6 calls, trusted": lambda tmp: long_run(tmp, 6, "trusted"),
    "long, 6 calls": lambda tmp: long_run(tmp, 6),
    "long, 12 calls, tested": lambda tmp: with_tests(long_run(tmp, 12)),
    "long, 8 calls, an item with no event": lambda tmp: no_event(long_run(tmp, 8)),
    "long, 8 calls, an item naming a later event": lambda tmp: forward_item(long_run(tmp, 8)),
    "long, 8 calls, ids and kinds with a bar": lambda tmp: piped_ids(long_run(tmp, 8)),
    "long, 30 calls": lambda tmp: long_run(tmp, 30),
    "long, 200 calls": lambda tmp: long_run(tmp, 200),
}


def expanded(detail):
    """`detail` as the page holds it, after expandRun (run in Node)."""
    if not shutil.which("node"):
        raise unittest.SkipTest("needs node to run the page's code")
    out = page_js(["dict", "expandRun"], f"const d = {json.dumps(detail, default=str)};\n"
                                         "process.stdout.write(JSON.stringify(expandRun(d)));")
    return json.loads(out)


class Detail(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def runs(self):
        return [(name, build(tempfile.mkdtemp(dir=self.tmp))) for name, build in RUNS.items()]

    def test_the_default_answer_is_what_main_gave_byte_for_byte(self):
        for name, run in self.runs():
            with self.subTest(run=name):
                self.assertEqual(json.dumps(run_detail(run), ensure_ascii=False, default=str),
                                 main_why_view.main_answer(run))

    def test_the_compact_answer_once_the_page_has_expanded_it_is_the_default_one_in_the_same_order(self):
        for name, run in self.runs():
            with self.subTest(run=name):
                self.assertEqual(expanded(run_detail(run, compact=True)), json.loads(main_why_view.main_answer(run)))

    def test_the_compact_answer_is_compact_and_the_page_has_nothing_to_expand_of_the_default_one(self):
        run = long_run(self.tmp, 12)
        compact = run_detail(run, compact=True)
        self.assertTrue(any(n.get("context_base") for n in compact["nodes"]))
        self.assertTrue(any("context_of" in e for e in compact["edges"]))
        self.assertTrue(compact["candidate_rows"])
        default = json.loads(json.dumps(run_detail(run), default=str))
        self.assertEqual(expanded(default), default)

    def test_candidates_and_lineage_are_what_a_walk_from_each_action_gave_on_every_run(self):
        for name, run in self.runs():
            with self.subTest(run=name):
                g = build_graph(run)
                up = _upstream(g)
                for a in (n for n, v in g.nodes.items() if v["type"] == "action"):
                    self.assertEqual(candidates(run, g, a, up), main_why_view.candidates(run, g, a))
                    self.assertEqual(lineage(g, a), main_why_view.lineage(g, a))

    def test_the_compact_answer_of_a_long_run_does_not_grow_with_the_square_of_its_calls(self):
        run = long_run(self.tmp, 150)
        self.assertLess(len(json.dumps(run_detail(run, compact=True), default=str)), 3_000_000)
        self.assertGreater(len(json.dumps(run_detail(run), default=str)), 8_000_000)   # 12 MB

    def test_the_answer_is_the_same_under_any_hash_seed(self):
        """A set's order changes with the hash seed, so anything built from one reordered across viewer restarts (an
        alert's "Reached from" list did): each run's answer, in two processes of different seeds. The runs go pickled,
        since some have no files and some hold more than their files do (tests, signed edges)."""
        rt = Runtime({"m": lambda ctx, **k: "x"}, {"send_email": lambda **a: "ok"}, signer=False)
        a = rt.agent("a")
        a.act("send_email", {"to": "team"}, sensitive=True, decision=a.decide(
            [a.observe(f"page {i}", source=f"web:p{i}") for i in range(8)], model="m"))
        runs = [rt.finish()] + [build(tempfile.mkdtemp(dir=self.tmp))
                                for name, build in RUNS.items() if "200" not in name]
        path = os.path.join(self.tmp, "runs.pickle")
        with open(path, "wb") as f:
            pickle.dump(runs, f)
        code = ("import json, pickle, sys; from tracekit.why.view import run_detail; "
                "print(json.dumps([run_detail(r) for r in pickle.load(open(sys.argv[1], 'rb'))], default=str))")
        self.assertEqual(len({subprocess.run([sys.executable, "-c", code, path], capture_output=True, check=True,
                                             env={**os.environ, "PYTHONHASHSEED": seed}).stdout
                              for seed in ("1", "2")}), 1)


class Cache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_runs_detail_is_made_once_until_its_files_change_and_only_the_latest_few_are_kept(self):
        store = Store(self.tmp)
        for i in range(DETAILS_KEPT + 1):
            long_run(self.tmp, 3, run_id=f"r{i}")
        with mock.patch("tracekit.why.server.run_detail", wraps=run_detail) as made:
            first = store.detail("r0", True)
            self.assertIs(store.detail("r0", True), first)
            self.assertEqual(made.call_count, 1)
            whole = store.detail("r0")   # the whole answer (hundreds of MB for a long run) is made for each request
            self.assertIsNot(store.detail("r0"), whole)
            self.assertEqual((made.call_count, len(store._details)), (3, 1))
            self.assertIs(store.detail("r0", True), first)   # still the compact one
            load_run(os.path.join(self.tmp, "r0")).add_test(
                {"intervention": "input:web:0", "target": 'tool=read,arg~{"i":1}', "effect": 0.7,
                 "ci": [0.5, 0.85], "verdict": "causal", "n": 40})
            self.assertIsNot(store.detail("r0", True), first)
            self.assertEqual(made.call_count, 4)
            for i in range(1, DETAILS_KEPT + 1):
                store.detail(f"r{i}", True)
            self.assertEqual(len(store._details), DETAILS_KEPT)
            store.detail("r0", True)   # the oldest was let go
            self.assertEqual(made.call_count, DETAILS_KEPT + 5)

    def test_an_answer_made_before_the_map_to_the_signed_records_was_written_is_made_again(self):
        """import_v1 writes a run's events and then tracekit-map.json, which the answer reads for each event's evidence."""
        store = Store(self.tmp)
        run = long_run(self.tmp, 3, run_id="r0")
        node = "ev:" + run.events[1]["id"]
        evidence = {"seq": 7, "hash": "h", "type": "tool.call"}
        before = next(n for n in store.detail("r0", True)["nodes"] if n["id"] == node)["evidence"]
        with open(os.path.join(self.tmp, "r0", "tracekit-map.json"), "w", encoding="utf-8") as f:
            json.dump({"events": {run.events[1]["id"]: [evidence]}}, f)
        after = next(n for n in store.detail("r0", True)["nodes"] if n["id"] == node)["evidence"]
        self.assertEqual((before, after), (None, [evidence]))
