"""The agent tree of an imported OpenTelemetry trace, read from the records of its run (tracekit/otel_agents.py).
python3 -m pytest tests/test_otel_agents.py -q"""
import unittest

from tracekit import otel_agents


def sid(n):
    return f"{n:016x}"


def call(n, parent, type_="tool.call"):
    return {"type": type_, "span_id": sid(n), "data": {}, "ext": {"otel": {"parent": sid(parent)}} if parent else {}}


def agent(n, name, parent, op="invoke_agent"):
    return {"type": "ext", "span_id": sid(n), "data": {"name": "otel", "kind": "agent", "agent": name, "agent_id": None,
                                                         "operation": op, "parent_span_id": sid(parent) if parent else None}}


def link(n, parent):
    return {"type": "ext", "span_id": sid(n), "data": {"name": "otel", "kind": "link", "parent_span_id": sid(parent)}}


class Build(unittest.TestCase):
    def test_a_call_is_in_the_nearest_agent_above_it_through_a_link(self):
        t = otel_agents.build([call(10, 3), link(3, 2), agent(2, "inner", 1), agent(1, "outer", None), call(11, 1)])
        self.assertEqual(t["calls"], {sid(10): ("agent", sid(2)), sid(11): ("agent", sid(1))})
        self.assertEqual({k: (a["name"], a["parent"], a["depth"], a["calls"]) for k, a in t["agents"].items()},
                         {sid(2): ("inner", sid(1), 1, 1), sid(1): ("outer", None, 0, 1)})
        self.assertEqual(t["links"], 1)

    def test_the_order_of_the_records_does_not_change_the_tree(self):
        recs = [call(10, 3), link(3, 2), agent(2, "inner", 1), agent(1, "outer", None), call(11, 1)]
        want = otel_agents.build(recs)
        self.assertEqual(otel_agents.build(recs[::-1]), want)
        self.assertEqual(otel_agents.build(recs[2:] + recs[:2]), want)

    def test_a_call_whose_agent_span_has_not_arrived_is_unseen_and_placed_when_it_does(self):
        before = otel_agents.build([call(10, 2), agent(1, "outer", None)])
        self.assertEqual(before["calls"], {sid(10): ("unseen", sid(2))})
        after = otel_agents.build([call(10, 2), agent(1, "outer", None), agent(2, "inner", 1)])
        self.assertEqual(after["calls"], {sid(10): ("agent", sid(2))})

    def test_a_call_with_no_parent_or_no_agent_above_it_is_at_the_top(self):
        self.assertEqual(otel_agents.build([call(10, None)])["calls"], {sid(10): ("top", None)})

    def test_a_loop_of_parents_ends(self):
        t = otel_agents.build([call(10, 3), link(3, 4), link(4, 3)])
        self.assertEqual(t["calls"][sid(10)][0], "lost")
        t = otel_agents.build([agent(1, "a", 2), agent(2, "b", 1), call(10, 1)])
        self.assertEqual(sorted(a["depth"] for a in t["agents"].values()), [0, 1])
        self.assertEqual(sorted(a["parent"] is None for a in t["agents"].values()), [False, True])

    def test_a_chain_of_100_calls_gives_the_same_tree_sent_top_down_or_bottom_up(self):
        top = [agent(1, "top", None)] + [call(i, i - 1) for i in range(2, 102)]
        want = {sid(i): ("agent", sid(1)) for i in range(2, 102)}
        for recs in (top, top[::-1]):
            t = otel_agents.build(recs)
            self.assertEqual(t["calls"], want)
        up = [agent(1, "top", None)] + [link(i, i - 1) for i in range(2, 10002)] + [call(10002, 10001)]
        for recs in (up, up[::-1]):
            self.assertEqual(otel_agents.build(recs)["calls"], {sid(10002): ("agent", sid(1))})

    def test_a_link_of_a_root_span_has_no_parent_and_ends_the_walk_at_the_top(self):
        root = {"type": "ext", "span_id": sid(2), "data": {"name": "otel", "kind": "link", "parent_span_id": None}}
        self.assertEqual(otel_agents.build([call(10, 2), root])["calls"], {sid(10): ("top", None)})

    def test_agents_deeper_than_the_depth_limit_are_shown_at_it(self):
        n = otel_agents.MAX_DEPTH + 20
        recs = [agent(i + 1, f"a{i}", i if i else None) for i in range(n)] + [call(1000, n)]
        t = otel_agents.build(recs)
        self.assertEqual(max(a["depth"] for a in t["agents"].values()), otel_agents.MAX_DEPTH)
        self.assertEqual(len(t["agents"]), n)
        self.assertEqual(t["calls"][sid(1000)], ("agent", sid(n)))

    def test_a_create_agent_span_is_an_agent_only_with_something_under_it(self):
        t = otel_agents.build([agent(1, "built", None, "create_agent"), agent(2, "ran", None), call(10, 2)])
        self.assertEqual(list(t["agents"]), [sid(2)])
        t = otel_agents.build([agent(1, "built", None, "create_agent"), call(10, 1)])
        self.assertEqual(list(t["agents"]), [sid(1)])
        t = otel_agents.build([agent(1, "built", None, "create_agent"), agent(2, "ran", 1)])
        self.assertEqual(set(t["agents"]), {sid(1), sid(2)})

    def test_a_record_that_is_not_the_signers_shape_is_ignored(self):
        junk = [{"type": "tool.call", "span_id": sid(5), "data": {}, "ext": {"otel": "no"}},
                {"type": "tool.call", "span_id": sid(6), "data": {}, "ext": {"otel": {"parent": "not-a-span-id"}}},
                {"type": "ext", "span_id": sid(7), "data": {"name": "other", "kind": "agent"}},
                {"type": "ext", "span_id": sid(8), "data": {"name": "otel", "kind": "mystery"}},
                {"type": "run.registered", "data": {}}, {"type": "tool.call", "data": None, "span_id": sid(9)}]
        t = otel_agents.build(junk)
        self.assertEqual((t["agents"], t["calls"]), ({}, {sid(5): ("top", None), sid(6): ("top", None)}))

    def test_a_repeated_span_counts_once(self):
        t = otel_agents.build([agent(1, "a", None), call(10, 1), call(10, 1, "model.exchange"), call(10, 1)])
        self.assertEqual((len(t["calls"]), t["agents"][sid(1)]["calls"]), (1, 1))


class Summary(unittest.TestCase):
    def test_the_run_list_gets_the_first_agents_and_what_is_in_none(self):
        n = otel_agents.MAX_SHOWN + 5
        recs = [agent(i + 1, f"a{i}", None) for i in range(n)] + [call(1000, None), call(1001, n + 50)]
        s = otel_agents.summary(otel_agents.build(recs))
        self.assertEqual((len(s["agents"]), s["more"], s["top"], s["unseen"]), (otel_agents.MAX_SHOWN, 5, 1, 1))

    def test_an_agent_whose_parent_is_past_the_list_is_listed_at_the_top(self):
        top = otel_agents.MAX_SHOWN + 2
        recs = [agent(1, "child", top)] + [agent(i + 2, f"f{i}", None) for i in range(otel_agents.MAX_SHOWN)]
        recs.append(agent(top, "parent", None))
        s = otel_agents.summary(otel_agents.build(recs))
        child = s["agents"][0]
        self.assertEqual((child["name"], child["parent"], child["depth"]), ("child", None, 0))


if __name__ == "__main__":
    unittest.main()
