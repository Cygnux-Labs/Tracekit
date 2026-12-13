"""The viewer's FLEET page (tracekit/fleet.py, /api/fleet, docs/viewer.md#fleet): what a store's verified runs did over a
range, against the range before it. `summarize` and `build` over hand-made records, then a real signer's store through
StoreFeed and the HTTP API, and the page."""
import datetime
import html.parser as html_parser
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import types
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import iso, v2rec, wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import fleet, observe, view  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402
from tracekit.usage import Prices  # noqa: E402

NOW = datetime.datetime(2026, 11, 28, 14, 0, tzinfo=datetime.timezone.utc).timestamp()
DAY = 86400


SECTIONS = {"T-RM": "deny", "T-NET": "deny", "T-PAY": "ask", "T-FLAG1": "flag", "T-FLAG2": "flag", "TK-Q001": "flag"}


def rules(d):
    return [{"id": i, "reason": "why " + i, "section": SECTIONS.get(i)} for i in d.get("rule_ids") or []]


class Run:
    """The records of one run, each `after` seconds on from `at`."""

    def __init__(self, run, agent, at, final=True, analyzes=None):
        self.id, self.at, self.t, self.recs = run, at, 0, []
        self.add("run.registered", {"agent": {"name": agent}, **({"analyzes": analyzes} if analyzes else {})})
        self.final = final

    def add(self, typ, data, after=1, **top):
        self.t += after
        self.recs.append(v2rec(len(self.recs), typ, data, self.id, ts=iso(self.at + self.t), **top))
        return self

    def call(self, tid, tool, decision="allow", rule_ids=(), ok=None, took=0.5, **top):
        """A decision, and a result `took` seconds later unless `ok` is None."""
        self.add("policy.decision", {"tool_use_id": tid, "tool": tool, "decision": decision, "decision_id": "d-" + tid,
                                     "rule_ids": list(rule_ids), "policy_hash": "sha256:x"}, **top)
        if ok is not None:
            self.add("tool.result", {"tool_use_id": tid, "ok": ok, "output": {}, "decision_id": "d-" + tid,
                                     "duration_ms": 99999}, after=took)
        return self

    def turn(self, xid, model, tokens=(100, 10, 0, 0), **top):
        self.add("model.exchange", {"exchange_id": xid, "phase": "response", "model": model,
                                    "usage": dict(zip(("input_tokens", "output_tokens", "cache_read_tokens",
                                                       "cache_write_tokens"), tokens))}, **top)
        return self

    def summary(self):
        if self.final:
            self.add("run.final", {})
        return fleet.summarize(self.recs, rules)


def runs_of(*rs):
    return {("default", r.id): r.summary() for r in rs}


class Summarize(unittest.TestCase):
    def test_a_call_is_counted_once_in_the_class_it_belongs_to(self):
        r = Run("r1", "claude-code", NOW - 100)
        r.call("a", "Read", ok=True)
        r.call("b", "Bash", ok=False)
        r.call("c", "rm", "deny", ["T-RM"])
        r.call("d", "pay", "ask", ["T-PAY"], ok=False)   # held, then errored: an error that was also held
        r.call("e", "pay", "ask", ["T-PAY"])   # held, never answered
        s = r.summary()
        self.assertEqual([(c[1], c[2]) for c in s["calls"]],
                         [("Read", 0), ("Bash", fleet.ERROR), ("rm", fleet.DENIED), ("pay", fleet.HELD | fleet.ERROR),
                          ("pay", fleet.HELD)])
        self.assertEqual([(m[1], m[2], m[3]) for m in s["marks"]],
                         [("denied", "T-RM", "why T-RM"), ("held", "T-PAY", "why T-PAY"), ("held", "T-PAY", "why T-PAY")])
        out = fleet.build({("default", "r1"): s}, NOW, "7d", "UTC")
        self.assertEqual(out["totals"], {"calls": 5, "held": 2, "denied": 1, "errors": 2})
        [today] = [b for b in out["buckets"] if b["calls"]]
        # the chart's classes add up to the calls: the held-then-errored call is an error there, and a held one in held
        self.assertEqual((today["ok"], today["err"], today["den"], today["hld"]), (1, 2, 1, 1))
        self.assertEqual((today["held"], today["denied"], today["errors"]), (2, 1, 2))   # the tiles' counts

    def test_latency_is_the_signers_own_time_and_never_a_held_call(self):
        r = Run("r1", "a", NOW - 100)
        r.call("a", "Bash", ok=True, took=2.5)
        r.call("b", "pay", "ask", ["T-PAY"], ok=True, took=40)   # a person's wait is no tool's latency
        r.call("c", "Read")   # no result: not in the numbers
        out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC")
        tools = {t["tool"]: t for t in out["tools"]}
        self.assertEqual((tools["Bash"]["p50"], tools["Bash"]["timed"]), (2500, 1))   # not the agent's duration_ms 99999
        self.assertEqual((tools["pay"]["p50"], tools["pay"]["timed"], tools["Read"]["p99"]), (None, 0, None))
        self.assertEqual(out["timed"], 1)

    def test_an_agents_retry_of_a_held_call_is_that_call(self):
        r = Run("r1", "a", NOW - 100)
        r.call("h", "pay", "ask", ["T-PAY"])
        r.add("approval.request", {"approval_id": "apr-1", "rule_ids": ["T-PAY"], "binding": {"tool": "pay",
                                                                                            "tool_call_id": "h"}})
        r.add("approval", {"approval_id": "apr-1", "decision": "approve", "tool_use_id": "h", "approver": "alice"})
        r.call("h2", "pay", "ask", ["T-PAY"], ok=False)   # the retry, a new call id, ran under that approval
        r.add("approval.consumed", {"approval_id": "apr-1", "tool_use_id": "h2"}, tool_call_id="h2")
        s = r.summary()
        self.assertEqual([(c[1], c[2]) for c in s["calls"]], [("pay", fleet.HELD | fleet.ERROR)])

    def test_each_model_turn_counts_once_whatever_signed_it(self):
        r = Run("r1", "a", NOW - 100)
        r.turn("x1", "m", (10, 5, 100, 0))
        r.turn("x1", "m", (10, 5, 100, 0))   # signed twice
        r.turn("x2", "m", (20, 5, 0, 0), source="gateway")
        r.turn("x3", "m", (20, 5, 0, 0), after=10)   # the same counts from the transcript tailer: the gateway's turn
        r.turn("x4", "m", (7, 1, 0, 0), after=1000)
        self.assertEqual([(t[2], t[3], t[4]) for t in r.summary()["tokens"]], [(10, 5, 100), (20, 5, 0), (7, 1, 0)])


class Build(unittest.TestCase):
    def test_days_are_the_persons_and_the_previous_range_is_as_long(self):
        r = Run("r1", "a", NOW - 100)   # 2026-11-28 13:58 UTC
        r.call("a", "Read", ok=True)
        for tz, today in (("UTC", "2026-11-28 00:00"), ("Pacific/Auckland", "2026-11-28 11:00")):   # UTC at its midnight
            out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", tz)
            days = [datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
                    for t in out["range"]["starts"]]
            self.assertEqual((len(days), days[-1], out["range"]["tz"]), (7, today, tz))
            self.assertEqual([b["calls"] for b in out["buckets"]], [0] * 6 + [1])   # today, in that zone
        self.assertEqual(fleet.build({}, NOW, "30d", "Not/AZone")["range"]["tz"], "UTC")
        h = fleet.build({("default", "r1"): r.summary()}, NOW, "24h", "UTC")
        self.assertEqual((len(h["buckets"]), h["range"]["bucket"], h["buckets"][-2]["calls"]), (25, "hour", 1))   # the last 24 hours: its first and last hours partial
        self.assertEqual(h["range"]["since"] - h["range"]["previous"], DAY)

    def test_a_trend_compares_with_the_range_before(self):
        old = Run("r0", "a", NOW - 9 * DAY)
        old.call("a", "Read", ok=True).call("b", "Read", ok=True)
        new = Run("r1", "a", NOW - 100)
        new.call("c", "Read", ok=True)
        out = fleet.build(runs_of(old, new), NOW, "7d", "UTC")
        self.assertEqual((out["totals"]["calls"], out["previous"]["calls"]), (1, 2))

    def test_issues_are_new_ongoing_or_regressed_by_where_they_were_seen(self):
        before, prev, now = Run("r0", "a", NOW - 20 * DAY), Run("r1", "b", NOW - 10 * DAY), Run("r2", "b", NOW - 100)
        for r in (before, now):
            r.call("x", "rm", "deny", ["T-RM"])   # seen before the comparison range, and now: regressed
        for r in (prev, now):
            r.call("y", "pay", "ask", ["T-PAY"])   # seen in the comparison range and now: ongoing
        now.call("z", "Bash", "deny", ["T-NET"])   # first seen now: new
        out = fleet.build(runs_of(before, prev, now), NOW, "7d", "UTC")
        self.assertEqual([(i["rule"], i["kind"], i["status"], i["severity"], i["runs"]["n"]) for i in out["issues"]],
                         [("T-NET", "denied", "new", "high", 1), ("T-RM", "denied", "regressed", "high", 1),
                          ("T-PAY", "held", "ongoing", "med", 1)])
        self.assertEqual(out["issues"][1]["title"], "Denied: why T-RM")
        self.assertEqual([out["names"][i]["id"] for i in out["issues"][1]["examples"]], ["r2"])
        out = fleet.build(runs_of(before, prev, now), NOW, "30d", "UTC")   # all first seen within the longer range
        self.assertEqual({i["rule"]: i["status"] for i in out["issues"]}, {"T-NET": "new", "T-RM": "new", "T-PAY": "new"})

    def test_a_denied_call_is_an_issue_of_the_rule_that_denied_it_not_of_the_flags_and_notes_on_it(self):
        r = Run("r1", "a", NOW - 100)
        r.call("a", "rm", "deny", ["T-FLAG1", "T-RM", "T-FLAG2", "TK-Q001"])
        r.call("b", "pay", "ask", ["T-FLAG1", "T-PAY"])
        r.call("c", "Bash", "ask", ["TK-SHELL-PARSE"])   # an engine check: no section, the only reason
        r.call("d", "Bash", "deny")   # a deny that names no rule
        out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC")
        self.assertEqual(sorted((i["kind"], i["rule"]) for i in out["issues"]),
                         [("denied", "T-RM"), ("denied", "no rule"), ("held", "T-PAY"), ("held", "TK-SHELL-PARSE")])

    def test_signed_findings_are_about_the_run_they_analyze(self):
        run = Run("r1", "coding", NOW - 100)
        run.call("a", "Bash", ok=True)
        find = Run("f1", "tracekit-analyze", NOW - 50, analyzes="r1")
        find.add("review", {"verdict": {"kind": "finding", "rule": "TK-X205", "severity": "high", "title": "T"}})
        runs = runs_of(run, find)
        out = fleet.build(runs, NOW, "7d", "UTC")
        [issue] = out["issues"]
        self.assertEqual((issue["kind"], issue["rule"], issue["agents"], issue["runs"]["n"], out["findings"]),
                         ("finding", "TK-X205", ["coding"], 1, 1))
        self.assertEqual([a["agent"] for a in out["agents"]], ["coding"])   # an analysis run is no agent
        del runs[("default", "r1")]   # the analyzed run is not counted: its findings aren't either
        self.assertEqual(fleet.build(runs, NOW, "7d", "UTC")["issues"], [])

    def test_the_approver_panel_counts_the_holds_both_an_ai_approver_and_a_person_answered(self):
        r = Run("r1", "a", NOW - 100)
        for n, (ai, person) in enumerate((("approve", "approve"), ("reject", "approve"), (None, "approve"),
                                          ("approve", None))):
            r.call(f"c{n}", "pay", "ask", ["T-PAY"])
            r.add("approval.request", {"approval_id": f"apr-{n}", "rule_ids": ["T-PAY"],
                                       "binding": {"tool": "pay", "tool_call_id": f"c{n}"}})
            if ai:
                r.add("approval.suggested", {"approval_id": f"apr-{n}", "decision": ai, "approver_kind": "agent"})
            if person:
                r.add("approval", {"approval_id": f"apr-{n}", "decision": person, "approver": "alice"})
        out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC")
        self.assertEqual((out["approver"]["both"], out["approver"]["agree"], out["approver"]["holds"]), (2, 1, 4))
        self.assertEqual(out["approver"]["rules"], [{"rule": "T-PAY", "reason": "why T-PAY", "n": 2, "agree": 1}])
        self.assertEqual(out["approver"]["disagree"]["n"], 1)
        self.assertEqual(fleet.build({}, NOW, "7d", "UTC")["approver"]["both"], 0)

    def test_cost_is_only_from_a_price_table_and_a_model_with_no_price_has_none(self):
        r = Run("r1", "a", NOW - 100)
        r.turn("x1", "priced-1", (1_000_000, 1_000_000, 0, 0)).turn("x2", "unpriced", (500, 5, 0, 0))
        runs = {("default", "r1"): r.summary()}
        none = fleet.build(runs, NOW, "7d", "UTC")
        self.assertEqual((none["tokens"]["cost"], none["tokens"]["total"], [m["cost"] for m in none["models"]]),
                         (None, 2_000_505, [None, None]))
        prices = Prices({"currency": "EUR", "models": {"priced-*": {"input": 2, "output": 10}}})
        out = fleet.build(runs, NOW, "7d", "UTC", prices)
        self.assertEqual(({m["model"]: (m["cost"], m["priced"]) for m in out["models"]}),
                         {"priced-1": (12.0, True), "unpriced": (None, False)})
        self.assertEqual((out["tokens"]["cost"], out["tokens"]["unpriced"], out["agents"][0]["cost"]), (12.0, 505, 12.0))
        self.assertEqual(out["buckets"][-1]["cost"], 12.0)
        self.assertEqual((out["agents"][0]["tokens"], out["tokens"]["link"]["n"]), (2_000_505, 1))
        r2 = Run("r2", "b", NOW - 90)   # an agent whose only model has no price has no cost, not a zero one
        r2.turn("x3", "unpriced", (50, 5, 0, 0))
        out = fleet.build({**runs, ("default", "r2"): r2.summary()}, NOW, "7d", "UTC", prices)
        self.assertEqual({a["agent"]: (a["cost"], a["unpriced"]) for a in out["agents"]}, {"a": (12.0, 505), "b": (None, 55)})

    def test_agent_cost_and_tokens_compare_with_the_range_before(self):
        prices = Prices({"models": {"m": {"input": 2, "output": 10}}})
        old = Run("old", "steady", NOW - 9 * DAY).turn("o", "m", (1_000_000, 100_000, 0, 0))
        steady = Run("steady", "steady", NOW - 100).turn("s", "m", (2_000_000, 200_000, 0, 0))
        new = Run("new", "new", NOW - 90).turn("n", "m", (500_000, 50_000, 0, 0))
        out = fleet.build(runs_of(old, steady, new), NOW, "7d", "UTC", prices)
        agents = {a["agent"]: a for a in out["agents"]}
        self.assertEqual((agents["steady"]["previous_tokens"], agents["steady"]["previous_cost"]), (1_100_000, 3.0))
        self.assertEqual((agents["new"]["previous_tokens"], agents["new"]["previous_cost"]), (0, None))
        self.assertAlmostEqual(sum(a["cost"] for a in out["agents"]), out["tokens"]["cost"])

    def test_month_uses_the_pages_time_zone_and_projects_to_its_end(self):
        prices = Prices({"models": {"m": {"input": 1}}})

        def turn(run, at):
            return Run(run, "a", at - 2).turn(run, "m", (1_000_000, 0, 0, 0))

        oct31 = datetime.datetime(2026, 10, 31, 12, tzinfo=datetime.timezone.utc).timestamp()
        nov1 = datetime.datetime(2026, 11, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
        nov28 = datetime.datetime(2026, 11, 28, 1, tzinfo=datetime.timezone.utc).timestamp()
        old = datetime.datetime(2026, 10, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
        future = NOW + 1
        runs = runs_of(turn("oct31", oct31), turn("nov1", nov1), turn("nov28", nov28), turn("old", old),
                       turn("future", future))
        utc = fleet.build(runs, NOW, "24h", "UTC", prices)["month"]
        m0 = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc).timestamp()
        self.assertEqual((utc["tokens"], utc["cost"], utc["unpriced"]), (2_000_000, 2.0, 0))
        self.assertNotIn("turns", utc)
        self.assertAlmostEqual(utc["projection"], 2.0 * 30 * DAY / (NOW - m0))
        nz = fleet.build(runs, NOW, "24h", "Pacific/Auckland", prices)["month"]
        self.assertEqual((nz["tokens"], nz["cost"]), (3_000_000, 3.0))

    def test_month_projection_uses_the_calendar_months_real_length(self):
        prices = Prices({"models": {"m": {"input": 5}}})
        for month, days in ((1, 31), (2, 28)):
            now = datetime.datetime(2027, month, 15, 12, tzinfo=datetime.timezone.utc).timestamp()
            at = datetime.datetime(2027, month, 2, tzinfo=datetime.timezone.utc).timestamp()
            turn = Run(f"m{month}", "a", at - 2).turn("x", "m", (1_000_000, 0, 0, 0))
            projection = fleet.build(runs_of(turn), now, "24h", "UTC", prices)["month"]["projection"]
            self.assertAlmostEqual(projection, 5 * days / 14.5)

    def test_month_boundaries_use_the_pages_time_zone_near_utc_midnight(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        now = datetime.datetime(2026, 12, 1, 3, tzinfo=datetime.timezone.utc).timestamp()

        def turn(run, hour):
            at = datetime.datetime(2026, 11, 1, hour, tzinfo=datetime.timezone.utc).timestamp()
            return Run(run, "a", at - 2).turn(run, "m", (1_000_000, 0, 0, 0))

        month = fleet.build(runs_of(turn("outside", 6), turn("inside", 8)), now, "24h",
                            "America/Los_Angeles", prices)["month"]
        self.assertEqual((month["tokens"], month["cost"]), (1_000_000, 1.0))

    def test_month_is_independent_of_range_and_needs_a_day_and_prices_to_project(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        nov2 = datetime.datetime(2026, 11, 2, 1, tzinfo=datetime.timezone.utc).timestamp()
        old = Run("old", "a", nov2 - 2).turn("x", "m", (1_000_000, 0, 0, 0))
        out = fleet.build(runs_of(old), NOW, "24h", "UTC", prices)
        self.assertEqual((out["models"], out["month"]["tokens"], out["month"]["cost"]), ([], 1_000_000, 1.0))
        none = fleet.build(runs_of(old), NOW, "24h", "UTC")
        self.assertEqual((none["month"]["tokens"], none["month"]["cost"], none["month"]["projection"]),
                         (1_000_000, None, None))
        early_now = datetime.datetime(2026, 11, 1, 10, tzinfo=datetime.timezone.utc).timestamp()
        early = Run("early", "a", early_now - 3600).turn("e", "m", (1_000_000, 0, 0, 0))
        month = fleet.build(runs_of(early), early_now, "24h", "UTC", prices)["month"]
        self.assertEqual((month["cost"], month["projection"]), (1.0, None))

        unpriced = Run("unpriced", "a", nov2 - 2).turn("u", "not-in-table", (1_000_000, 0, 0, 0))
        month = fleet.build(runs_of(unpriced), NOW, "24h", "UTC", prices)["month"]
        self.assertEqual((month["tokens"], month["cost"], month["projection"]), (1_000_000, None, None))

    def test_an_agent_named_month_does_not_share_a_turn_counter_with_the_month(self):
        r = Run("r1", "month", NOW - 100).turn("x", "m", (10, 5, 0, 0))
        out = fleet.build(runs_of(r), NOW, "7d", "UTC")
        self.assertEqual(out["agents"][0]["turns"], 1)
        self.assertNotIn("turns", out["month"])

    def test_a_trend_compares_ranges_of_the_same_length_on_steady_traffic(self):
        """A call every 10 minutes, for 70 days: the 7d range is 6 days and the day so far, so the range before it is as
        long as that, not 7 whole days (a trend of -13.7% at half past midnight)."""
        for now in (NOW, NOW - 14 * 3600 - 1800):
            r = Run("r1", "a", now - 70 * DAY)
            for i in range(70 * 144):
                r.recs.append(v2rec(len(r.recs), "policy.decision", {"tool_use_id": f"c{i}", "tool": "Read", "decision": "allow",
                                                                    "decision_id": f"d{i}", "rule_ids": []}, "r1",
                                    ts=iso(now - 70 * DAY + 600 * i)))
            r.recs.append(v2rec(len(r.recs), "tool.result", {"tool_use_id": "c0", "ok": True, "decision_id": "d0"}, "r1",
                                ts=iso(now - 70 * DAY + 1)))
            summary = fleet.summarize(r.recs, rules)
            for span, width in (("24h", 1), ("7d", 7), ("30d", 30)):
                out = fleet.build({("default", "r1"): summary}, now, span, "UTC")
                r_ = out["range"]
                self.assertEqual(r_["since"] - r_["previous"], now - r_["since"], span)
                self.assertLessEqual(abs(out["totals"]["calls"] - out["previous"]["calls"]), 1, span)

    def test_replay_runs_are_listed_and_not_counted_as_agents(self):
        r = Run("r1", "tracekit-why", NOW - 100)
        r.recs[0]["event"]["data"]["replay_of"] = "r0"
        r.call("a", "Read", ok=True)
        a = Run("r2", "claude-code", NOW - 100)
        a.call("b", "Read", ok=True)
        out = fleet.build(runs_of(r, a), NOW, "7d", "UTC")
        self.assertEqual(([x["agent"] for x in out["agents"]], out["totals"]["calls"], out["replays"]["n"]),
                         (["claude-code"], 1, 1))

    def test_the_agents_footer_link_opens_the_runs_the_table_counts(self):
        quiet = Run("r1", "a", NOW - 100)   # a run with no call in the range is still a run of the agent
        busy = Run("r2", "b", NOW - 100)
        busy.call("x", "Read", ok=True)
        out = fleet.build(runs_of(quiet, busy), NOW, "7d", "UTC")
        self.assertEqual((out["links"]["runs"]["n"], sum(a["runs"]["n"] for a in out["agents"]), out["links"]["calls"]["n"]),
                         (2, 2, 1))

    def test_an_approver_pair_is_filed_under_the_ask_rules_of_the_held_call_not_its_flags(self):
        r = Run("r1", "a", NOW - 100)
        r.call("c0", "pay", "ask", ["T-FLAG1", "T-PAY"])
        r.add("approval.request", {"approval_id": "apr-0", "rule_ids": ["T-FLAG1", "T-PAY"],
                                   "binding": {"tool": "pay", "tool_call_id": "c0"}})
        r.add("approval.suggested", {"approval_id": "apr-0", "decision": "approve", "approver_kind": "agent"})
        r.add("approval", {"approval_id": "apr-0", "decision": "approve", "approver": "alice"})
        out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC")
        self.assertEqual([x["rule"] for x in out["approver"]["rules"]], ["T-PAY"])

    @pytest.mark.serial
    def test_turn_matching_is_linear_in_turns_that_share_their_counts(self):
        """16,000 turns with the same usage (an agent can sign them) took 2.8 s, at every checkpoint. The transcript's
        8,000 come first, one a second; the gateway's 8,000 follow, and each joins a transcript turn of the 300 s
        before it, so only the last 300 of the first are joined."""
        r = Run("r1", "a", NOW - 40000)
        for i in range(8000):
            r.turn(f"x{i}", "m", (10, 5, 0, 0), after=1)
        for i in range(8000):
            r.turn(f"g{i}", "m", (10, 5, 0, 0), after=1, source="gateway")
        t0 = time.perf_counter()
        turns = fleet._turns(r.recs)
        self.assertEqual(len(turns), 16000 - 300)
        self.assertLess(time.perf_counter() - t0, 1.0)

    def test_a_turn_joined_by_its_exchange_id_is_not_joined_again_by_its_old_counts(self):
        r = Run("r1", "a", NOW - 1000)
        r.turn("x1", "m", (10, 5, 0, 0))   # the transcript's turn
        r.turn("x1", "m", (12, 5, 0, 0), source="gateway")   # the gateway's counts of the same message differ: it joins by id
        r.turn("x2", "m", (10, 5, 0, 0), source="gateway")   # another message with the first one's counts: its own turn
        self.assertEqual([t[2:4] for t in fleet._turns(r.recs)], [(12, 5), (10, 5)])

    def test_a_link_names_the_runs_it_counts_and_is_bounded(self):
        rs = []
        for i in range(fleet.RUNS_MAX + 5):
            r = Run(f"r{i}", "a", NOW - 100 - i)
            r.call("a", "rm", "deny", ["T-RM"])
            rs.append(r)
        out = fleet.build(runs_of(*rs), NOW, "7d", "UTC")
        link = out["links"]["denied"]
        self.assertEqual((link["n"], len(link["runs"]), out["names"][link["runs"][0]]["id"]), (fleet.RUNS_MAX + 5, fleet.RUNS_MAX, "r0"))


def agent_run(run, calls, at, agent="claude-code", final=True):
    """A run of `calls` Read calls, one model turn and one file change, 200 seconds from its first record to its last."""
    r = Run(run, agent, at, final=False)
    for i in range(calls):
        r.call(f"c{i}", "Read", ok=True, took=0)
    r.turn("x", "m").add("ext", {"name": "workspace.effect", "changes": [{"op": "modified"}]})
    if final:
        r.add("run.final", {}, after=201 - r.t)
    return r


class Usual(unittest.TestCase):
    def test_a_run_far_past_its_agents_range_is_marked_on_that_measure_and_no_other(self):
        base = [agent_run(f"b{i}", 3 + i % 3, NOW - (20 - i) * DAY) for i in range(10)]   # 3 to 5 calls
        out = fleet.usual(runs_of(*base, agent_run("big", 30, NOW - DAY)), ("default", "big"))
        rows = {x["measure"]: x for x in out["measures"]}
        self.assertEqual([m for m, x in rows.items() if x["outside"]], ["calls"])
        self.assertEqual((rows["calls"]["value"], rows["calls"]["low"], rows["calls"]["median"], rows["calls"]["high"],
                          rows["calls"]["outside"]), (30, 3, 4, 5, "above"))
        self.assertEqual({m: x["value"] for m, x in rows.items()},
                         {"calls": 30, "held": 0, "denied": 0, "errors": 0, "files": 1, "tokens": 110, "duration": 200})
        self.assertEqual((out["agent"], len(out["runs"]), out["runs"][0]), ("claude-code", 10, "b9"))   # newest first
        # an ordinary run of the same agent is marked on nothing
        ordinary = fleet.usual(runs_of(*base, agent_run("ok", 4, NOW - DAY)), ("default", "ok"))
        self.assertFalse([x for x in ordinary["measures"] if x["outside"]])

    def test_under_five_runs_there_is_no_range(self):
        base = [agent_run(f"b{i}", 3, NOW - (9 - i) * DAY) for i in range(4)]
        out = fleet.usual(runs_of(*base, agent_run("big", 900, NOW - DAY)), ("default", "big"))
        self.assertEqual(len(out["runs"]), 4)
        self.assertEqual({(x["median"], x["low"], x["high"], x["outside"]) for x in out["measures"]},
                         {(None, None, None, None)})
        # the fifth makes one: from 5 to 9 runs the range is what they spanned, and a run past it is not marked
        out = fleet.usual(runs_of(*base, agent_run("b4", 7, NOW - 2 * DAY), agent_run("big", 900, NOW - DAY)),
                          ("default", "big"))
        calls = out["measures"][0]
        self.assertEqual((calls["n"], calls["low"], calls["high"], calls["outside"]), (5, 3, 7, None))
        # the mark comes with the tenth run: 9 runs are still too few
        ten = [agent_run(f"t{i}", 3 + i % 5, NOW - (20 - i) * DAY) for i in range(10)]
        for n, big, small in ((9, None, None), (10, "above", "below")):
            for v, mark in ((900, big), (0, small)):
                out = fleet.usual(runs_of(*ten[:n], agent_run("me", v, NOW - DAY)), ("default", "me"))
                self.assertEqual((out["measures"][0]["n"], out["measures"][0]["outside"]), (n, mark))

    def test_a_run_with_no_model_turn_has_no_token_count_not_0(self):
        def quiet(run, at):   # 3 calls and no model turn: an app that does not report them
            r = Run(run, "claude-code", at)
            for i in range(3):
                r.call(f"c{i}", "Read", ok=True, took=0)
            return r

        base = [agent_run(f"b{i}", 3, NOW - (20 - i) * DAY) for i in range(10)] + [quiet("q", NOW - 2 * DAY)]
        out = fleet.usual(runs_of(*base, quiet("me", NOW - DAY)), ("default", "me"))
        rows = {x["measure"]: x for x in out["measures"]}
        self.assertEqual((rows["tokens"]["value"], rows["tokens"]["n"], rows["tokens"]["outside"]), (None, 10, None))
        self.assertEqual((rows["calls"]["value"], rows["calls"]["n"]), (3, 11))   # its other measures still count
        # a run with turns is compared only against the runs that recorded tokens
        out = fleet.usual(runs_of(*base, agent_run("me", 3, NOW - DAY)), ("default", "me"))
        self.assertEqual([(x["value"], x["n"], x["median"]) for x in out["measures"] if x["measure"] == "tokens"],
                         [(110, 10, 110)])

    def test_the_baseline_is_the_agents_earlier_final_runs_of_its_tenant(self):
        base = [agent_run(f"b{i}", 3, NOW - (30 - i) * DAY) for i in range(fleet.USUAL_RUNS + 3)]
        others = [agent_run("later", 3, NOW - 100), agent_run("other", 3, NOW - 5 * DAY, agent="codex"),
                  agent_run("open", 3, NOW - 4 * DAY, final=False),
                  Run("why", "claude-code", NOW - 3 * DAY, analyzes="b0")]
        runs = runs_of(*base, *others, agent_run("me", 3, NOW - DAY))
        runs["acme", "elsewhere"] = agent_run("elsewhere", 3, NOW - 2 * DAY).summary()
        out = fleet.usual(runs, ("default", "me"))
        self.assertEqual(out["runs"], [f"b{i}" for i in range(fleet.USUAL_RUNS + 2, 2, -1)])   # the last 20 before it
        self.assertIsNone(fleet.usual(runs, ("default", "why")))   # a findings run is no agent's run
        self.assertIsNone(fleet.usual(runs, ("default", "missing")))

    def test_a_run_that_failed_verification_is_never_in_the_range(self):
        k = lambda i: ("default", f"r{i}")   # noqa: E731
        good = {k(i): agent_run(f"r{i}", 3, NOW - (9 - i) * DAY).summary() for i in range(5)}
        bad = agent_run("r5", 900, NOW - 3 * DAY).summary()
        me = agent_run("r6", 3, NOW - DAY).summary()
        feed = types.SimpleNamespace(
            lock=threading.Lock(), fleet_runs={**good, k(5): bad, k(6): me}, fleet_found={},
            runs={**{x: {"count": s["count"], "failed": None} for x, s in good.items()},
                  k(5): {"count": bad["count"], "failed": "FAILED"}, k(6): {"count": me["count"], "failed": None}},
            verify=lambda: (0, [], None), checking=lambda: 0)
        feed.fleet_state = lambda: view.StoreFeed.fleet_state(feed)
        page = fleet.Page(feed)
        out = json.loads(page.usual("default", "r6"))
        self.assertNotIn("r5", out["runs"])
        self.assertEqual(out["measures"][0]["high"], 3)
        self.assertEqual([x["id"] for x in out["not_counted"]["failed"]], ["r5"])
        self.assertEqual(out["unchecked"], 0)
        self.assertIsNone(page.usual("default", "r5"))   # nor is it compared itself

    def test_file_changes_count_each_listed_change_and_those_past_the_list_once(self):
        r = Run("r1", "a", NOW - 100)
        r.add("ext", {"name": "workspace.effect", "changes": [{"op": "created"}, {"op": "modified"}], "more": 3})
        r.add("ext", {"name": "workspace.effect", "changes": [{"op": "deleted"}, {"op": "?"}], "more": 0})
        self.assertEqual(r.summary()["files"], 6)
        self.assertIsNone(Run("r2", "a", NOW - 100).summary()["files"])   # no look recorded: not 0


POLICY = """description: fleet test
deny:
  - {id: T-RM, tool: rm, pattern: '^', reason: deleting files}
ask:
  - {id: T-PAY, tool: pay, pattern: '^', reason: paying money}
flag:
  - {id: T-PATH, tool: rm, pattern: path, reason: a path}
"""
TOKEN = "fleet-" + "t" * 32
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SESSION = {"Cookie": "tracekit_observe=1.s"}   # a sign-in's cookie, not the token's


class Zones(unittest.TestCase):
    def test_only_a_zone_this_machine_has_under_that_name_is_used_and_the_cache_stays_small(self):
        for name in ("utc", "europe/london", "Europe/London ", '"><x>', "Etc/../UTC", "A" * 5000):
            self.assertEqual(fleet._tz(name)[1], "UTC", name)
        self.assertEqual(fleet._tz("Europe/London")[1], "Europe/London")
        feed = types.SimpleNamespace(fleet_state=lambda: ({}, {"chain": True, "failed": [], "pending": [], "unread": [],
                                                              "unchecked": 0}))
        page = fleet.Page(feed, ttl=0.05)
        for span in fleet.RANGES:
            for name in ("UTC", "utc", "Utc", "Europe/London", "europe/london", "x" * 100, "Asia/Kolkata"):
                page(span, name)   # (not an old alias like Asia/Calcutta: newer Debian tzdata moves those out)
        self.assertLessEqual(len(page.kept), len(fleet.RANGES) * 3)
        self.assertEqual(sorted({k[1] for k in page.kept}), ["Asia/Kolkata", "Europe/London", "UTC"])
        time.sleep(0.1)
        page("7d", "UTC")
        self.assertEqual(list(page.kept), [("7d", "UTC")])   # what is older than the ttl is gone

    def test_page_reuses_answer_until_fleet_version_changes_or_ttl_passes(self):
        calls = [0]
        now = [100.0]
        feed = types.SimpleNamespace(
            fleet_version=1,
            fleet_state=lambda: (calls.__setitem__(0, calls[0] + 1) or {},
                                 {"chain": True, "failed": [], "pending": [], "unread": [], "unchecked": 0}))
        page = fleet.Page(feed)
        self.assertEqual(page.ttl, 60)
        with mock.patch.object(fleet.time, "monotonic", side_effect=lambda: now[0]):
            b1 = page("7d", "UTC")
            self.assertEqual(calls[0], 1)
            now[0] = 130.0
            self.assertEqual(page("7d", "UTC"), b1)   # unchanged within ttl: reused without calling fleet_state
            self.assertEqual(calls[0], 1)
            page("24h", "UTC")
            self.assertEqual(calls[0], 2)
            self.assertEqual(sorted(page.kept), [("24h", "UTC"), ("7d", "UTC")])
            # a store change bumps fleet_version: rebuilds immediately and drops stale spans
            feed.fleet_version = 2
            now[0] = 135.0
            page("7d", "UTC")
            self.assertEqual(calls[0], 3)
            self.assertEqual(list(page.kept), [("7d", "UTC")])
            # once the 60 s reuse limit passes, rebuilds so range edges follow the clock
            now[0] = 195.0
            page("7d", "UTC")
            self.assertEqual(calls[0], 4)
            # ttl=0 never reuses
            page0 = fleet.Page(feed, ttl=0)
            page0("7d", "UTC")
            page0("7d", "UTC")
            self.assertEqual(calls[0], 6)
            self.assertEqual(page0.kept, {})


class Findings(unittest.TestCase):
    def test_the_viewers_findings_of_a_run_survive_its_next_summary(self):
        k = ("default", "r1")
        finding = (NOW - 5, "TK-X205", "high", "said it ran tests")
        summary = lambda: {"count": 5, "findings": []}   # noqa: E731
        feed = types.SimpleNamespace(lock=threading.Lock(), fleet_runs={k: summary()}, fleet_found={k: [finding]},
                                     runs={k: {"count": 5, "failed": None}}, verify=lambda: (0, [], None),
                                     checking=lambda: 0)
        self.assertEqual(view.StoreFeed.fleet_state(feed)[0][k]["findings"], [finding])
        feed.fleet_runs[k] = summary()   # the run is summarized again at its next checkpoint
        self.assertEqual(view.StoreFeed.fleet_state(feed)[0][k]["findings"], [finding])


class Prices_(unittest.TestCase):
    def test_a_bad_price_table_fails_at_startup_and_v1_views_take_none(self):
        d = tmpdir(self)
        ok = os.path.join(d, "ok.json")
        # a string price; "per": 0, which divides by zero; NaN and Infinity, which would reach the page's JSON
        bads = [{"models": {"m": {"input": "abc"}}}, {"per": 0, "models": {"m": {"input": 1}}},
                {"models": {"m": {"input": float("nan")}}}, {"models": {"m": {"output": float("inf")}}}]
        for i, body in enumerate(bads + [{"models": {"m": {"input": 1}}}]):
            with open(os.path.join(d, f"bad{i}.json") if i < len(bads) else ok, "w") as f:
                json.dump(body, f)
        with mock.patch.object(view, "server", side_effect=OSError("not refused")):   # a viewer that started would serve on
            for i in range(len(bads)):
                with self.subTest(table=bads[i]):
                    self.assertEqual(view.main(["--data-dir", d, "--prices", os.path.join(d, f"bad{i}.json")]), 2)
            self.assertEqual(view.main(["--ledger", "--prices", ok]), 2)
            self.assertEqual(view.main(["--bundle", ok, "--prices", ok]), 2)


class NotCounted(unittest.TestCase):
    def test_a_run_counts_only_while_its_summary_is_of_its_verified_records(self):
        """A summary kept from an earlier check is never added up: the run grew past it, is waiting for a re-check
        after a store change, or failed since."""
        k = lambda i: ("default", f"r{i}")   # noqa: E731
        feed = types.SimpleNamespace(
            lock=threading.Lock(), fleet_runs={k(i): {"count": 5, "findings": []} for i in range(5)}, fleet_found={},
            runs={k(0): {"count": 5, "failed": None}, k(1): {"count": 7, "failed": None},
                  k(2): {"count": 5, "failed": None, "again": 3}, k(3): {"count": 5, "failed": "FAILED"},
                  k(4): {"count": 0, "failed": None}},
            verify=lambda: (0, [], None), checking=lambda: 0)
        ok, rest = view.StoreFeed.fleet_state(feed)
        self.assertEqual(list(ok), [k(0)])
        self.assertEqual(([x["id"] for x in rest["failed"]], [x["id"] for x in rest["pending"]],
                          [x["id"] for x in rest["unread"]]), (["r3"], ["r4"], ["r1"]))


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "no Unix sockets")
class Store(unittest.TestCase):
    """The page's data and API over a real signer's store: a run with a held call a person answered, a denied call, an
    errored call and model turns; another agent's run still open; and a run whose record is edited afterwards."""

    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        d = tmpdir(self)
        with open(os.path.join(d, "policy.yaml"), "w") as f:
            f.write(POLICY)
        self.cfg = {"data_dir": os.path.join(d, "data"), "socket": os.path.join(d, "s.sock"), "grace_s": 0,
                    "approvals": {"self_approval": "allow"}, "policy": os.path.join(d, "policy.yaml")}
        self.service = svc.open_service(self.cfg)
        self.addCleanup(self.service.close)
        for srv in svc.serve(self.cfg, self.service):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.client = Client(self.cfg["socket"])
        self.addCleanup(self.client.close)

    def hold(self, run, tcid, answer="approve"):
        self.assertEqual(run.decide(tcid, "pay", {"cents": 5})["decision"], "ask")
        aid = run.call("approval_request", tool_call_id=tcid)["approval_id"]
        self.client.call("approval_decide", {"approval_id": aid, "decision": answer})

    def settled(self, run=None):
        storage = self.service.log.storage
        self.assertTrue(wait_for(
            lambda: (run is None or list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] == "run.final")
            and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))

    def finish(self, run):
        run.close()
        self.settled(run)

    def build_store(self):
        self.bad = self.client.run(agent="cursor")
        self.bad.decide("b1", "Read", {"file_path": "a"})
        self.bad.complete("b1")
        self.finish(self.bad)
        self.main = self.client.run(agent="claude-code")
        self.main.decide("a1", "Read", {"file_path": "a"})
        time.sleep(0.3)
        self.main.complete("a1")
        self.main.decide("a2", "Bash", {"command": "false"})
        self.main.complete("a2", status="error", error="boom")
        self.assertEqual(self.main.decide("a3", "rm", {"path": "x"})["decision"], "deny")
        self.hold(self.main, "a4")
        for n, usage in enumerate(({"input_tokens": 1000, "output_tokens": 100},
                                   {"input_tokens": 500, "output_tokens": 50})):
            self.main.call("model_event", provider="anthropic", model="priced-1", phase="response",
                           exchange_id=f"x{n}", usage=usage)
        self.finish(self.main)
        self.open = self.client.run(agent="codex")
        self.open.decide("c1", "Read", {"file_path": "a"})
        self.open.complete("c1")
        self.settled()

    def edit_run(self, run_id):
        """With the signer stopped, change the time of a decision of the run and keep its stored hash."""
        self.service.close()
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            rec = json.loads(line)
            if rec["event"]["run_id"] == run_id and rec["event"]["type"] == "policy.decision":
                rec["event"]["ts"] = "2026-01-01T00:00:00.000000Z"
                lines[i] = json.dumps(rec, separators=(",", ":"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def feed(self, prices=None, verified=3):
        feed = view.StoreFeed(self.cfg)
        self.addCleanup(feed.close)
        feed.fleet = fleet.Page(feed, prices, "prices.json" if prices else None, ttl=0)
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == verified and not feed.checking(), 30))
        return feed

    def serve(self, feed, **kw):
        srv = view.server(feed, "127.0.0.1", 0, TOKEN, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)

    def get(self, c, path, headers=AUTH):
        c.request("GET", path, headers=headers)
        r = c.getresponse()
        body = r.read()
        return r.status, json.loads(body) if r.status == 200 else body

    def test_the_page_counts_verified_runs_and_lists_the_rest(self):
        self.build_store()
        self.edit_run(self.bad.run_id)
        status, out = self.get(self.serve(self.feed(verified=2)), "/api/fleet?range=7d&tz=UTC")
        self.assertEqual(status, 200)
        # the open run's Read, and the main run's Read, Bash (errored), rm (denied) and pay (held): not the edited run's
        # Read, nor the runs before the range
        self.assertEqual(out["totals"], {"calls": 5, "held": 1, "denied": 1, "errors": 1})
        self.assertEqual({a["agent"]: a["calls"] for a in out["agents"]}, {"claude-code": 4, "codex": 1})
        self.assertEqual(out["seal"]["runs"], 2)
        self.assertEqual([x["id"] for x in out["not_counted"]["failed"]], [self.bad.run_id])
        self.assertEqual((out["not_counted"]["pending"], out["open"]["n"]), ([], 1))   # the codex run: not final yet
        tools = {t["tool"]: t for t in out["tools"]}
        self.assertTrue(300 <= tools["Read"]["p99"] < 5000)   # the signer's own times: the main run's Read took 0.3 s
        self.assertEqual(tools["Bash"]["timed"], 1)
        self.assertEqual([m["model"] for m in out["models"]], ["priced-1"])
        self.assertEqual((out["models"][0]["tokens"], out["tokens"]["cost"]), ([1500, 150, 0, 0], None))
        self.assertEqual({(i["rule"], i["status"]) for i in out["issues"]}, {("T-RM", "new"), ("T-PAY", "new")})

    def test_a_flag_is_no_issue_when_the_viewer_reads_the_policy_from_the_signers_data_dir(self):
        """The rm call is denied by T-RM and flagged by T-PATH. A viewer started with --data-dir alone (no policy file)
        read the policy the signer kept, so T-PATH stays a flag; without it every rule on the call was a deny."""
        self.build_store()
        self.service.close()
        cfg = {"data_dir": self.cfg["data_dir"]}
        feed = view.StoreFeed(cfg)
        self.addCleanup(feed.close)
        feed.fleet = fleet.Page(feed, ttl=0)
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == 3 and not feed.checking(), 30))
        _, out = self.get(self.serve(feed), "/api/fleet")
        self.assertEqual({(i["kind"], i["rule"]) for i in out["issues"]}, {("denied", "T-RM"), ("held", "T-PAY")})

    def test_cost_shows_with_a_price_table(self):
        self.build_store()
        prices = Prices({"models": {"priced-*": {"input": 2, "output": 10}}})
        _, out = self.get(self.serve(self.feed(prices)), "/api/fleet")
        self.assertAlmostEqual(out["tokens"]["cost"], 1500 * 2e-6 + 150 * 10e-6)
        self.assertEqual(out["prices"], {"source": "prices.json", "currency": "USD", "models": 1})

    def test_a_runs_usual_range_is_over_the_verified_runs_of_its_agent(self):
        self.build_store()
        self.edit_run(self.bad.run_id)
        c = self.serve(self.feed(verified=2))
        status, out = self.get(c, f"/api/usual?tenant=default&run={self.main.run_id}")
        self.assertEqual((status, out["agent"], out["runs"]), (200, "claude-code", []))   # its agent's only run
        self.assertEqual({x["measure"]: x["value"] for x in out["measures"]}["calls"], 4)
        self.assertEqual([x["id"] for x in out["not_counted"]["failed"]], [self.bad.run_id])
        self.assertEqual(self.get(c, f"/api/usual?tenant=default&run={self.bad.run_id}")[0], 404)   # failed: not compared
        self.assertEqual(self.get(c, f"/api/usual?tenant=acme&run={self.main.run_id}")[0], 404)
        self.assertEqual(self.get(c, "/api/usual?run=x")[0], 400)
        self.assertEqual(self.get(c, f"/api/usual?tenant=default&run={self.main.run_id}", SESSION)[0], 401)

    def test_every_request_needs_the_viewers_token_not_a_sign_in(self):
        self.build_store()
        feed = self.feed()
        c = self.serve(feed)
        self.assertEqual([self.get(c, "/api/fleet", h)[0] for h in ({}, SESSION, AUTH)], [401, 401, 200])
        login = mock.Mock(redirect_uri="http://127.0.0.1/callback")
        login.tenant.return_value = "acme"
        c = self.serve(feed, login=login)
        self.assertEqual(self.get(c, "/api/fleet", SESSION)[0], 403)
        self.assertTrue(self.get(c, "/api/snapshot")[1]["fleet"])
        self.assertNotIn("fleet", self.get(c, "/api/snapshot", SESSION)[1])

    def test_cached_page_reuses_when_idle_and_rebuilds_when_a_new_run_verifies(self):
        self.build_store()
        feed = view.StoreFeed(self.cfg)
        self.addCleanup(feed.close)
        feed.fleet = fleet.Page(feed)   # default 60 s reuse limit
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == 3 and not feed.checking(), 30))
        c = self.serve(feed)
        orig = feed.fleet_state
        builds = [0]

        def counted():
            builds[0] += 1
            return orig()

        feed.fleet_state = counted
        status1, out1 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status1, builds[0], out1["totals"]["calls"]), (200, 1, 6))
        # an idle refresh with no store change keeps fleet_version steady and reuses the cached answer
        ver = feed.fleet_version
        feed.refresh()
        self.assertEqual(feed.fleet_version, ver)
        status2, out2 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status2, builds[0], out2), (200, 1, out1))
        # a newly verified run bumps fleet_version and shows up on the very next /api/fleet within the ttl
        extra = self.client.run(agent="gemini")
        extra.decide("g1", "Read", {"file_path": "b"})
        extra.complete("g1")
        self.finish(extra)
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == 4 and not feed.checking(), 30))
        self.assertGreater(feed.fleet_version, ver)
        status3, out3 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status3, builds[0], out3["totals"]["calls"]), (200, 2, 7))
        self.assertIn("gemini", {a["agent"] for a in out3["agents"]})
        # marking a run for re-checking or stopping verification invalidates the cached answer at once
        feed.close()   # stop the watcher before mutating its state directly so it cannot race the assertions
        ver2 = feed.fleet_version
        feed._again({("default", extra.run_id)})
        self.assertGreater(feed.fleet_version, ver2)
        ver3 = feed.fleet_version
        feed._set_stopped("store unreadable")
        self.assertGreater(feed.fleet_version, ver3)
        status4, out4 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status4, builds[0], out4["seal"]["chain"]), (200, 3, False))

    def test_poll_between_listing_and_verification_rebuilds_when_run_verifies(self):
        """A /api/fleet poll after a new run is listed and before it verifies caches 'unchecked'; _verify's own
        fleet_version bump must invalidate that cache so the next poll shows the verified run within the 60 s limit."""
        self.build_store()
        feed = view.StoreFeed(self.cfg)
        self.addCleanup(feed.close)
        feed.fleet = fleet.Page(feed)   # default 60 s reuse limit
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == 3 and not feed.checking(), 30))
        feed.close()   # drive refresh() deterministically so the poll lands between listing and _verify
        c = self.serve(feed)

        extra = self.client.run(agent="gemini")
        extra.decide("g1", "Read", {"file_path": "b"})
        extra.complete("g1")
        self.finish(extra)

        feed.pace = time.monotonic() + 3600   # list the new run without verifying it yet
        feed.refresh()
        status1, out1 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status1, out1["not_counted"]["unchecked"], out1["totals"]["calls"]), (200, 1, 6))
        self.assertNotIn("gemini", {a["agent"] for a in out1["agents"]})

        ver_listed = feed.fleet_version
        feed.pace = 0
        feed.refresh()   # listed is unchanged; only _verify's bump can invalidate the cached answer
        status2, out2 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status2, out2["not_counted"]["unchecked"], out2["totals"]["calls"]), (200, 0, 7))
        self.assertIn("gemini", {a["agent"] for a in out2["agents"]})
        self.assertGreater(feed.fleet_version, ver_listed)

    def test_poll_between_listing_and_verification_rebuilds_when_run_fails_verification(self):
        """A /api/fleet poll before a bad run finishes verifying sees an 'all clear' seal; _verify's bump on failure
        must invalidate the cache so the next poll lists the failed run and flips the seal."""
        self.build_store()
        feed = view.StoreFeed(self.cfg)
        self.addCleanup(feed.close)
        feed.fleet = fleet.Page(feed)   # default 60 s reuse limit
        self.assertTrue(wait_for(lambda: len(feed.fleet_runs) == 3 and not feed.checking(), 30))
        feed.close()   # drive refresh() deterministically so the poll lands between listing and _verify
        c = self.serve(feed)

        bad2 = self.client.run(agent="gemini")
        bad2.decide("b2", "Read", {"file_path": "b"})
        bad2.complete("b2")
        self.finish(bad2)
        self.edit_run(bad2.run_id)

        feed.pace = time.monotonic() + 3600   # list bad2 without verifying it yet
        feed.refresh()
        status1, out1 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status1, out1["not_counted"]["unchecked"], out1["not_counted"]["failed"], out1["seal"]["chain"]),
                         (200, 1, [], True))

        ver_listed = feed.fleet_version
        feed.pace = 0
        feed.refresh()   # listed is unchanged; only _verify's bump on failure can invalidate the cached answer
        status2, out2 = self.get(c, "/api/fleet?range=7d&tz=UTC")
        self.assertEqual((status2, out2["not_counted"]["unchecked"], out2["seal"]["chain"]), (200, 0, False))
        self.assertEqual([x["id"] for x in out2["not_counted"]["failed"]], [bad2.run_id])
        self.assertGreater(feed.fleet_version, ver_listed)


class Page(unittest.TestCase):
    NAMES = ["esc", "plural", "fmtD", "fmtDur", "WFMODELS", "wfModelMark", "tipTicks", "fmtInt", "fmtTok", "fleetUsd", "fleetMs",
             "fleetLabel", "renderFleetPage"]

    def render(self, data, prices=True):
        from test_view import page_js
        from test_view_ui import needs_node
        needs_node(self)
        return json.loads(page_js(self.NAMES, """
            const html = {}, $ = id => html[id] ??= { textContent: "" }, put = (id, h) => { html[id] = h; };
            let PAGE = "fleet", FLEETON = true, FLEET = %s, FLEETERR = "", FLEETRANGE = "7d", FLEETASKED = "7d", fleetKey = null, FLINKS = [], RUNFILTER = null;
            const loadFleet = () => {}; renderFleetPage();
            process.stdout.write(JSON.stringify({ html: html.fleetp, links: FLINKS, sum: $("fleetsum").textContent }));""" % json.dumps(data)))

    def test_the_page_draws_the_apis_numbers_and_its_links_name_runs(self):
        r = Run("r1", "claude-code", NOW - 100)
        r.call("a", "Read", ok=True).call("b", "rm", "deny", ["T-RM"]).call("c", "pay", "ask", ["T-PAY"], ok=False)
        r.turn("x1", "claude-opus-5", (1000, 100, 0, 0))
        out = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC", Prices({"models": {"claude-*": {"input": 5, "output": 25}}}))
        out.update(not_counted={"failed": [{"id": "bad1", "tenant": "default", "why": "x"}], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                   prices={"source": "p.json", "currency": "USD", "models": 1})
        got = self.render(out)
        for text in ("Denied: why T-RM", "claude-code", "claude-opus-5", "$0.0075", "1 run failed verification", "p.json",
                     "1 run verified · 8 signed records · chain ok", "No AI approver decisions"):
            self.assertIn(text, got["html"])
        self.assertEqual(got["sum"].split(" · ")[:2], ["1 agent", "1 run"])
        # every link carries run ids the API named, and the failed runs' own
        self.assertTrue(got["links"])
        self.assertIn(["bad1"], [x["ids"] for x in got["links"]])
        self.assertTrue(all(i in {"r1", "bad1"} for x in got["links"] for i in x["ids"]))
        # without a price table the page says so and shows no dollars
        out["prices"] = None
        none = fleet.build({("default", "r1"): r.summary()}, NOW, "7d", "UTC")
        out.update({k: none[k] for k in ("tokens", "models", "agents", "buckets")})
        text = self.render(out)["html"]
        self.assertIn("no price table", text)
        self.assertNotIn("$", text)

    def usual(self, d, fleet_on=True):
        from test_view import page_js
        from test_view_ui import needs_node
        needs_node(self)
        return page_js(["esc", "plural", "fmtDur", "fmtInt", "UNAME", "usualHtml"], """
            const FLEETON = %s, r = { id: "big", agent: "claude-code", records: 9 }, USUAL = new Map([["big", { sig: 9, st: "ready", d: %s, at: Date.now() }]]), USUALAGAIN = 5000;
            const loadUsual = () => { throw new Error("asked again"); };
            process.stdout.write(usualHtml(r));""" % (json.dumps(fleet_on), json.dumps(d)))

    def test_the_run_review_shows_where_a_run_sits_against_its_agents_usual_range(self):
        base = [agent_run(f"b{i}", 3 + i % 3, NOW - (20 - i) * DAY) for i in range(10)]
        runs = runs_of(*base, agent_run("big", 30, NOW - DAY))
        d = dict(fleet.usual(runs, ("default", "big")), not_counted={"failed": [{"id": "x", "tenant": "default"}],
                                                                     "pending": [], "unread": []})
        html = self.usual(d)
        for text in ("USUAL RANGE · RUNS REGISTERED AS CLAUDE-CODE", "30 calls · usually 3 to 5 calls (median 4) · ABOVE IT",
                     "0 errors · always 0 errors", "1 file change · always 1 file change", "3m20 · always 3m20",
                     "last 10 final runs", "not counted: 1 run of this tenant", "never holds or denies a call"):
            self.assertIn(text, html)
        self.assertEqual(html.count("ABOVE IT"), 1)
        # from 5 to 9 runs: what those runs spanned, not "usually"
        few = dict(fleet.usual(runs_of(*base[:6], agent_run("big", 30, NOW - DAY)), ("default", "big")),
                   not_counted={"failed": [], "pending": [], "unread": []})
        html = self.usual(few)
        self.assertIn("30 calls · the last 6 runs ranged from 3 to 5 calls", html)
        self.assertIn("110 tokens · each of the last 6 runs: 110 tokens", html)
        self.assertNotIn("ABOVE IT", html)   # under 10 runs no mark
        # a run with no model turn: no token count recorded, not "0 tokens"
        rows = [dict(x, value=None, outside=None) if x["measure"] == "tokens" else x for x in d["measures"]]
        html = self.usual(dict(d, measures=rows))
        self.assertIn("no token counts recorded for this run", html)
        self.assertNotIn("tokens ·", html)   # no number and no range on its line
        few["runs"] = few["runs"][:3]
        self.assertIn("Not enough runs: 3 of the 5 needed", self.usual(few))
        self.assertIn("still checking 2 runs: the range can change", self.usual(dict(few, unchecked=2)))
        self.assertEqual(self.usual(d, fleet_on=False), "")   # no FLEET (a sign-in, or no store): no block

    def test_month_projection_and_agent_cost_trend_are_plain_on_the_page(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        old = Run("old", "a", NOW - 9 * DAY).turn("o", "m", (1_000_000, 0, 0, 0))
        now = Run("now", "a", NOW - 100).turn("n", "m", (2_000_000, 0, 0, 0)).turn("u", "unpriced", (12_000, 0, 0, 0))
        runs = runs_of(old, now)

        def ready(out, has_prices):
            out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                       seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                       prices={"source": "p.json", "currency": "USD", "models": 1} if has_prices else None)
            return out

        html = self.render(ready(fleet.build(runs, NOW, "7d", "UTC", prices), True))["html"]
        self.assertIn("At this rate, about $", html)
        self.assertIn("by 30 Nov", html)
        self.assertIn("days so far, not a bill", html)
        month_html = html.split("This month", 1)[1].split("By model", 1)[0]
        self.assertIn("12.0K tokens have no price, so neither figure counts them.", month_html)
        self.assertNotIn("+ 12.0K tokens with no price", month_html)
        self.assertIn('class="mtd"', html)
        self.assertTrue(any(x in html for x in ("▲", "▼", "new")))
        text = self.render(ready(fleet.build(runs, NOW, "7d", "UTC"), False))["html"]
        self.assertIn("tokens only: pass --prices FILE for cost",
                      text.split("This month", 1)[1].split("By model", 1)[0])
        self.assertIn("Agents used 2.01M tokens in the last 7 days.", text)
        self.assertNotIn("$", text)
        self.assertNotIn("change in tokens", text)
        self.assertNotIn("% tokens", text)
        early_now = datetime.datetime(2026, 11, 1, 10, tzinfo=datetime.timezone.utc).timestamp()
        early = Run("early", "a", early_now - 3600).turn("e", "m", (1_000_000, 0, 0, 0))
        early_html = self.render(ready(fleet.build(runs_of(early), early_now, "24h", "UTC", prices), True))["html"]
        self.assertIn("Too early to project", early_html)

    def test_agent_cost_trends_fall_back_to_tokens_when_either_cost_is_missing(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        runs = runs_of(
            Run("ao", "a", NOW - 9 * DAY).turn("ao", "unpriced", (1_000_000, 0, 0, 0)),
            Run("an", "a", NOW - 100).turn("an", "m", (2_000_000, 0, 0, 0)),
            Run("bo", "b", NOW - 9 * DAY).turn("bo", "m", (1_000_000, 0, 0, 0)),
            Run("bn", "b", NOW - 100).turn("bn", "unpriced", (2_000_000, 0, 0, 0)))
        out = fleet.build(runs, NOW, "7d", "UTC", prices)
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                   prices={"source": "p.json", "currency": "USD", "models": 1})
        agent_html = self.render(out)["html"].split("By agent · vs the range before", 1)[1].split("total ", 1)[0]
        self.assertEqual(agent_html.count("▲ +100.0% tokens"), 2)
        self.assertEqual(agent_html.count('title="change in tokens; no price for this agent\'s models"'), 2)
        self.assertNotIn("new", agent_html)
        self.assertNotIn("▼ −100.0%", agent_html)

    def test_token_fallback_trends_name_tokens_for_rises_and_falls(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        runs = runs_of(
            Run("ao", "a", NOW - 9 * DAY).turn("ao", "unpriced", (100, 0, 0, 0)),
            Run("an", "a", NOW - 100).turn("an", "m", (115, 0, 0, 0)),
            Run("bo", "b", NOW - 9 * DAY).turn("bo", "m", (100, 0, 0, 0)),
            Run("bn", "b", NOW - 100).turn("bn", "unpriced", (80, 0, 0, 0)))
        out = fleet.build(runs, NOW, "7d", "UTC", prices)
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                   prices={"source": "p.json", "currency": "USD", "models": 1})
        agent_html = self.render(out)["html"].split("By agent · vs the range before", 1)[1].split("total ", 1)[0]
        self.assertIn("▲ +15.0% tokens", agent_html)
        self.assertIn("▼ −20.0% tokens", agent_html)
        self.assertEqual(agent_html.count('title="change in tokens; no price for this agent\'s models"'), 2)

    def test_an_agents_trend_is_neutral_and_a_huge_change_stays_short(self):
        """A cost going up is no stop, so the agent rows' trend is never red; a rise over 10x stays short."""
        runs = runs_of(Run("o", "a", NOW - 9 * DAY).turn("o", "m", (1, 0, 0, 0)),
                       Run("n", "a", NOW - 100).turn("n", "m", (10_000_000, 0, 0, 0)))
        out = fleet.build(runs, NOW, "7d", "UTC")
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]}, prices=None)
        agent_html = self.render(out)["html"].split("By agent · vs the range before", 1)[1].split("total ", 1)[0]
        self.assertIn("▲ more than 10×", agent_html)
        self.assertNotIn('class="bad"', agent_html)

    def test_tokens_and_cost_starts_with_a_plain_summary_for_each_price_state(self):
        prices = Prices({"models": {"m": {"input": 1}}})

        def ready(out, has_prices):
            out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                       seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                       prices={"source": "p.json", "currency": "USD", "models": 1} if has_prices else None)
            return out

        priced = Run("priced", "a", NOW - 100).turn("p", "m", (1_000_000, 0, 0, 0))
        html = self.render(ready(fleet.build(runs_of(priced), NOW, "7d", "UTC", prices), True))["html"]
        self.assertIn("Agents cost $1.00 in the last 7 days; about $1 for November at this month&#39;s rate.", html)
        priced_lead = html.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1]
        self.assertNotIn("not counting", priced_lead)

        projected_mixed = (Run("projected-mixed", "a", NOW - 100)
                           .turn("p", "m", (1_000_000, 0, 0, 0))
                           .turn("u", "unpriced", (1_000_000, 0, 0, 0)))
        projected_mixed_html = self.render(ready(
            fleet.build(runs_of(projected_mixed), NOW, "7d", "UTC", prices), True))["html"]
        self.assertIn(
            "Agents cost $1.00 in the last 7 days, not counting 1.00M tokens with no price; "
            "about $1 for November at this month&#39;s rate.", projected_mixed_html)

        no_prices = self.render(ready(fleet.build(runs_of(priced), NOW, "7d", "UTC"), False))["html"]
        self.assertIn("Agents used 1.00M tokens in the last 7 days.", no_prices)
        self.assertNotIn("at this month", no_prices.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1])

        cheap_prices = Prices({"models": {"m": {"input": 0.1}}})
        cheap_out = fleet.build(runs_of(priced), NOW, "7d", "UTC", cheap_prices)
        self.assertLess(cheap_out["month"]["projection"], 0.50)
        cheap_html = self.render(ready(cheap_out, True))["html"]
        cheap_lead = cheap_html.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1]
        self.assertRegex(cheap_lead, r"about \$0\.\d+ for November at this month&#39;s rate")
        self.assertNotIn("about $0 ", cheap_lead)

        dec2 = datetime.datetime(2026, 12, 2, 14, tzinfo=datetime.timezone.utc).timestamp()
        unpriced = Run("unpriced", "a", dec2 - 100).turn("u", "unpriced", (1_000_000, 0, 0, 0))
        no_projection = self.render(ready(fleet.build(runs_of(unpriced), dec2, "7d", "UTC", prices), True))["html"]
        self.assertIn("Agents used 1.00M tokens in the last 7 days; no price for these models.", no_projection)
        lead = no_projection.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1]
        self.assertNotIn("$0.00", lead)
        self.assertNotIn("at this month", lead)

        nov30 = datetime.datetime(2026, 11, 30, 14, tzinfo=datetime.timezone.utc).timestamp()
        prior_month_priced = Run("prior-month-priced", "a", nov30 - 2).turn(
            "p", "m", (1_000_000, 0, 0, 0))
        current_month_unpriced = Run("current-month-unpriced", "a", dec2 - 102).turn(
            "u", "unpriced", (1_000_000, 0, 0, 0))
        cross_month = fleet.build(
            runs_of(prior_month_priced, current_month_unpriced), dec2, "7d", "UTC", prices)
        self.assertEqual((cross_month["month"]["cost"], cross_month["month"]["projection"]),
                         (None, None))
        cross_month_html = self.render(ready(cross_month, True))["html"]
        cross_month_lead = cross_month_html.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1]
        self.assertIn(
            "Agents cost $1.00 in the last 7 days, not counting 1.00M tokens with no price.",
            cross_month_lead)
        self.assertNotIn("; about ", cross_month_lead)
        self.assertNotIn("at this month", cross_month_lead)

        nov1 = datetime.datetime(2026, 11, 1, 10, tzinfo=datetime.timezone.utc).timestamp()
        mixed = (Run("mixed", "a", nov1 - 100).turn("p", "m", (1_000_000, 0, 0, 0))
                 .turn("u", "unpriced", (1_000_000, 0, 0, 0)))
        mixed_html = self.render(ready(fleet.build(runs_of(mixed), nov1, "7d", "UTC", prices), True))["html"]
        mixed_lead = mixed_html.split("This month", 1)[0].rsplit("TOKENS AND COST", 1)[-1]
        self.assertIn(
            "Agents cost $1.00 in the last 7 days, not counting 1.00M tokens with no price.",
            mixed_lead)
        self.assertNotIn("at this month", mixed_lead)

    def test_empty_store_has_one_model_exchange_explanation_and_cut_agent_name_has_a_title(self):
        out = fleet.build({}, NOW, "7d", "UTC")
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": 0, "records": 0}, prices=None)
        empty_html = self.render(out)["html"]
        self.assertEqual(empty_html.count("No model exchange with token counts"), 1)
        self.assertNotIn("Agents used 0", empty_html)
        self.assertNotIn('<div class="sub">This month</div>', empty_html)

        name = 'a very long & "quoted" agent name'
        r = Run("r", name, NOW - 100).turn("x", "m", (10, 0, 0, 0))
        out = fleet.build(runs_of(r), NOW, "7d", "UTC")
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]}, prices=None)
        agent_html = self.render(out)["html"].split("By agent · vs the range before", 1)[1]
        self.assertIn('title="a very long &amp; &quot;quoted&quot; agent name"', agent_html)

    def test_by_agent_includes_a_previous_range_agent_with_no_current_tokens(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        old = Run("old", "went-away", NOW - 9 * DAY).turn("o", "m", (1_000_000, 0, 0, 0))
        current = Run("current", "went-away", NOW - 100).call("c", "Read", ok=True)
        out = fleet.build(runs_of(old, current), NOW, "7d", "UTC", prices)
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                   prices={"source": "p.json", "currency": "USD", "models": 1})
        agent_html = self.render(out)["html"].split("By agent · vs the range before", 1)[1].split("total ", 1)[0]
        self.assertIn("went-away", agent_html)
        self.assertIn("▼ −100.0%", agent_html)

    def test_an_unpriced_month_has_no_dollar_amount_and_panel_copy_names_its_ranges(self):
        prices = Prices({"models": {"m": {"input": 1}}})
        now = datetime.datetime(2026, 12, 2, 14, tzinfo=datetime.timezone.utc).timestamp()
        r = Run("r1", "a", now - 100).turn("u", "unpriced", (1_000_000, 0, 0, 0))
        out = fleet.build(runs_of(r), now, "7d", "UTC", prices)
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": True, "runs": out["runs"], "records": out["records"]},
                   prices={"source": "p.json", "currency": "USD", "models": 1})
        html = self.render(out)["html"]
        month = html.split("This month", 1)[1].split("By model", 1)[0]
        self.assertIn("1.00M tokens this month (1 Dec – now) · no price for these models", month)
        self.assertNotIn("$", month)
        self.assertIn("this month, then by model and agent", html)
        self.assertIn("this range: from 1 model.exchange response (their signed token counts), each model turn once", html)
        self.assertNotIn("by model, then agent", html)

    def test_fleet_month_lines_and_agent_trends_stay_visible_and_unwrapped_on_a_phone(self):
        page = observe.read_text(observe.UI)
        self.assertIn("#fleetp .mtd {", page)
        self.assertIn("#fleetp .mbar.ag>span:last-child {\n      white-space: nowrap", page)
        self.assertIn("grid-template-columns: minmax(0, 92px) minmax(40px, 1fr) 80px minmax(10ch, max-content)", page)
        self.assertIn("grid-template-columns: minmax(0, 70px) minmax(20px, 1fr) 62px minmax(10ch, max-content)", page)

    def test_the_page_has_a_fleet_tab_only_where_the_server_has_it(self):
        page = observe.read_text(observe.UI)
        self.assertIn('"tips", "fleet"]', page)
        self.assertIn('(p !== "fleet" || FLEETON)', page)
        self.assertIn("FLEETON = !!snap.fleet", page)
        self.assertIn('id="fleetp"', page)

    def test_nothing_a_record_or_the_price_file_holds_reaches_the_page_as_markup(self):
        """FLEET builds most of its HTML by concatenation, which the page's esc() check does not read: every field a
        record, a run's name or the price table can fill carries hostile text through the page's own code."""
        x = '"><img src=x onerror=alert(1)>\'`${x}</svg><script>alert(2)</script>'
        hostile_rules = lambda d: [{"id": x + "rule", "reason": x + " reason", "section": None}   # noqa: E731
                                   for _ in d.get("rule_ids") or [None]]
        r = Run(x + "run", x + "agent", NOW - 100)
        r.call("c1", x + "tool", "deny", ["r"], ok=None)
        r.call("c2", x + "tool", "ask", ["r"], ok=False)
        r.add("approval.request", {"approval_id": "a1", "rule_ids": [x], "binding": {"tool": "t", "tool_call_id": "c2"}})
        r.add("approval.suggested", {"approval_id": "a1", "decision": "approve", "approver_kind": "agent"})
        r.add("approval", {"approval_id": "a1", "decision": "reject"})
        r.turn("x1", x + "model", (5, 5, 0, 0))
        r.add("run.final", {})
        s = fleet.summarize(r.recs, hostile_rules)
        s["findings"] = [(NOW - 92, x + "frule", "high", x + "title")]
        prices = Prices({"currency": "USD", "models": {"*": {"input": 1, "output": 1}}})
        for span in ("24h", "7d"):
            out = fleet.build({("default", x + "run"): s}, NOW, span, "UTC", prices)
            out["range"]["tz"] = x   # as if the server had echoed a hostile zone
            out.update(not_counted={"failed": [{"id": x + "f", "tenant": x, "why": x}], "pending": [{"id": x + "p", "tenant": x}],
                                    "unread": [{"id": x + "u", "tenant": x}], "unchecked": 3},
                       seal={"chain": False, "runs": 1, "records": 9},
                       prices={"source": x + "src", "currency": "USD", "models": 1})
            html = self.render(out)["html"]
            seen = set()

            class Tags(html_parser.HTMLParser):
                def handle_starttag(self, tag, attrs):
                    seen.update([tag, *(k for k, _ in attrs)])
            Tags().feed(html)
            self.assertFalse(seen & {"img", "script", "onerror", "onload", "onclick"}, seen)
            self.assertIn("&lt;img", html)

    def test_the_seal_shows_a_bad_chain_with_no_run_in_range_and_the_footers_say_what_they_count(self):
        out = fleet.build({}, NOW, "24h", "Europe/London")
        out.update(not_counted={"failed": [], "pending": [], "unread": [], "unchecked": 0},
                   seal={"chain": False, "runs": 0, "records": 0}, prices=None)
        html = self.render(out)["html"]
        self.assertIn('class="seal bad"', html)
        self.assertIn("no verified runs in this range", html)
        self.assertIn("times in Europe/London", html)   # the 24 hour line names the zone its hours are in
        self.assertIn("when the agent reported it", html)
        out["tools"] = [{"tool": f"t{i}", "calls": 1, "held": 0, "denied": 0, "errors": 0, "p50": None, "p99": None, "timed": 0,
                         "links": {k: None for k in ("calls", "held", "denied", "errors")}} for i in range(3)]
        out["tools_total"] = 30
        self.assertIn("all 30 tools (top 3 shown)", self.render(out)["html"])

    def test_fleet_refresh_pauses_while_hidden_and_refreshes_when_shown_again(self):
        from test_view import page_js
        from test_view_ui import needs_node
        needs_node(self)
        page = observe.read_text(observe.UI)
        self.assertIn("setInterval(refreshFleet, 30000);", page)
        self.assertIn('document.addEventListener("visibilitychange", refreshFleet);', page)
        got = json.loads(page_js(["refreshFleet"], """
            let PAGE = "fleet", FLEETON = true, FLEET = { ok: true }, fleetLoading = 0, loads = 0;
            const document = { visibilityState: "visible" };
            const loadFleet = () => { loads++; };
            refreshFleet();
            const afterVisible = loads;
            document.visibilityState = "hidden";
            refreshFleet();
            refreshFleet();
            const afterHidden = loads;
            document.visibilityState = "visible";
            refreshFleet();
            const afterShown = loads;
            fleetLoading = 1;
            refreshFleet();
            const whileLoading = loads;
            fleetLoading = 0;
            PAGE = "runs";
            refreshFleet();
            const onOtherPage = loads;
            process.stdout.write(JSON.stringify({ afterVisible, afterHidden, afterShown, whileLoading, onOtherPage }));
        """))
        self.assertEqual(got, {"afterVisible": 1, "afterHidden": 1, "afterShown": 2, "whileLoading": 2, "onOtherPage": 2})

    def test_fleet_load_timeout_resets_loading_count_and_recovers_on_next_refresh(self):
        """A hanging /api/fleet fetch aborts after FLEET_TIMEOUT_MS, brings fleetLoading back to 0, records the error,
        and lets the next refreshFleet() recover cleanly."""
        from test_view import page_js
        from test_view_ui import needs_node
        needs_node(self)
        page = observe.read_text(observe.UI)
        self.assertIn("const FLEET_TIMEOUT_MS = 30000;", page)
        load_fn = re.search(r"^    async function loadFleet\(.*?^    }$", page, re.M | re.S).group(0)
        get_fn = re.search(r"^    async function getJSON\(.*?^    }$", page, re.M | re.S).group(0)
        got = json.loads(page_js(["refreshFleet"], load_fn + "\n" + get_fn + """
            const FLEET_TIMEOUT_MS = 25;
            let PAGE = "fleet", FLEETON = true, FLEET = { seq: 1 }, FLEETERR = "", FLEETRANGE = "7d", FLEETASKED = "7d";
            let FLEETZONE = "UTC", fleetLoading = 0, ENDED = "", SNAPPED = true, calls = 0, scheduled = 0, aborted = 0;
            const document = { visibilityState: "visible" };
            const schedule = () => { scheduled++; };
            const endLive = () => {};
            const fetch = (path, opts) => {
              calls++;
              if (calls === 1) {
                return new Promise((_, reject) => {
                  opts.signal.addEventListener("abort", () => {
                    aborted++;
                    const err = new Error("aborted");
                    err.name = "AbortError";
                    reject(err);
                  });
                });
              }
              return Promise.resolve({ status: 200, ok: true, json: async () => ({ seq: 2 }) });
            };
            (async () => {
              const first = loadFleet();
              const loadingDuringHang = fleetLoading;
              refreshFleet();   // skipped while the first request is in flight
              const callsDuringHang = calls;
              await first;
              const afterTimeout = { loading: fleetLoading, err: FLEETERR, aborted, fleet: FLEET, calls };
              refreshFleet();   // fleetLoading is back to 0, so the next refresh runs and recovers
              await new Promise(r => setTimeout(r, 15));
              const afterRecover = { loading: fleetLoading, err: FLEETERR, fleet: FLEET, calls, scheduled };
              process.stdout.write(JSON.stringify({ loadingDuringHang, callsDuringHang, afterTimeout, afterRecover }));
            })();
        """))
        self.assertEqual(got["loadingDuringHang"], 1)
        self.assertEqual(got["callsDuringHang"], 1)
        self.assertEqual(got["afterTimeout"], {
            "loading": 0, "err": "timed out after 0.025 s", "aborted": 1, "fleet": {"seq": 1}, "calls": 1,
        })
        self.assertEqual(got["afterRecover"], {
            "loading": 0, "err": "", "fleet": {"seq": 2}, "calls": 2, "scheduled": 2,
        })
