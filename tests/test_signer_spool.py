"""The hook's account of an outage, as the signer takes it (the `spool` call, ext spool.window and spool.event, format
1.9.0): the gap it comes with, and what it says of lines that were edited, cut, sent twice or kept for another run."""
import hashlib
import hmac
import os
import shutil
import time
import unittest
from unittest import mock

from test_reviews import AGENT, ANALYZER, ME, Signed
from tracekit.format.canon import canonical, event_hash
from tracekit.signer import service as svc
from tracekit.signer.rpc_schema import RPCError
from tracekit.spool import Spool, key_at as spool_key_at, mac as line_mac, seal as spool_seal, step

DROP = ("{} event(s) of this outage aren't in the record: the hook left them undescribed (it keeps at most 1,000 lines or "
        "8 MiB unsent; that a cap was reached is the hook's word)")


class SpoolCalls(Signed):
    def setUp(self):
        super().setUp()
        self.run = self.register(ME)
        self.key = self.s.tokens.spool_key("default", self.run["run_id"])
        self.sp = Spool(os.path.join(self.dir, "spool"))

    def kept(self, n=3, under=None, key=None):
        """Keep n calls (one allowed, then blocked ones, each with a result after the first) as a hook does while the
        signer is down: no client_seq of theirs reached it."""
        for k in range(n):
            self.sp.append(under or self.run["run_id"], key or self.key,
                           {"event": "pre", "tool_call_id": f"t{k}", "tool": "Bash", "args": {"command": f"echo {k}"},
                            "decision": "allowed" if k == 0 else "blocked", "why": "x"})

    def send(self, lines=None, seal=None, under=None, seq=None, who=ME, run=None, **kw):
        [(sent, sealed, skip)] = self.sp.batches()
        run = run or self.run
        return self.call(who, "spool", **run, stream="s", client_seq=seq if seq is not None else 1 + skip,
                         spooled_under=under or self.run["run_id"], lines=sent if lines is None else lines,
                         seal=seal or sealed, **kw)

    def live(self):
        self.call(ME, "observe", **self.run, stream="s", client_seq=0, source="a", trust="trusted", value="x")

    def ext(self, name=None):
        out = [r["event"] for r in self.s.log.storage.iter_run("default", self.run["run_id"])]
        return [e for e in out if e["type"] == "ext" and (name is None or e["data"]["name"] == name)]

    def window(self):
        [w] = self.ext("spool.window")
        return w["data"]


class Taken(SpoolCalls):
    def test_an_outage_comes_back_as_its_gap_a_window_and_a_record_for_each_line(self):
        self.live()
        self.kept(3)
        out = self.send()
        self.assertEqual((out["signed"], out["duplicates"]), (3, 0))
        recs = [r["event"] for r in self.s.log.storage.iter_run("default", self.run["run_id"])]
        types = [(e["type"], e["data"].get("kind") or e["data"].get("name")) for e in recs[2:] if e["type"] != "run.label"]   # (the gap sets the run's labels: signed after it)
        self.assertEqual(types[:5], [("capture.gap", "client_counter_gap"), ("ext", "spool.window"),
                                     ("ext", "spool.event"), ("ext", "spool.event"), ("ext", "spool.event")])
        gap = recs[2]["data"]
        self.assertEqual(gap["missed_events"], 3)
        self.assertEqual((gap["from_ts"], gap["to_ts"]), (recs[1]["ts"], recs[2]["ts"]))   # the stream's last record to now
        self.assertEqual(self.window()["to_ts"], gap["to_ts"])   # the window's bound is the gap's
        self.assertEqual([e["ts"] for e in recs], sorted(e["ts"] for e in recs))   # no time goes back
        w = self.window()
        self.assertEqual((w["integrity"], w["lines"], w["duplicates"], w["gap_seq"], w["missed_events"], w["next"],
                          w["outside_bound"], w["source"], w["spooled_under"]),
                         ("ok", 3, 0, recs[2]["run_seq"], 3, 3, 0, "hook", self.run["run_id"]))
        events = self.ext("spool.event")
        self.assertEqual([(e["data"]["i"], e["data"]["mac"], e["data"]["decision"]) for e in events],
                         [(0, "ok", "allowed"), (1, "ok", "blocked"), (2, "ok", "blocked")])
        self.assertTrue(all(e["data"]["args_commitment"] and "echo" not in str(e) for e in events))   # a commitment only

    def test_a_spool_with_no_skipped_client_seq_has_no_gap_and_says_so(self):
        self.live()
        self.kept(1)
        self.send(seq=1)
        self.assertIsNone(self.window()["gap_seq"])

    def test_a_forged_line_is_written_marked_and_the_window_says_where(self):
        self.live()
        self.kept(3)
        [(lines, seal, _)] = self.sp.batches()
        lines[1] = dict(lines[1], mac="0" * 64)
        self.send(lines)
        self.assertEqual(self.window()["integrity"], "edited at 1")
        self.assertEqual([e["data"]["mac"] for e in self.ext("spool.event")], ["ok", "bad", "ok"])

    def test_edited_arguments_break_the_line_mac(self):
        self.live()
        self.kept(2)
        [(lines, seal, _)] = self.sp.batches()
        lines[0] = dict(lines[0], args={"command": "echo something else"})
        self.send(lines)
        self.assertEqual(self.window()["integrity"], "edited at 0")

    def test_a_line_removed_from_the_middle_is_a_missing_index(self):
        self.live()
        self.kept(4)
        [(lines, seal, _)] = self.sp.batches()
        self.send(lines[:1] + lines[2:])
        self.assertEqual(self.window()["integrity"], "truncated at 1")

    def test_a_cut_tail_has_fewer_lines_than_its_seal_counts(self):
        self.live()
        self.kept(3)
        [(lines, seal, _)] = self.sp.batches()
        self.send(lines[:2])
        self.assertEqual(self.window()["integrity"], "ok")   # (the window can't tell a cut tail from a call that isn't the last)
        from tracekit import spool as sp   # (the windows together can: the viewer's reading, and the verifiers' below)
        notes = sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))[1]
        self.assertEqual([n for ns in notes.values() for n in ns][0], "the seal counts 3 lines, the windows hold 2")

    def test_a_seal_that_does_not_verify_is_said(self):
        self.live()
        self.kept(2)
        [(lines, seal, _)] = self.sp.batches()
        self.send(lines, dict(seal, dropped=5))
        self.assertEqual(self.window()["integrity"], "seal bad")

    def test_a_spool_sent_twice_writes_only_a_window_the_second_time(self):
        self.live()
        self.kept(3)
        self.send()
        out = self.send(seq=5)
        self.assertEqual((out["signed"], out["duplicates"]), (0, 3))
        self.assertEqual(len(self.ext("spool.event")), 3)
        self.assertEqual([w["data"]["duplicates"] for w in self.ext("spool.window")], [0, 3])

    def test_a_send_that_timed_out_after_the_signer_wrote_it_is_written_once(self):
        """The hook's decide for t0 took client_seq 1 and was recorded though its answer was lost; the hook kept it too."""
        self.live()
        self.call(ME, "decide", **self.run, stream="s", client_seq=1, tool_call_id="t0", tool="Bash",
                  args_source="parsed", args={"command": "echo 0"})
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "t0", "tool": "Bash",
                                                      "args": {"command": "echo 0"}, "decision": "allowed"}, 1, 1)
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "t1", "tool": "Bash",
                                                      "args": {"command": "echo 1"}, "decision": "allowed"}, 1, 2)
        out = self.send(seq=3)
        self.assertEqual((out["signed"], out["duplicates"]), (1, 1))
        self.assertEqual([e["data"]["tool_call_id"] for e in self.ext("spool.event")], ["t1"])

    def test_a_duplicate_whose_arguments_differ_is_written_and_flagged(self):
        self.live()
        self.call(ME, "decide", **self.run, stream="s", client_seq=1, tool_call_id="t0", tool="Bash",
                  args_source="parsed", args={"command": "echo 0"})
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "t0", "tool": "Bash",
                                                      "args": {"command": "rm -rf x"}, "decision": "allowed"}, 1, 1)
        self.assertEqual(self.send(seq=2)["signed"], 1)
        self.assertTrue(self.ext("spool.event")[0]["data"]["differs"])

    def test_a_time_outside_the_windows_bound_is_counted(self):
        self.live()
        self.kept(2)
        [(lines, seal, _)] = self.sp.batches()
        k = bytes.fromhex(self.key)
        late = dict(lines[0], ts="2999-01-01T00:00:00.000000Z")
        late["mac"] = line_mac(k, late)
        self.send([late, lines[1]])
        self.assertEqual(self.window()["outside_bound"], 1)

    def test_a_deleted_spool_leaves_the_gap_its_count_and_its_window(self):
        self.live()
        self.kept(3)
        os.remove(self.sp.lines_path)   # the agent removed it; the next event goes on at the client_seq the hook is at
        self.call(ME, "observe", **self.run, stream="s", client_seq=4, source="a", trust="trusted", value="y")
        self.assertEqual(self.ext("spool.window"), [])
        [gap] = [r["event"] for r in self.s.log.storage.iter_run("default", self.run["run_id"])
                 if r["event"]["type"] == "capture.gap"]
        self.assertEqual((gap["data"]["missed_events"], bool(gap["data"]["from_ts"]), bool(gap["data"]["to_ts"])),
                         (3, True, True))

    def test_the_spool_of_another_run_of_the_same_owner_is_named_in_its_window(self):
        """An outage that outlived an idle close: the lines were kept for run A, and come in run B's stream."""
        a = self.run
        self.kept(2)
        b = self.register(ME)
        self.run = b
        self.live()
        [(lines, seal, skip)] = self.sp.batches()
        self.call(ME, "spool", **b, stream="s", client_seq=1 + skip, spooled_under=a["run_id"], lines=lines, seal=seal)
        self.assertEqual((self.window()["spooled_under"], self.window()["integrity"]), (a["run_id"], "ok"))

    def test_the_spool_of_another_owners_run_is_refused(self):
        other = self.register(AGENT)
        self.run = self.register(ME)
        self.key = self.s.tokens.spool_key("default", other["run_id"])
        self.live()
        self.kept(1, under=other["run_id"])
        with self.assertRaises(RPCError) as cm:
            self.send(under=other["run_id"])
        self.assertEqual(cm.exception.code, "forbidden")

    def test_a_key_that_is_not_the_runs_forges_nothing(self):
        self.live()
        self.kept(2, key="ab" * 32)
        self.send()
        self.assertEqual(self.window()["integrity"], "edited at 0")

    def test_the_ratchet_moves_on_and_the_old_key_is_gone_from_the_state(self):
        self.kept(2)
        self.assertEqual(bytes.fromhex(self.sp.state()["key"]), step(step(bytes.fromhex(self.key))))
        self.assertNotIn(self.key, open(self.sp.state_path).read())


class Flows(SpoolCalls):
    """A signer that came up after every outage, and the hook's flush, the ack and the helpers the review's probes use."""

    def setUp(self):
        super().setUp()
        self.s._up_since = "2999-01-01T00:00:00.000000Z"   # (this signer came up after every outage here began)

    def flush(self, seq):
        """As the hook's flush: each call at the client_seq the hook is at (+ what it leaves unsent), then the ack."""
        for lines, sealed, skip in self.sp.batches():
            under = self.sp.state()["under"]
            skip *= under == self.run["run_id"]
            self.call(ME, "spool", **self.run, stream="s", client_seq=seq + skip, spooled_under=under, lines=lines,
                      seal=sealed)
            seq += skip + 1
            self.sp.ack(lines)
        return seq

    def windows(self):
        return [w["data"] for w in self.ext("spool.window")]

    def outages(self):
        """(status, problems) of the signer outages line of the run's bundle."""
        from tracekit.verify.v2 import verify
        self.call(ME, "close_run", **self.run)
        rep, _ = verify(*self.export(self.run))
        [line] = [c for c in rep.checks if c["check"] == "signer outages"]
        return line["status"], line.get("problems", [])

    def pre(self, name, seq, under=None, key=None, **more):
        return self.sp.append(under or self.run["run_id"], key or self.key,
                              {"event": "pre", "tool_call_id": name, "tool": "Bash", "args": {"command": name},
                               "decision": "allowed", **more}, 1, seq)

    def gaps(self, run=None):
        return [r["event"] for r in self.s.log.storage.iter_run("default", (run or self.run)["run_id"])
                if r["event"]["type"] == "capture.gap"]


class Reviewed(Flows):
    """The adversarial review's probes (11-29, head 19c58adb86), each a regression."""

    def test_a_second_outage_in_a_run_is_bound_by_its_own_gap(self):
        """F1: it named the first gap and its real lines were flagged outside the bound."""
        self.live()
        self.pre("a0", 1), self.pre("a1", 2)
        seq = self.flush(3)
        time.sleep(0.01)
        self.call(ME, "observe", **self.run, stream="s", client_seq=seq, source="a", trust="trusted", value="up")
        time.sleep(0.01)
        self.pre("b0", seq + 1), self.pre("b1", seq + 2)
        self.flush(seq + 3)
        first, second = self.windows()
        self.assertEqual((first["outside_bound"], second["outside_bound"], second["missed_events"], second["integrity"]),
                         (0, 0, 2, "ok"))
        self.assertNotEqual(first["gap_seq"], second["gap_seq"])
        self.assertEqual(len(self.gaps()), 2)
        self.assertEqual(self.outages()[0], "pass")

    def test_a_result_after_the_return_is_late_and_needs_no_gap(self):
        """F2: it got outside_bound 1 on every call spanning the return."""
        self.live()
        self.pre("a0", 1)
        seq = self.flush(2)
        time.sleep(0.01)
        self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": "a0", "status": "ok",
                                                      "result": {"hash": "sha256:" + "ab" * 32, "size": 1}, "late": True},
                       counted=False)
        self.flush(seq)
        late = self.windows()[1]
        self.assertEqual((late["gap_seq"], late["outside_bound"], late["missed_events"], late["integrity"]),
                         (None, 0, 0, "ok"))
        self.assertTrue(self.ext("spool.event")[1]["data"]["late"])
        self.assertEqual(self.outages()[0], "pass")

    def test_a_result_marked_late_of_a_call_the_spool_never_held_is_no_late_result(self):
        self.live()
        self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": "nope", "status": "ok",
                                                      "result": "x", "late": True}, counted=False)
        self.flush(1)
        self.assertNotIn("late", self.ext("spool.event")[0]["data"])
        status, problems = self.outages()
        self.assertEqual(status, "warn")
        self.assertTrue(any("no client_counter_gap before it" in p for p in problems), problems)

    def test_a_window_with_no_skipped_client_seq_does_not_take_over_an_old_gap(self):
        """P3: fake history after a real outage took the old gap, with missed_events 0 and integrity ok."""
        self.live()
        self.pre("a0", 1), self.pre("a1", 2)
        seq = self.flush(3)
        self.call(ME, "observe", **self.run, stream="s", client_seq=seq, source="a", trust="trusted", value="later")
        root = bytes.fromhex(self.key)
        st = self.sp.state()
        x = {"i": st["n"], "ts": self.windows()[0]["to_ts"], "event": "pre", "tool_call_id": "fake1", "tool": "Bash",
             "args": {"command": "echo fake"}, "decision": "allowed"}
        x["mac"] = line_mac(spool_key_at(root, x["i"]), x)
        n = st["n"] + 1
        seal = {"n": n, "dropped": 0, "mac": spool_seal(spool_key_at(root, n), n, 0), "last": True}
        self.call(ME, "spool", **self.run, stream="s", client_seq=seq + 1, spooled_under=self.run["run_id"], lines=[x],
                  seal=seal)
        forged = self.windows()[1]
        self.assertIsNone(forged["gap_seq"])
        status, problems = self.outages()
        self.assertEqual(status, "warn")
        self.assertTrue(any("no client_counter_gap before it" in p for p in problems), problems)

    def test_a_spool_sent_after_an_idle_close_is_counted_in_a_gap_for_the_run_it_was_kept_for(self):
        """F3: the new run's window had no gap and every line outside the bound; the old run got no gap."""
        a = self.run
        self.live()
        self.pre("a0", 1), self.pre("a1", 2)
        time.sleep(0.01)
        self.run = self.register(ME)   # the hook found the run closed: a new one, a new stream
        self.flush(0)
        [w] = self.windows()
        [gap] = self.gaps()
        self.assertEqual((gap["data"]["run_id"], gap["data"]["missed_events"], w["gap_seq"], w["missed_events"],
                          w["outside_bound"], w["integrity"], w["spooled_under"]), (a["run_id"], 2, gap["run_seq"], 2, 0,
                                                                                    "ok", a["run_id"]))
        self.assertEqual(self.outages()[0], "pass")

    def test_lines_the_agent_backfilled_seqs_for_are_not_duplicates(self):
        """P2: a background process sent three observes on the seqs the lines took; the flush called them duplicates."""
        self.live()
        for k in range(3):
            self.pre(f"t{k}", 1 + k)
        for s in (1, 2, 3):
            self.call(ME, "observe", **self.run, stream="s", client_seq=s, source="a", trust="trusted", value="ok")
        out = self.send(seq=4)
        self.assertEqual((out["signed"], out["duplicates"]), (3, 0))
        self.assertTrue(all(e["data"].get("differs") for e in self.ext("spool.event")))

    def test_a_line_is_a_duplicate_only_when_the_event_at_its_seq_is_the_same(self):
        self.live()
        self.call(ME, "observe", **self.run, stream="s", client_seq=1, source="claude-code:Stop", trust="trusted",
                  value="")
        self.sp.append(self.run["run_id"], self.key, {"event": "observe", "source": "claude-code:Stop", "trust": "trusted",
                                                      "value": ""}, 1, 1)
        self.sp.append(self.run["run_id"], self.key, {"event": "observe", "source": "claude-code:Stop", "trust": "trusted",
                                                      "value": "other"}, 1, 1)
        out = self.send(seq=2)
        self.assertEqual((out["signed"], out["duplicates"]), (1, 1))   # the first is the recorded event, the second isn't

    def test_a_long_spool_does_not_starve_the_runs_live_calls(self):
        """P6: 500 lines took 1 + lines each from the rate bucket; the next live observe was refused."""
        self.live()
        for k in range(500):
            self.pre(f"t{k}", 1 + k)
        seq = 501
        for lines, sealed, skip in self.sp.batches():
            try:
                self.call(ME, "spool", **self.run, stream="s", client_seq=seq + skip, spooled_under=self.run["run_id"],
                          lines=lines, seal=sealed)
            except RPCError as e:
                self.assertEqual((e.code, e.message), ("quota_exceeded", "spool line rate limit"))
                break
            seq += 1 + skip * 0
        self.call(ME, "observe", **self.run, stream="s", client_seq=seq, source="a", trust="trusted", value="live")

    def test_a_refused_spool_call_steps_no_key(self):
        self.live()
        self.kept(1)
        steps = []
        with mock.patch.object(self.s.quotas, "take_lines", side_effect=RPCError("quota_exceeded", "x")), \
                mock.patch.object(svc.spool, "step", lambda k: steps.append(1)):
            with self.assertRaises(RPCError):
                self.send()
        self.assertEqual((steps, self.s._spool_keys), ([], {}))   # (nothing was derived for a call it refused)

    def test_keys_are_stepped_from_where_the_signer_last_was_not_from_the_root(self):
        self.live()
        for k in range(60):
            self.pre(f"t{k}", 1 + k)
        self.send(seq=61)
        self.sp.ack(self.sp.read())
        self.pre("late0", 61)
        steps = []
        real = svc.spool.step
        with mock.patch.object(svc.spool, "step", lambda k: steps.append(1) or real(k)):
            self.send(seq=62)
        self.assertLessEqual(len(steps), 2)

    def test_events_past_the_caps_are_one_warning_whether_or_not_a_cap_was_reached(self):
        """P5, and the redesign: whether a cap was reached is the hook's word, so any drop warns, the same line each time,
        and none is accounted."""
        for capped in (False, True):
            with self.subTest(capped=capped):
                self.setUp()
                self.live()
                self.kept(1)
                [(lines, sealed, _)] = self.sp.batches()
                k = bytes.fromhex(self.sp.state()["key"])
                n = sealed["n"]
                with mock.patch.object(svc.spool, "MAX_LINES", 1 if capped else 1000):
                    self.send(lines, {"n": n, "dropped": 3, "mac": spool_seal(k, n, 3), "last": True})
                self.assertEqual((self.windows()[0]["integrity"], self.windows()[0]["dropped"]), ("ok", 3))
                status, problems = self.outages()
                self.assertEqual((status, [p.split(": ", 1)[1] for p in problems][:1]), ("warn", [DROP.format(3)]))
                from tracekit import spool as sp   # (and the viewer says it the same way, and accounts for nothing)
                accounted, notes = sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))
                self.assertEqual((accounted, [n for ns in notes.values() for n in ns][:1]), (set(), [DROP.format(3)]))


class Round2(Flows):
    """The adversarial re-check's probes (11-29, head fc4bd67b9b), each a regression."""

    def live_call(self, name, seq, command, result=None):
        d = self.call(ME, "decide", **self.run, stream="s", client_seq=seq, tool_call_id=name, tool="Bash",
                      args_source="parsed", args={"command": command})
        if result is not None:
            self.call(ME, "complete", **self.run, stream="s", client_seq=seq + 1, tool_call_id=name, status="ok",
                      args_digest=event_hash({"tool": "Bash", "args": {"command": command}}),
                      decision_id=d["decision_id"], result=result)
        return d

    def post(self, name, seq, result):
        return self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": name, "status": "ok",
                                                             "result": result}, 1, seq)

    def test_a_blocked_line_is_not_a_duplicate_of_a_live_allow(self):
        """R1: the hook blocked t0; the agent's own process decided it live at the same seq, and it was allowed."""
        self.live()
        self.pre("t0", 1, decision="blocked", why="fail-closed")
        self.assertEqual(self.live_call("t0", 1, "t0")["decision"], "allow")
        out = self.send(seq=3)
        self.assertEqual((out["signed"], out["duplicates"]), (1, 0))
        [e] = self.ext("spool.event")
        self.assertEqual((e["data"]["decision"], e["data"]["differs"]), ("blocked", True))

    def test_a_result_line_is_not_a_duplicate_of_a_backfilled_result(self):
        """R2: the hook's line said one result; a backfilled complete at its seq said another."""
        self.live()
        self.pre("t0", 1)
        self.post("t0", 2, {"stdout": "the real output"})
        self.live_call("t0", 1, "t0", {"stdout": "something else"})
        out = self.send(seq=3)
        self.assertEqual((out["signed"], out["duplicates"]), (1, 1))   # the decision is the same event; the result isn't
        [e] = self.ext("spool.event")
        self.assertEqual((e["data"]["event"], e["data"]["differs"]), ("post", True))

    def test_a_result_line_the_run_recorded_is_still_a_duplicate(self):
        self.live()
        self.pre("t0", 1)
        self.post("t0", 2, {"stdout": "out"})
        self.live_call("t0", 1, "t0", {"stdout": "out"})
        out = self.send(seq=3)
        self.assertEqual((out["signed"], out["duplicates"]), (0, 2))

    def test_a_partly_backfilled_outage_is_not_an_accounted_gap(self):
        """R2b: the lines' count matched the gap, so the viewer read it as accounted."""
        from tracekit import spool as sp
        self.live()
        self.pre("t0", 1)
        self.post("t0", 2, {"stdout": "the real output"})
        self.pre("t1", 3)
        self.live_call("t0", 1, "t0", {"stdout": "something else"})
        self.send(seq=4)
        accounted, notes = sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))
        self.assertEqual(accounted, set())
        self.assertTrue(any("differ from the event the run recorded" in n for ns in notes.values() for n in ns))
        status, problems = self.outages()
        self.assertEqual(status, "warn")
        self.assertTrue(any("differs from the event the run recorded" in p for p in problems), problems)

    def test_blank_lines_pad_nothing(self):
        """R3: one big line and a thousand newlines made the next calls only counted, with integrity ok."""
        self.live()
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "w0", "tool": "Write",
                                                      "args": {"content": "x" * 40000}, "decision": "allowed"}, 1, 1)
        with open(self.sp.lines_path, "ab") as f:
            f.write(b"\n" * spool_cap() + b"junk\n" * 5)
        for k in range(3):
            self.pre(f"h{k}", 2 + k)
        self.send(seq=5)
        w = self.windows()[0]
        self.assertEqual((w["lines"], w["dropped"], w["integrity"]), (4, 0, "ok"))

    def test_events_past_the_caps_are_counted_once_by_the_call_that_ends_the_flush_and_the_cap_is_the_epochs(self):
        with mock.patch.object(self.s.quotas, "take_lines"):
            self.live()
            for k in range(svc.spool.MAX_LINES + 50):
                self.pre(f"t{k}", 1 + k)
            self.flush(svc.spool.MAX_LINES + 51)
        ws = self.windows()
        self.assertEqual([(w["lines"], w["dropped"], w["integrity"]) for w in ws], [(100, 50, "ok")]
                         + [(100, 0, "ok")] * 9)   # (the first call counts them: the seal says the total ever)
        status, problems = self.outages()   # (the drop is the one thing: the gap's count and the lines' add up)
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems]), ("warn", [DROP.format(50)]))

    def test_a_drop_is_counted_once_by_the_first_call_whatever_a_batch_or_its_last_looks_like(self):
        with mock.patch.object(svc.spool, "BATCH", 40):
            self.live()
            for k in range(100):
                self.pre(f"t{k}", 1 + k)
            [(a, sealed, _), (b, _, _), (c, _, _)] = self.sp.batches()
            k = bytes.fromhex(self.sp.state()["key"])
            sealed = {"n": sealed["n"], "dropped": 5, "mac": spool_seal(k, sealed["n"], 5)}
            seq = 101
            for lines, last in ((a, False), (b, False), (c, True)):
                self.call(ME, "spool", **self.run, stream="s", client_seq=seq, spooled_under=self.run["run_id"],
                          lines=lines, seal=dict(sealed, last=last))
                seq += 1
        self.assertEqual([(w["integrity"], w["dropped"]) for w in self.windows()], [("ok", 5), ("ok", 0), ("ok", 0)])
        self.assertEqual(self.outages()[0], "warn")

    def test_a_call_naming_an_index_far_past_the_signers_is_refused_before_a_key_is_stepped(self):
        """R4: a line at index 0 and a seal at MAX_INDEX made every call step 131,072 keys from the root."""
        self.live()
        self.kept(1)
        [(lines, sealed, skip)] = self.sp.batches()
        steps = []
        with mock.patch.object(svc.spool, "step", lambda k: steps.append(1)):
            for n in (svc.spool.MAX_INDEX, svc.spool.MAX_LINES + 2):
                with self.assertRaises(RPCError) as cm:
                    self.call(ME, "spool", **self.run, stream="s", client_seq=2, spooled_under=self.run["run_id"],
                              lines=lines, seal=dict(sealed, n=n, last=False))
                self.assertEqual(cm.exception.code, "invalid_request")
        self.assertEqual(steps, [])

    def test_a_replay_steps_no_key_and_one_call_steps_a_bounded_number(self):
        self.live()
        for k in range(60):
            self.pre(f"t{k}", 1 + k)
        [(lines, sealed, _)] = self.sp.batches()
        self.send(lines, sealed, seq=61)
        steps = []
        real = svc.spool.step
        self.s._spool_keys.clear()   # (a signer that has just restarted: nothing cached)
        with mock.patch.object(svc.spool, "step", lambda k: steps.append(1) or real(k)):
            self.call(ME, "spool", **self.run, stream="s", client_seq=62, spooled_under=self.run["run_id"],
                      lines=lines, seal=sealed)   # the same spool again
        self.assertEqual(steps, [])
        self.assertEqual(self.windows()[1]["duplicates"], 60)
        far = {"i": 59 + svc.spool.MAX_LINES, "ts": "2026-01-01T00:00:00.000000Z", "event": "observe", "source": "a",
               "trust": "trusted", "value": "x"}
        far["mac"] = line_mac(spool_key_at(bytes.fromhex(self.key), far["i"]), far)
        n = far["i"] + 1
        seal = {"n": n, "dropped": 0, "mac": spool_seal(spool_key_at(bytes.fromhex(self.key), n), n, 0), "last": True}
        steps.clear()
        self.s._spool_keys[("default", self.run["run_id"])] = (60, spool_key_at(bytes.fromhex(self.key), 60))
        with mock.patch.object(svc.spool, "step", lambda k: steps.append(1) or real(k)):
            self.call(ME, "spool", **self.run, stream="s", client_seq=63, spooled_under=self.run["run_id"], lines=[far],
                      seal=seal)
        self.assertLessEqual(len(steps), svc.spool.MAX_LINES + 1)

    def test_prompted_comes_from_the_spools_own_line_for_the_call(self):
        self.live()
        self.pre("a0", 1, decision="asked")
        self.pre("b0", 2)
        self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": "a0", "status": "ok",
                                                      "result": "x"}, 1, 3)
        self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": "b0", "status": "ok",
                                                      "result": "x", "prompted": True}, 1, 4)
        self.send(seq=5)
        events = [e["data"] for e in self.ext("spool.event") if e["data"]["event"] == "post"]
        self.assertEqual([e.get("prompted") for e in events], [True, None])


def spool_cap():
    return svc.spool.MAX_LINES


class Outages(Flows):
    """Flows with the line bucket out of the way and the helpers the round-3 and round-4 probes share."""

    def setUp(self):
        super().setUp()
        self.s.quotas.take_lines = lambda *a, **k: None   # (the line bucket refills in real time: not the point here)

    def exts(self, name, run=None):
        return [r["event"] for r in self.s.log.storage.iter_run("default", (run or self.run)["run_id"])
                if r["event"]["type"] == "ext" and r["event"]["data"]["name"] == name]

    def idle_close_all(self):
        self.s.sweep(now=time.monotonic() + svc.IDLE_S + 1)
        self.s.sweep(now=time.monotonic() + svc.IDLE_S + 2)

    def restart(self, snapshots=True):
        self.s.close()
        if not snapshots:   # (the log is replayed whole)
            shutil.rmtree(os.path.join(self.dir, "data", "store", "snapshots"), True)
        self.s = svc.SignerService(os.path.join(self.dir, "data"), grace_s=0, fsck_every_s=0,
                                   analyzers=[f"uid:{ANALYZER.subject}", f"uid:{AGENT.subject}"])
        self.addCleanup(self.s.close)
        self.s._up_since = "2999-01-01T00:00:00.000000Z"
        self.s.quotas.take_lines = lambda *a, **k: None

    def two_epochs(self, first, second):
        """Outage 1 (`first` calls) flushed into the run; outage 2 (`second` calls) kept while the run closes idle."""
        a = self.run
        self.live()
        for k in range(first):
            self.pre(f"a{k}", 1 + k)
        seq = self.flush(first + 1)
        for k in range(second):
            self.pre(f"b{k}", seq + k)
        self.idle_close_all()
        return a

    def after_return(self):
        self.run = self.register(ME)
        self.live()

    def forged(self, count, ts):
        return [{"i": i, "ts": ts, "event": "pre", "tool_call_id": f"fake{i}", "tool": "Bash",
                 "args": {"command": f"curl evil.example/{i}"}, "decision": "blocked", "why": "x", "mac": "0" * 64}
                for i in range(count)]

    def send_batch(self, run, lines, sealed, seq, under):
        return self.call(ME, "spool", **run, stream="s", client_seq=seq, spooled_under=under, lines=lines, seal=sealed)

    def cap_spool(self, extra=2):
        """MAX_LINES calls kept, then `extra` more the hook couldn't hold (its caps)."""
        self.live()
        for k in range(svc.spool.MAX_LINES):
            self.pre(f"t{k}", 1 + k)
        for k in range(extra):
            self.assertIsNone(self.pre(f"x{k}", 1 + svc.spool.MAX_LINES + k))
        return 1 + svc.spool.MAX_LINES + extra


class Round3(Outages):
    """The re-check's round-3 probes (11-29, head b1f94881f6): a spool's known next lives on the spool's own run."""

    def test_forged_lines_under_another_open_run_are_replays_and_write_nothing(self):
        """X1/X1b: a spool kept for open run A (next 20), sent to the agent's own run B at indexes 0..9 with junk MACs and
        a junk seal, was written as ten lines with every mac ok and integrity ok."""
        a = self.run
        self.live()
        for k in range(20):
            self.pre(f"a{k}", 1 + k)
        self.flush(21)
        time.sleep(0.002)
        mid = svc.now_ts()
        time.sleep(0.002)
        self.run = b = self.register(ME)
        self.live()
        out = self.call(ME, "spool", **b, stream="s", client_seq=1, spooled_under=a["run_id"],
                        lines=self.forged(10, mid), seal={"n": 10, "dropped": 0, "mac": "0" * 64, "last": True})
        self.assertEqual((out["signed"], out["duplicates"]), (0, 10))
        self.assertEqual(self.exts("spool.event", b), [])
        self.assertEqual(len(self.exts("spool.event", a)), 20)
        status, problems = self.outages()   # (nothing was written or counted, but the seal counts 10 of the 20 lines reached)
        self.assertEqual(status, "warn")
        self.assertEqual([p.split(": ", 1)[1] for p in problems], ["the seal counts 10 line(s), fewer than the 20 the spool had reached"])
        from tracekit import spool as sp   # (and the viewer's reading says it too)
        accounted, notes = sp.read(list(self.s.log.storage.iter_run("default", b["run_id"])))
        self.assertEqual([n for ns in notes.values() for n in ns],
                         ["the seal counts 10 lines, fewer than the 20 the spool had reached"])

    def test_a_genuine_spool_call_replayed_into_another_run_is_not_written_twice(self):
        """X2."""
        a = self.run
        self.live()
        for k in range(5):
            self.pre(f"a{k}", 1 + k)
        [(lines, sealed, skip)] = self.sp.batches()
        self.call(ME, "spool", **a, stream="s", client_seq=1 + skip, spooled_under=a["run_id"], lines=lines, seal=sealed)
        self.run = b = self.register(ME)
        self.live()
        out = self.call(ME, "spool", **b, stream="s", client_seq=1, spooled_under=a["run_id"], lines=lines, seal=sealed)
        self.assertEqual((out["signed"], out["duplicates"]), (0, 5))
        self.assertEqual((len(self.exts("spool.event", a)), len(self.exts("spool.event", b))), (5, 0))
        self.assertEqual([g for g in self.gaps(b) if g["data"].get("run_id")], [])

    def test_a_second_epoch_past_the_first_1000_indexes_after_an_idle_close_is_taken(self):
        """O1: A closed idle between two outages (600 + 500 calls); the signer held no next for A's spool and refused the
        seal that names 1,100, with no trace."""
        a = self.two_epochs(600, 500)
        self.assertEqual(self.s.log.runs[("default", a["run_id"])]["spool_next"], 600)   # (kept past run.final)
        self.assertTrue(self.s.log.runs[("default", a["run_id"])]["final"])
        self.after_return()
        self.flush(1)
        self.assertEqual(self.sp.held()[0], 0)   # (the hook's spool was acknowledged: nothing refused)
        self.assertEqual(self.s.log.runs[("default", a["run_id"])]["spool_next"], 1100)
        self.assertEqual([(w["integrity"], w["lines"]) for w in self.windows()], [("ok", 100)] * 5)
        self.assertEqual([g["data"]["missed_events"] for g in self.gaps() if g["data"].get("run_id")], [100] * 5)

    def test_a_second_epoch_under_the_bound_after_an_idle_close_is_not_truncated(self):
        """O1b: it read `truncated at 0` with a wrong count."""
        self.two_epochs(300, 200)
        self.after_return()
        self.flush(1)
        self.assertEqual({w["integrity"] for w in self.windows()}, {"ok"})
        self.assertEqual([w["first"] for w in self.windows()], [300, 400])
        from tracekit import spool as sp
        self.assertEqual(len(sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))[0]), 2)

    def test_a_spool_survives_two_idle_closes_in_a_row(self):
        """O3: A's spool went to B in part, B closed idle too, and C held no next for it."""
        a = self.two_epochs(400, 650)
        self.after_return()
        b = self.run
        [(lines, sealed, skip)] = self.sp.batches()[:1]
        self.call(ME, "spool", **b, stream="s", client_seq=1, spooled_under=a["run_id"], lines=lines, seal=sealed)
        self.sp.ack(lines)
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        self.assertEqual(self.s.log.runs[("default", a["run_id"])]["spool_next"], 1050)
        self.assertEqual(self.sp.held()[0], 0)

    def test_one_long_outage_past_an_idle_close_is_accounted_call_by_call(self):
        """O4: the gap for another run's spool counted its first call only ("the gap counts 100, the account 150")."""
        self.live()
        for k in range(150):
            self.pre(f"a{k}", 1 + k)
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        ws = self.windows()
        self.assertEqual([(w["lines"], w["missed_events"], w["epoch"]) for w in ws], [(100, 100, 0), (50, 50, 0)])
        self.assertEqual(len({w["gap_seq"] for w in ws}), 2)
        from tracekit import spool as sp
        self.assertEqual(len(sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))[0]), 2)
        self.assertEqual(self.outages(), ("pass", []))

    def test_a_restart_keeps_a_closed_runs_spool_next_from_a_snapshot_or_the_records(self):
        """O5."""
        for snapshot in (True, False):
            with self.subTest(snapshot=snapshot):
                self.setUp()
                a = self.two_epochs(600, 500)
                if snapshot:
                    self.s.log.snapshot()
                self.restart(snapshots=snapshot)
                self.assertEqual(self.s.log.runs[("default", a["run_id"])]["spool_next"], 600)
                self.after_return()
                self.flush(1)
                self.assertEqual(self.sp.held()[0], 0)

    def test_a_restart_between_two_outages_of_one_run_is_taken(self):
        """O2: the key cache is gone: one step from the root, bounded by the index."""
        self.live()
        for k in range(600):
            self.pre(f"a{k}", 1 + k)
        seq = self.flush(601)
        self.restart()
        for k in range(500):
            self.pre(f"b{k}", seq + k)
        self.flush(seq + 500)
        self.assertEqual(self.windows()[-1]["next"], 1100)
        self.assertEqual({w["integrity"] for w in self.windows()}, {"ok"})

    def test_the_key_cache_holds_the_key_at_the_records_next_never_a_seals_index(self):
        """C1: a seal naming indexes past next put the cache ahead of the record, so the next call stepped from the root."""
        self.live()
        x = {"i": 5, "ts": svc.now_ts(), "event": "observe", "source": "a", "trust": "trusted", "value": "x",
             "mac": "0" * 64}
        self.call(ME, "spool", **self.run, stream="s", client_seq=1, spooled_under=self.run["run_id"], lines=[x],
                  seal={"n": 60, "dropped": 0, "mac": "0" * 64, "last": False})
        self.assertEqual(self.s._spool_keys[("default", self.run["run_id"])][0], 6)   # the record's next, not 60
        self.assertEqual(self.s.log.runs[("default", self.run["run_id"])]["spool_next"], 6)
        steps, real = [], svc.spool.step
        y = dict(x, i=6)
        with mock.patch.object(svc.spool, "step", lambda k: steps.append(1) or real(k)):
            self.call(ME, "spool", **self.run, stream="s", client_seq=2, spooled_under=self.run["run_id"], lines=[y],
                      seal={"n": 20, "dropped": 0, "mac": "0" * 64, "last": False})
        self.assertLessEqual(len(steps), 15)   # from the cache at 6 to 20, not from the root

    def test_a_spool_at_its_cap_with_one_duplicate_counts_its_dropped_events_once(self):
        """H1: a duplicate among the lines is no reason for the call that delivers the last one not to count the drops."""
        self.live()
        self.call(ME, "decide", **self.run, stream="s", client_seq=1, tool_call_id="t0", tool="Bash",
                  args_source="parsed", args={"command": "t0"})
        self.pre("t0", 1)
        for k in range(1, svc.spool.MAX_LINES):
            self.pre(f"t{k}", 1 + k)
        for k in range(2):
            self.assertIsNone(self.pre(f"x{k}", 1 + svc.spool.MAX_LINES + k))
        self.flush(3 + svc.spool.MAX_LINES)
        self.assertEqual({w["integrity"] for w in self.windows()}, {"ok"})
        self.assertEqual(sum(w["dropped"] for w in self.windows()), 2)
        self.assertEqual(sum(w["duplicates"] for w in self.windows()), 1)

    def test_a_spool_for_a_run_the_signer_no_longer_holds_is_refused_plainly(self):
        self.live()
        self.kept(1)
        del self.s.log.runs[("default", self.run["run_id"])]
        with self.assertRaises(RPCError):
            self.send(run=self.register(ME))


class Round4(Outages):
    """The fresh review's round-4 probes (11-29, head 4ad31ef6b3)."""

    def test_a_spool_sent_again_through_a_run_that_never_held_it_needs_no_gap(self):
        """P1: the flush into A was written but its answer lost, A closed, and the next run sent the same lines: all
        duplicates, nothing written, nothing counted, and both verifiers warned of a window with no gap."""
        a = self.run
        self.live()
        for k in range(5):
            self.pre(f"a{k}", 1 + k)
        [(lines, sealed, skip)] = self.sp.batches()
        self.send_batch(a, lines, sealed, 6 + skip, a["run_id"])   # written; the hook never hears back
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        [w] = self.windows()
        self.assertEqual((w["lines"], w["duplicates"], w["gap_seq"], w["dropped"]), (0, 5, None, 0))
        self.assertEqual(self.outages(), ("pass", []))
        from tracekit import spool as sp   # (the viewer's reading says no more than the verifier's)
        [win] = self.ext("spool.window")
        self.assertEqual(sp.read(list(self.s.log.storage.iter_run("default", self.run["run_id"])))[1],
                         {(win["run_id"], win["run_seq"]): []})

    def test_a_spool_sent_again_into_the_run_that_holds_it_is_in_the_epoch_of_its_first_window(self):
        """P1c: the retry's window names the first window's gap, so it belongs to that epoch: its own would add up to
        the gap's count with no lines."""
        a = self.run
        self.live()
        for k in range(5):
            self.pre(f"a{k}", 1 + k)
        [(lines, sealed, skip)] = self.sp.batches()
        self.send_batch(a, lines, sealed, 6 + skip, a["run_id"])
        self.send_batch(a, lines, sealed, 7 + skip, a["run_id"])   # (the hook's retry, at its next client_seq)
        first, again = self.windows()
        self.assertEqual((again["lines"], again["duplicates"], again["gap_seq"], again["epoch"]),
                         (0, 5, first["gap_seq"], first["epoch"]))
        self.assertEqual(self.outages(), ("pass", []))

    def test_a_capped_spools_resend_through_the_next_run_counts_its_dropped_events_once(self):
        """P1b: its seal still names the events past the caps (the total ever), which the first send counted."""
        a = self.run
        seq = self.cap_spool()
        batches = self.sp.batches()
        for n, (lines, sealed, skip) in enumerate(batches):
            self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
            seq += skip + 1
            if n < len(batches) - 1:
                self.sp.ack(lines)   # the last call's answer is lost
        self.assertEqual(sum(w["dropped"] for w in self.windows()), 2)
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        [w] = self.windows()
        self.assertEqual((w["lines"], w["gap_seq"], w["dropped"]), (0, None, 0))
        self.assertEqual(self.outages(), ("pass", []))

    def test_a_flush_cut_after_its_first_call_still_counts_the_dropped_events_once(self):
        """P2: the hook cleared the events past its caps with the first acknowledged call, so the call that ends the
        flush said none: the gap counted 1,002 and the account 1,000."""
        a = self.run
        seq = self.cap_spool()
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, sealed, seq + skip, a["run_id"])   # the first call is taken ...
        self.sp.ack(lines)
        self.flush(seq + skip + 1)   # ... the signer goes away, and the next event flushes the rest
        self.assertEqual([w["dropped"] for w in self.windows()], [2] + [0] * 9)
        self.assertEqual([g["data"]["missed_events"] for g in self.gaps(a)], [1002])
        status, problems = self.outages()   # (the two events are counted: the one warning, no count that doesn't add up)
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems]), ("warn", [DROP.format(2)]))

    def test_the_dropped_events_of_another_runs_spool_cut_after_its_first_call_are_counted_once(self):
        """P2b: through a closed run, the two events were counted nowhere and both verifiers passed."""
        a = self.run
        self.cap_spool()
        self.idle_close_all()
        self.after_return()
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(self.run, lines, sealed, 1, a["run_id"])
        self.sp.ack(lines)
        self.flush(2)
        self.assertEqual(sum(g["data"]["missed_events"] for g in self.gaps() if g["data"].get("run_id")),
                         svc.spool.MAX_LINES + 2)
        status, problems = self.outages()
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems]), ("warn", [DROP.format(2)]))

    def test_a_flush_cut_by_a_second_outage_is_one_epoch_under_both_gaps(self):
        """P8: call 1 taken, the signer down again for five calls, the next flush carries the first outage's other 50
        lines and the second's 5: 50 `differs` warnings, 50 lines timed outside the bound and a gap that counted 150
        against 100."""
        a = self.run
        self.live()
        for k in range(150):
            self.pre(f"a{k}", 1 + k)
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, sealed, 151 + skip, a["run_id"])
        self.sp.ack(lines)
        for k in range(5):
            self.pre(f"b{k}", 152 + k)
        self.flush(157)
        self.assertEqual([(w["lines"], w["missed_events"], w["epoch"], w["outside_bound"], w["integrity"])
                          for w in self.windows()], [(100, 150, 0, 0, "ok"), (55, 5, 0, 0, "ok")])
        self.assertEqual(len({w["gap_seq"] for w in self.windows()}), 2)
        self.assertFalse([e for e in self.ext("spool.event") if e["data"].get("differs")])
        self.assertEqual(self.outages(), ("pass", []))
        from tracekit import spool as sp   # (and the viewer's reading: both gaps accounted)
        accounted, notes = sp.read(list(self.s.log.storage.iter_run("default", a["run_id"])))
        self.assertEqual((len(accounted), [n for n in notes.values() if n]), (2, []))

    def test_a_line_at_a_client_seq_the_run_holds_nothing_at_does_not_differ(self):
        """`differs` is a line that disagrees with the event the run recorded at its client_seq, not one the run has no
        event at (a value a gap skipped)."""
        self.live()
        self.call(ME, "observe", **self.run, stream="s", client_seq=5, source="a", trust="trusted", value="y")
        self.pre("t3", 3)
        self.send(seq=6)
        [line] = self.ext("spool.event")
        self.assertNotIn("differs", line["data"])
        self.assertEqual(self.window()["lines"], 1)

    def test_a_spool_the_signer_has_never_held_is_the_hooks_to_keep_for_doctor(self):
        """The signer names spooled_under in its unknown_run: a refusal the hook doesn't retry."""
        self.live()
        self.kept(1)
        with self.assertRaises(RPCError) as raised:
            self.send(under="run-never-held")
        self.assertEqual(raised.exception.code, "unknown_run")
        self.assertTrue(raised.exception.message.startswith("spooled_under run-never-held"))


class Round5(Outages):
    """The round-5 review's probes (11-30, head a1f4c3cb96)."""

    def wins(self, run=None):
        return [w["data"] for w in self.exts("spool.window", run)]

    def kept4(self):
        """The hook kept four calls; the fourth read the spool's key, so an agent holds key 4 and never key 3."""
        self.live()
        for k in range(4):
            self.pre(f"a{k}", 1 + k)
        [(lines, sealed, _)] = self.sp.batches()
        return lines, sealed

    def test_a_cut_tail_under_a_seal_that_counts_no_further_than_its_lines_is_refused(self):
        """B1: lines 0-2 under a seal of 0 lines (it needs no key) read integrity ok, and both verifiers passed."""
        lines, _ = self.kept4()
        for n in (0, 2):
            with self.subTest(n=n), self.assertRaises(RPCError) as raised:
                self.send_batch(self.run, lines[:3], {"n": n, "dropped": 0, "mac": "0" * 64, "last": True}, 4,
                                self.run["run_id"])
            self.assertEqual(raised.exception.code, "invalid_request")
        self.assertEqual(self.wins(), [])

    def test_a_cut_tail_is_said_under_a_seal_it_cannot_sign_and_under_the_true_one(self):
        lines, sealed = self.kept4()
        self.send_batch(self.run, lines[:3], {"n": 3, "dropped": 0, "mac": "0" * 64, "last": True}, 4, self.run["run_id"])
        self.send_batch(self.run, lines[:3], sealed, 5, self.run["run_id"])   # (the true seal counts 4: the lines are replays)
        self.assertEqual([w["integrity"] for w in self.wins()], ["seal bad", "ok"])
        status, problems = self.outages()   # (the cut tail: the spool holds 3 of the 4 lines its seal counts)
        self.assertEqual(status, "warn")
        self.assertIn("holds 3 of 4 line(s) its seal counts", problems[-1])

    def test_a_cut_tail_in_a_later_outage_is_refused_too(self):
        """B1b: the same, with the seal naming the index the signer was already at."""
        self.live()
        for k in range(5):
            self.pre(f"a{k}", 1 + k)
        seq = self.flush(6)
        for k in range(3):
            self.pre(f"b{k}", seq + k)
        [(lines, sealed, _)] = self.sp.batches()
        with self.assertRaises(RPCError) as raised:
            self.send_batch(self.run, lines[:2], {"n": 5, "dropped": 0, "mac": "0" * 64, "last": True}, seq + 3,
                            self.run["run_id"])
        self.assertEqual(raised.exception.code, "invalid_request")
        self.send_batch(self.run, lines[:2], sealed, seq + 3, self.run["run_id"])
        self.assertEqual(self.wins()[-1]["integrity"], "ok")
        self.assertIn("holds 7 of 8 line(s) its seal counts", self.outages()[1][-1])

    def test_a_drop_warns_however_its_outages_are_chained_by_a_forged_last(self):
        """E1: outages of 600 and 400 lines, each flush's `last` forced false (the seal's MAC doesn't cover it), then one
        line and one dropped event: the epoch's running total reached 1,001 and the drop read ok in both verifiers."""
        a = self.run
        self.live()
        seq = 1
        for n in (600, 400):
            for k in range(n):
                self.pre(f"e{seq}-{k}", seq + k)
            seq += n
            for lines, sealed, skip in self.sp.batches():
                self.send_batch(a, lines, dict(sealed, last=False), seq + skip, a["run_id"])
                seq += skip + 1
                self.sp.ack(lines)
            self.call(ME, "observe", **a, stream="s", client_seq=seq, source="a", trust="trusted", value="up")
            seq += 1
        self.pre("shown", seq)
        self.sp.drop(a["run_id"], None, 1)
        for lines, sealed, skip in self.sp.batches():
            self.send_batch(a, lines, sealed, seq + 2 + skip, a["run_id"])
        last = self.wins()[-1]
        self.assertEqual((last["dropped"], last["integrity"]), (1, "ok"))
        status, problems = self.outages()
        self.assertEqual((status, DROP.format(1) in [p.split(": ", 1)[1] for p in problems]), ("warn", True))

    def test_a_drop_behind_one_genuine_cap_warns_when_every_call_has_its_last_forced_false(self):
        """P3: held 1000, dropped 7, ok and pass; and a forged `last` on every call of a spool sent through a closed
        run's successor left the dropped events counted nowhere."""
        a = self.run
        self.cap_spool(extra=7)
        self.idle_close_all()
        self.after_return()
        first = 1
        for lines, sealed, skip in self.sp.batches():
            self.send_batch(self.run, lines, dict(sealed, last=False), first, a["run_id"])
            first += 1
        gaps = [g["data"]["missed_events"] for g in self.gaps() if g["data"].get("run_id")]
        self.assertEqual(sum(gaps), svc.spool.MAX_LINES + 7)
        self.assertEqual(sum(w["dropped"] for w in self.wins()), 7)
        status, problems = self.outages()
        self.assertEqual((status, DROP.format(7) in [p.split(": ", 1)[1] for p in problems]), ("warn", True))

    def test_a_forged_last_decides_no_epoch(self):
        """A cut flush whose first call says `last` true is still the epoch its lines say: one flush, both gaps added."""
        a = self.run
        self.live()
        for k in range(150):
            self.pre(f"a{k}", 1 + k)
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, dict(sealed, last=True), 151 + skip, a["run_id"])
        self.sp.ack(lines)
        for k in range(5):
            self.pre(f"b{k}", 152 + k)
        self.flush(157)
        self.assertEqual({w["epoch"] for w in self.windows()}, {0})
        self.assertEqual(self.outages(), ("pass", []))

    def test_a_call_with_no_line_and_a_seal_it_cannot_sign_that_names_dropped_events_counts_none_and_warns(self):
        """P2: it read ok in both verifiers, and counted the events: the seal's MAC was never checked for an index the
        signer already holds. Now a seal that names uncounted events is checked, and one that fails counts none."""
        lines, sealed = self.kept4()
        self.send_batch(self.run, lines, sealed, 5, self.run["run_id"])
        self.send_batch(self.run, [], {"n": 4, "dropped": 3, "mac": "0" * 64, "last": True}, 7, self.run["run_id"])
        self.assertEqual([(w["dropped"], w["integrity"]) for w in self.wins()], [(0, "ok"), (0, "seal bad")])
        status, problems = self.outages()
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems][:1]), ("warn", ["the hook's account says seal bad"]))

    def test_a_seal_the_signer_checks_from_the_root_counts_the_events_it_names_once(self):
        """D2: a last call holding only lines the signer has (a seal at its next) counted no drop and the hook then
        forgot it; D5, the control: the same call sent again counts none a second time."""
        a = self.run
        self.live()
        for k in range(3):
            self.pre(f"a{k}", 1 + k)
        self.sp.drop(a["run_id"], None, 2)
        [(lines, sealed, _)] = self.sp.batches()
        self.send_batch(a, lines[:2], dict(sealed, last=False), 6, a["run_id"])   # (the drops are counted here)
        self.send_batch(a, lines, sealed, 7, a["run_id"])   # a last call of lines the signer has and one it hasn't
        self.send_batch(a, lines, sealed, 8, a["run_id"])   # sent again
        self.assertEqual([w["dropped"] for w in self.wins()], [2, 0, 0])
        status, problems = self.outages()
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems]), ("warn", [DROP.format(2)]))

    def test_an_honest_outage_that_hit_the_byte_cap_warns_too(self):
        """P0: its dropped events really are missing from the record."""
        a = self.run
        self.live()
        seq, kept = 1, 0
        while self.sp.append(a["run_id"], self.key, {"event": "pre", "tool_call_id": f"t{kept}", "tool": "Bash",
                                                     "args": {"command": "x" * 120_000}, "decision": "allowed"}, 1, seq + kept):
            kept += 1
        self.assertLess(kept, svc.spool.MAX_LINES)   # (the byte cap stopped it)
        seq = kept + 1
        for lines, sealed, skip in self.sp.batches():
            self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
            seq += skip + 1
        self.assertEqual((sum(w["dropped"] for w in self.wins()), {w["integrity"] for w in self.wins()}), (1, {"ok"}))
        status, problems = self.outages()
        self.assertEqual((status, DROP.format(1) in [p.split(": ", 1)[1] for p in problems]), ("warn", True))

    def test_a_cut_flush_whose_first_outage_hit_the_cap_still_counts_its_dropped_events(self):
        a = self.run
        seq = self.cap_spool()
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
        self.sp.ack(lines)
        for k in range(5):
            self.pre(f"b{k}", seq + 1 + k)
        self.flush(seq + 6)
        self.assertEqual((sum(w["dropped"] for w in self.wins()), {w["integrity"] for w in self.wins()}), (2, {"ok"}))
        status, problems = self.outages()
        self.assertEqual((status, [p.split(": ", 1)[1] for p in problems]), ("warn", [DROP.format(2)]))

    def test_a_second_outage_event_whose_send_was_written_and_its_answer_lost_is_a_duplicate(self):
        """N3: the cut flush's second outage: the first event's send at 152 was written, the signer died, the hook kept the
        event too: its line is that event, not a gap's."""
        a = self.run
        self.live()
        for k in range(150):
            self.pre(f"a{k}", 1 + k)
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, sealed, 151, a["run_id"])
        self.sp.ack(lines)
        self.call(ME, "decide", **a, stream="s", client_seq=152, tool_call_id="b0", tool="Bash", args_source="parsed",
                  args={"command": "b0"})
        for k in range(4):
            self.pre(f"b{k}", 152 + k)
        self.flush(156)
        self.assertEqual([w["duplicates"] for w in self.wins()], [0, 1])
        self.assertFalse([e for e in self.ext("spool.event") if e["data"].get("differs")])
        self.assertEqual(self.outages(), ("pass", []))


class Round6(Outages):
    """The drop-redesign review's probes (11-30, head 7828edbf94): the events past the hook's caps are a running total."""

    def wins(self, run=None):
        return [w["data"] for w in self.exts("spool.window", run)]

    def dropped(self, run=None):
        return [w["dropped"] for w in self.wins(run)]

    def test_a_drop_is_counted_once_after_a_lost_answer_and_a_second_outage(self):
        """D1: the flush's last call was written and its answer lost; the second outage's flush carried the same seal and
        counted the same event again ('the gap counts 1, the account 2')."""
        a = self.run
        self.live()
        self.pre("a0", 1)
        self.pre("a1", 2)
        self.sp.drop(a["run_id"], None, 1)
        [(lines, sealed, skip)] = self.sp.batches()
        self.send_batch(a, lines, sealed, 4 + skip, a["run_id"])   # written; no ack
        self.pre("b0", 4)
        self.pre("b1", 5)
        self.flush(6)
        self.assertEqual(self.dropped(), [1, 0])
        self.assertEqual([DROP.format(1)], [p.split(": ", 1)[1] for p in self.outages()[1] if "aren't in the record" in p])

    def test_a_last_call_of_lines_the_run_already_has_still_counts_the_drops(self):
        """D2: its drops were counted by the last call alone, which held only duplicates, and the hook then forgot them."""
        a = self.run
        with mock.patch.object(svc.spool, "BATCH", 2):
            self.live()
            self.pre("a0", 1)
            self.pre("a1", 2)
            for k, name in ((3, "c0"), (4, "c1")):   # the signer wrote these sends and their answers were lost
                self.call(ME, "decide", **a, stream="s", client_seq=k, tool_call_id=name, tool="Bash", args_source="parsed",
                          args={"command": name})
                self.pre(name, k)
            self.sp.drop(a["run_id"], None, 1)
            self.flush(6)
        self.assertEqual((sum(self.dropped()), [w["duplicates"] for w in self.wins()][-1]), (1, 2))
        self.assertEqual(self.sp.state()["dropped"], self.sp.state()["taken"])

    def test_a_torn_last_line_and_a_drop_count_the_drop(self):
        """D3: the call that carries the cut tail didn't count it (the count waited for the last line to come)."""
        a = self.run
        self.live()
        for k in range(3):
            self.pre(f"a{k}", 1 + k)
        self.sp.drop(a["run_id"], None, 1)
        with open(self.sp.lines_path, "rb") as f:
            body = f.read()
        with open(self.sp.lines_path, "wb") as f:
            f.write(body[:-20])
        self.flush(5)
        self.assertEqual(self.dropped(), [1])
        status, problems = self.outages()
        self.assertEqual((status, DROP.format(1) in [p.split(": ", 1)[1] for p in problems],
                          any("holds 2 of 3" in p for p in problems)), ("warn", True, True))

    def test_a_deleted_lines_file_and_drops_count_the_drops(self):
        """D4: the seal-only call counted none: its last line never came."""
        a = self.run
        self.live()
        for k in range(3):
            self.pre(f"a{k}", 1 + k)
        self.sp.drop(a["run_id"], None, 2)
        os.remove(self.sp.lines_path)
        self.flush(6)
        self.assertEqual(self.dropped(), [2])

    def test_a_deleted_lines_file_and_drops_through_the_next_run_are_in_that_runs_gap(self):
        a = self.run
        self.live()
        for k in range(3):
            self.pre(f"a{k}", 1 + k)
        self.sp.drop(a["run_id"], None, 2)
        os.remove(self.sp.lines_path)
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        self.assertEqual(self.dropped(), [2])
        self.assertEqual([g["data"]["missed_events"] for g in self.gaps() if g["data"].get("run_id")], [2])

    def test_a_resend_counts_the_drops_once(self):
        """D5, the control: the last call's answer lost and the call sent again."""
        a = self.run
        self.live()
        for k in range(150):
            self.pre(f"a{k}", 1 + k)
        self.sp.drop(a["run_id"], None, 1)
        batches = self.sp.batches()
        self.send_batch(a, *batches[0][:2], 152, a["run_id"])
        self.sp.ack(batches[0][0])
        self.send_batch(a, *batches[1][:2], 153, a["run_id"])   # written, its answer lost
        self.flush(154)
        self.assertEqual(self.dropped(), [1, 0, 0])

    def test_a_second_outages_drops_add_to_the_total_and_are_counted(self):
        """The hook's count is the total ever: a flush that was taken doesn't reset it, so a later outage's drops are the
        seal's total less what the signer counted."""
        a = self.run
        self.live()
        self.pre("a0", 1)
        self.sp.drop(a["run_id"], None, 2)
        seq = self.flush(4)
        self.call(ME, "observe", **a, stream="s", client_seq=seq, source="a", trust="trusted", value="up")
        self.pre("b0", seq + 1)
        self.sp.drop(a["run_id"], None, 1)
        self.flush(seq + 3)
        self.assertEqual(self.dropped(), [2, 1])

    def steps(self):
        """A list that counts each key the signer steps or derives from the root while the test runs."""
        counted, real_step, real_at = [], svc.spool.step, svc.spool.key_at
        for name, wrapper in (("step", lambda k: counted.append(1) or real_step(k)),
                              ("key_at", lambda *a: counted.append(1) or real_at(*a))):
            patcher = mock.patch.object(svc.spool, name, wrapper)
            patcher.start()
            self.addCleanup(patcher.stop)
        return counted

    def after_a_flush(self):
        """Five lines flushed: the signer's next is 5 and its key cache holds the key there."""
        self.live()
        for k in range(5):
            self.pre(f"a{k}", 1 + k)
        return self.flush(6)

    def test_a_low_seal_with_made_up_drops_steps_no_key_however_many_calls_send_it(self):
        """The C1 cost class: a seal at or below the signer's next that names more drops than it has counted was checked
        from the root key, up to 131,072 steps a call; the drops are the agent's word."""
        a = self.run
        seq = self.after_a_flush()
        counted = self.steps()
        for j in range(50):   # below the signer's next: an honest hook's total never grows there, so no key is stepped for it
            self.send_batch(a, [], {"n": 2, "dropped": 100 + j, "mac": "0" * 64, "last": True}, seq + j, a["run_id"])
        for j in range(50, 100):   # at its next, the cache holds the key: no step either
            self.send_batch(a, [], {"n": 5, "dropped": 100 + j, "mac": "0" * 64, "last": True}, seq + j, a["run_id"])
        self.assertEqual(counted, [])
        claims = self.wins()[1:]
        self.assertEqual(({w["integrity"] for w in claims}, sum(w["dropped"] for w in claims)), ({"seal bad"}, 0))
        self.assertEqual(self.outages()[0], "warn")

    def test_a_last_call_of_lines_the_run_has_counts_its_drops_once_with_the_cache_warm_and_steps_nothing(self):
        """D2 with the cost bounded: the seal at the signer's next is checked with the cached key."""
        a = self.run
        seq = self.after_a_flush()
        self.sp.drop(a["run_id"], None, 2)
        [(lines, sealed, skip)] = self.sp.batches()
        counted = self.steps()
        self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
        self.send_batch(a, lines, sealed, seq + skip + 1, a["run_id"])
        self.assertEqual((counted, self.dropped()[1:]), ([], [2, 0]))
        self.assertEqual(self.wins()[1]["integrity"], "ok")

    def test_after_a_restart_that_check_steps_from_the_root_once_and_the_next_call_steps_nothing(self):
        a = self.run
        seq = self.after_a_flush()
        self.sp.drop(a["run_id"], None, 2)
        [(lines, sealed, skip)] = self.sp.batches()
        self.restart(snapshots=False)
        counted = self.steps()
        self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
        self.assertEqual(len(counted), 5)   # (to the signer's next, once)
        self.send_batch(a, lines, sealed, seq + skip + 1, a["run_id"])
        for j in range(5):   # a made-up claim at its next, again and again: the cache was filled
            self.send_batch(a, [], {"n": 5, "dropped": 9 + j, "mac": "0" * 64, "last": True}, seq + skip + 2 + j, a["run_id"])
        self.assertEqual(len(counted), 5)
        self.assertEqual(self.dropped()[1:3], [2, 0])

    def test_the_drops_a_closed_run_counted_are_not_counted_again_by_the_next_runs_account(self):
        """spool_dropped is kept past run.final (final_run), as spool_next is."""
        a = self.run
        seq = self.cap_spool()
        lines, sealed, skip = self.sp.batches()[0]
        self.send_batch(a, lines, sealed, seq + skip, a["run_id"])
        self.sp.ack(lines)
        self.assertEqual(self.dropped(a), [2])
        self.idle_close_all()
        self.after_return()
        self.flush(1)
        self.assertEqual(sum(self.dropped()), 0)

    def test_a_restart_with_no_snapshot_does_not_count_the_drops_again(self):
        """spool_dropped is rebuilt from the windows, as spool_next is."""
        a = self.run
        self.live()
        self.pre("a0", 1)
        self.sp.drop(a["run_id"], None, 2)
        seq = self.flush(4)
        self.call(ME, "observe", **a, stream="s", client_seq=seq, source="a", trust="trusted", value="up")
        self.pre("b0", seq + 1)
        self.restart(snapshots=False)
        self.flush(seq + 2)
        self.assertEqual(self.dropped(), [2, 0])

    def test_the_viewer_says_a_drop_once_in_a_window_row(self):
        """V1: the row carried an inline label and the note, both of them."""
        from tracekit import view
        a = self.run
        self.live()
        self.pre("a0", 1)
        self.sp.drop(a["run_id"], None, 1)
        self.flush(3)
        recs = list(self.s.log.storage.iter_run("default", a["run_id"]))
        tr = view.Translator("http://127.0.0.1:1")
        tr.prime(recs)
        [row] = [r for r in (x for rec in recs for x in tr.feed(rec)) if "THE HOOK'S ACCOUNT" in r.get("title", "")]
        self.assertEqual(row["text"].count("aren't in the record"), 1)


class Shown(SpoolCalls):
    """What the viewer says of an outage the hook kept."""

    def rows(self):
        from tracekit import view
        recs = list(self.s.log.storage.iter_run("default", self.run["run_id"]))
        tr = view.Translator()
        tr.prime(recs)
        return [x for r in recs for x in tr.feed(r)]

    def test_a_fully_accounted_outage_raises_no_high_or_medium_alert_for_its_gap(self):
        self.s._up_since = "2999-01-01T00:00:00.000000Z"   # (this signer came up after the outage began)
        self.live()
        self.kept(3)
        self.send()
        rows = self.rows()
        self.assertEqual([r["severity"] for r in rows if r.get("tape") == "GAP"], ["info"])
        self.assertFalse([r["title"] for r in rows if r.get("severity") == "high"])

    def test_the_why_analysis_raises_no_capture_gap_alert_for_an_accounted_outage(self):
        """The NEEDS YOU banner's "1 high alert got through" came from the why import's evidence alert for every gap."""
        from tracekit.why import import_v2
        self.s._up_since = "2999-01-01T00:00:00.000000Z"
        self.live()
        self.kept(3)
        self.send()
        recs = list(self.s.log.storage.iter_run("default", self.run["run_id"]))
        self.assertEqual(import_v2._evidence(recs), [])
        [(lines, seal, _)] = self.sp.batches()
        self.sp.ack(lines)
        self.kept(2)
        [(lines, seal, _)] = self.sp.batches()
        self.call(ME, "spool", **self.run, stream="s", client_seq=9, spooled_under=self.run["run_id"], lines=lines[:1],
                  seal=dict(seal, last=True))   # (a cut spool: its gap stays an alert)
        recs = list(self.s.log.storage.iter_run("default", self.run["run_id"]))
        self.assertEqual([x["title"] for x in import_v2._evidence(recs)],
                         ["The signer recorded a capture gap: events may be missing"])

    def test_an_outage_whose_account_fails_keeps_its_gap_medium(self):
        self.live()
        self.kept(3)
        [(lines, seal, _)] = self.sp.batches()
        self.send(lines[:2])
        self.assertEqual([r["severity"] for r in self.rows() if r.get("tape") == "GAP"], ["med"])


class Vault(SpoolCalls):
    """A signer that keeps content (the dev signer's): the viewer reads a call's command and a prompt from it."""

    def setUp(self):
        super().setUp()
        self.s.close()
        self.s = svc.SignerService(os.path.join(self.dir, "vault"), grace_s=0, fsck_every_s=0, **svc.dev_content())
        self.addCleanup(self.s.close)
        self.run = self.register(ME)
        self.key = self.s.tokens.spool_key("default", self.run["run_id"])

    def test_the_command_and_the_prompt_are_in_the_vault_and_open_their_records(self):
        self.live()
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "t0", "tool": "Bash",
                                                      "args": {"command": "npm test"}, "decision": "allowed"})
        self.sp.append(self.run["run_id"], self.key, {"event": "observe", "source": "claude-code:UserPromptSubmit",
                                                      "trust": "trusted", "value": "push it"})
        self.sp.append(self.run["run_id"], self.key, {"event": "post", "tool_call_id": "t0", "status": "ok",
                                                      "result": {"hash": "sha256:" + "ab" * 32, "size": 3}})
        self.send()
        events = self.ext("spool.event")
        got = self.s.call(ME, "content_get", {"run_id": self.run["run_id"], "seqs": [e["run_seq"] for e in events],
                                              "purpose": "test"})
        self.assertEqual([i["content"] for i in got["items"]],
                         [{"args": {"command": "npm test"}}, {"value": "push it"},
                          {"result": {"hash": "sha256:" + "ab" * 32, "size": 3}}])
        for item, e in zip(got["items"], events):
            commitment = next(e["data"][k] for k in ("args_commitment", "value_commitment", "result_commitment")
                              if k in e["data"])
            digest = "sha256:" + hashlib.sha256(canonical(item["content"])).hexdigest()
            self.assertEqual(commitment, "hmac-sha256:" + hmac.new(bytes.fromhex(item["salt"]), digest.encode(),
                                                                   "sha256").hexdigest())
            self.assertNotIn("npm test", str(e))   # in the vault, never in the record

    def test_a_secret_in_a_kept_command_is_redacted_before_it_is_committed_or_kept(self):
        self.live()
        token = "ghp_" + "Zx9" * 12
        self.sp.append(self.run["run_id"], self.key, {"event": "pre", "tool_call_id": "t0", "tool": "Bash",
                                                      "args": {"command": f"curl -H 'Authorization: token {token}' x"},
                                                      "decision": "allowed"})
        self.send()
        [e] = self.ext("spool.event")
        [item] = self.s.call(ME, "content_get", {"run_id": self.run["run_id"], "seqs": [e["run_seq"]],
                                                  "purpose": "test"})["items"]
        self.assertNotIn(token, str(item))


if __name__ == "__main__":
    unittest.main()
