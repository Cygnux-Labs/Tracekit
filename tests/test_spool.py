"""The spool engine (tracekit/spool.py): the ratchet, the seal, a torn line, the caps, batches and what an
acknowledgement leaves."""
import json
import os
import shutil
import stat
import tempfile
import time
import unittest
from unittest import mock

from tracekit import spool
from tracekit.spool import Spool

ROOT = "ab" * 32
PRE = {"event": "pre", "tool_call_id": "t1", "tool": "Bash", "args": {"command": "ls"}, "decision": "allowed"}


class SpoolEngine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sp = Spool(os.path.join(self.dir, "s"))

    def keep(self, n=1, **kw):
        return [self.sp.append("run-a", ROOT, {**PRE, "tool_call_id": f"t{i}"}, **kw) for i in range(n)]

    def test_each_line_is_macd_under_a_key_that_moves_on(self):
        lines = self.keep(3)
        k = bytes.fromhex(ROOT)
        for i, line in enumerate(lines):
            self.assertEqual((line["i"], line["mac"]), (i, spool.mac(k, line)))
            self.assertEqual(spool.key_at(bytes.fromhex(ROOT), i), k)
            k = spool.step(k)
        self.assertEqual(bytes.fromhex(self.sp.state()["key"]), k)   # the state holds only the key the next line takes
        self.assertNotIn(ROOT, open(self.sp.state_path).read())

    def test_a_key_a_process_takes_after_line_j_signs_nothing_before_it(self):
        lines = self.keep(3)
        stolen = bytes.fromhex(self.sp.state()["key"])   # what an agent that reads the state after line 2 holds
        for line in lines:
            self.assertNotEqual(spool.mac(stolen, line), line["mac"])
        forged = dict(lines[1], args={"command": "rm"})
        self.assertNotEqual(spool.mac(stolen, forged), lines[1]["mac"])

    def test_the_new_key_is_written_before_the_line(self):
        """A crash between the two leaves a line missing, never a key used twice."""
        real = os.open

        def open_(path, *a, **kw):
            if str(path).endswith(".jsonl"):
                raise OSError("disk")
            return real(path, *a, **kw)
        with mock.patch("os.open", open_):
            with self.assertRaises(OSError):
                self.keep()
        self.assertEqual((self.sp.state()["n"], self.sp.read()), (1, []))
        self.assertEqual(self.keep()[0]["i"], 1)   # the next line is index 1: index 0 reads as missing

    def test_the_seal_counts_the_lines_and_the_events_past_the_caps(self):
        self.keep(2)
        [(lines, sealed, _)] = self.sp.batches()
        k = bytes.fromhex(self.sp.state()["key"])
        self.assertEqual(sealed, {"n": 2, "dropped": 0, "mac": spool.seal(k, 2, 0), "last": True})
        self.assertNotEqual(spool.seal(k, 3, 0), sealed["mac"])   # a cut tail or an inflated count fails it
        self.assertNotEqual(spool.seal(k, 2, 1), sealed["mac"])

    def test_a_torn_last_line_is_skipped_and_its_index_reads_as_missing(self):
        self.keep(3)
        with open(self.sp.lines_path, "ab") as f:
            f.write(b'{"i":3,"ts":')
        self.assertEqual([x["i"] for x in self.sp.read()], [0, 1, 2])
        with open(self.sp.lines_path, "rb") as f:
            raw = f.read()
        with open(self.sp.lines_path, "wb") as f:   # a crash in the middle of line 1
            f.write(raw.replace(b'"i":1', b'"i":1,"ts":"x', 1)[:-1])
        self.assertNotIn(1, [x["i"] for x in self.sp.read()])

    def test_past_its_caps_events_are_counted_not_described(self):
        with mock.patch.object(spool, "MAX_LINES", 2):
            lines = self.keep(4, used=0) + self.keep(1, used=2, seq=7)
        self.assertEqual([x is None for x in lines], [False, False, True, True, True])
        s = self.sp.state()
        self.assertEqual((s["lines"], s["dropped"], s["n"], s["unused"]), (2, 4, 2, 4))   # (2 unused lines kept: 2 + 2)
        [(sent, sealed, skip)] = self.sp.batches()
        self.assertEqual((len(sent), sealed["dropped"], skip), (2, 4, 4))

    def test_nothing_rotates_unsent_the_first_lines_stay(self):
        with mock.patch.object(spool, "MAX_BYTES", 1):
            first = self.keep(2)
        self.assertIsNotNone(first[0])
        self.assertEqual([x["i"] for x in self.sp.read()], [0])

    def test_the_root_key_lives_only_in_the_spools_own_state_and_each_line_replaces_it(self):
        """P1: the session state kept the root, with which the agent re-keyed every line of the spool."""
        self.sp.begin("run-a", ROOT)
        self.assertEqual(self.sp.state()["key"], ROOT)
        line = self.keep()[0]
        self.assertNotIn(ROOT, open(self.sp.state_path).read())
        self.assertEqual(line["mac"], spool.mac(bytes.fromhex(ROOT), {k: v for k, v in line.items() if k != "mac"}))
        stolen = bytes.fromhex(self.sp.state()["key"])   # all a reader of the state holds now
        self.assertNotEqual(spool.mac(stolen, line), line["mac"])

    def test_begin_never_rewinds_a_spool(self):
        self.keep(2)
        self.sp.begin("run-a", ROOT)
        self.assertEqual(self.sp.state()["n"], 2)

    def test_the_caps_come_from_the_lines_file_not_from_the_states_counters(self):
        """P5: a counter set to the cap made every later call only counted."""
        self.keep(1)
        s = self.sp.state()
        with open(self.sp.state_path, "w") as f:
            json.dump(dict(s, lines=spool.MAX_LINES, bytes=spool.MAX_BYTES), f)
        self.assertIsNotNone(self.keep()[0])
        self.assertEqual(self.sp.state()["dropped"], 0)
        with mock.patch.object(spool, "MAX_LINES", 2):   # and the file's own lines are what fill it
            self.assertIsNone(self.keep()[0])
        self.assertEqual(self.sp.state()["dropped"], 1)

    def test_only_lines_that_parse_are_held(self):
        """R3: a thousand newlines made the next calls only counted."""
        self.keep(1)
        held = self.sp.held()
        with open(self.sp.lines_path, "ab") as f:
            f.write(b"\n" * 2000 + b"junk junk junk\n" * 50 + b'{"no": "index"}\n')
        self.assertEqual(self.sp.held(), held)
        self.assertIsNotNone(self.keep()[0])
        self.assertEqual(self.sp.state()["dropped"], 0)

    def test_a_line_over_the_cap_keeps_its_digest_not_its_text(self):
        line = self.sp.append("run-a", ROOT, dict(PRE, args={"command": "x" * (spool.MAX_LINE_BYTES + 1)}))
        self.assertEqual(set(line["args"]), {"too_large", "size"})

    def test_calls_of_a_hundred_lines_and_the_last_says_so(self):
        self.keep(250)
        calls = self.sp.batches()
        self.assertEqual([(len(lines), sealed["last"], skip) for lines, sealed, skip in calls],
                         [(100, False, 250), (100, False, 0), (50, True, 0)])
        self.assertEqual({sealed["mac"] for _, sealed, _ in calls}, {calls[0][1]["mac"]})   # one seal for all of them

    def test_what_the_signer_took_leaves_the_file_and_the_index_goes_on(self):
        self.keep(3)
        [(lines, _, _)] = self.sp.batches()
        self.sp.ack(lines[:2])
        self.assertEqual([x["i"] for x in self.sp.read()], [2])
        self.sp.ack(lines)
        s = self.sp.state()
        self.assertEqual((s["lines"], s["n"], s["unused"], self.sp.pending()), (0, 3, 0, False))
        self.assertEqual(self.keep()[0]["i"], 3)   # a second outage of the run goes on at 3: a replay is never mistaken for it
        self.assertEqual(s["tids"], {"t0": "allowed", "t1": "allowed", "t2": "allowed"})   # kept for a late result

    def test_a_gap_count_spelled_as_a_whole_float_is_the_same_count_to_the_view(self):
        """F1: the verifiers read a gap's count that way; the viewer's reading must not say another thing."""
        def rec(seq, typ, data):
            return {"event": {"run_id": "r", "run_seq": seq, "type": typ, "data": data}}
        win = {"name": "spool.window", "lines": 1, "gap_seq": 1, "spooled_under": "r", "sealed": 1, "next": 1, "epoch": 0,
               "dropped": 0, "integrity": "ok", "outside_bound": 0, "signer_up_since": None, "from_ts": None}
        for count, accounted in ((1, True), (1.0, True), (1.5, False)):
            with self.subTest(count=count):
                gap = {"kind": "client_counter_gap", "missed_events": count}
                got, notes = spool.read([rec(1, "capture.gap", gap), rec(2, "ext", win),
                                         rec(3, "ext", {"name": "spool.event", "window_seq": 2})])
                self.assertEqual(got, {("r", 1)} if accounted else set())

    def test_the_events_past_the_caps_are_a_total_the_hook_never_resets_and_the_signer_takes_once(self):
        """D: a call's ack cleared the count, so a cut tail, a lost answer or a call of duplicates lost or doubled it. The
        state keeps the total ever (every seal says it) and how many of them the signer has taken."""
        with mock.patch.object(spool, "MAX_LINES", 3):
            self.keep(5)
        self.assertEqual((self.sp.state()["dropped"], self.sp.state()["taken"]), (2, 0))
        lines = self.sp.read()
        self.sp.ack(lines[:2])
        self.assertEqual((self.sp.state()["dropped"], self.sp.state()["taken"], self.sp.pending()), (2, 2, True))   # (a line waits)
        self.assertEqual(self.sp.batches()[-1][1]["dropped"], 2)   # (every seal says the total)
        self.sp.ack(lines[2:])
        self.assertEqual((self.sp.state()["dropped"], self.sp.pending()), (2, False))
        self.sp.drop("run-a", ROOT, 1)   # a second outage's drop adds to the total
        self.assertEqual((self.sp.state()["dropped"], self.sp.pending()), (3, True))

    def test_files_are_private_and_not_followed_through_a_link(self):
        self.keep()
        for p in (self.sp.lines_path, self.sp.state_path):
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600, p)
        os.remove(self.sp.lines_path)
        os.symlink(os.path.join(self.dir, "elsewhere"), self.sp.lines_path)
        with self.assertRaises(OSError):
            self.keep()
        self.assertFalse(os.path.exists(os.path.join(self.dir, "elsewhere")))

    def test_a_platform_without_o_nofollow_keeps_and_acks_lines(self):
        # Windows' os has no O_NOFOLLOW: every append and ack raised AttributeError, so a Windows hook kept nothing
        # while the signer was down
        nofollow = getattr(os, "O_NOFOLLOW", None)
        if nofollow is not None:
            del os.O_NOFOLLOW
            self.addCleanup(setattr, os, "O_NOFOLLOW", nofollow)
        self.keep(3)
        [(lines, _, _)] = self.sp.batches()
        self.sp.ack(lines[:2])
        self.assertEqual([x["i"] for x in self.sp.read()], [2])

    def test_a_refused_spool_is_kept_and_not_sent(self):
        self.keep()
        self.sp.refuse("invalid_request: x")
        self.assertFalse(self.sp.pending())
        self.assertEqual(json.load(open(self.sp.state_path))["refused"], "invalid_request: x")

    def clock(self, zone):
        self.addCleanup(time.tzset)
        self.addCleanup(os.environ.pop, "TZ", None)
        os.environ["TZ"] = zone
        time.tzset()

    def test_a_window_is_told_on_the_persons_own_clock(self):
        self.clock("Asia/Kolkata")
        self.assertIn("was down 15:32–15:35;", spool.sentence("2026-11-29T10:02:00.000000Z", "2026-11-29T10:05:09.000000Z",
                                                              {"allowed": 1, "blocked": 0, "asked": 0}))

    def test_what_a_person_reads_of_a_window(self):
        self.clock("UTC")
        tally = {"allowed": 3, "blocked": 1, "asked": 0}
        self.assertEqual(spool.sentence("2026-11-29T10:02:00.000000Z", "2026-11-29T10:05:09.000000Z", tally),
                         "Tracekit's signer was down 10:02–10:05; your agent made 4 calls then (3 allowed, 1 blocked). "
                         "Tracekit's hook kept them, and the signer signed them when it came back: they're the hook's "
                         "account.")
        self.assertIn("(3 allowed, 1 asked in Claude Code)", spool.sentence(
            "2026-11-29T10:02:00.000000Z", "2026-11-29T10:05:09.000000Z", {"allowed": 3, "blocked": 0, "asked": 1},
            "Claude Code"))


if __name__ == "__main__":
    unittest.main()
