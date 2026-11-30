"""How many keys the signer steps for a `spool` call, whatever an agent sends (the cost class C1 reopened four times).

A call steps at most the indexes it names past the record's next (at most MAX_LINES) and one more, and, once for a spool
whose key cache is cold (after a restart, or evicted), the steps from the root to that next, which fill the cache at once.
A refused call leaves the cache where the record is. The property test drives a real in-process signer with seeded
random call sequences and counts `spool.step`; the regression tests are the reviewer's three probes."""
import random
from unittest import mock

from test_signer_spool import ME, Outages
from tracekit import spool
from tracekit.core import now_ts
from tracekit.signer.rpc_schema import RPCError

SEQUENCES, OPS, RESTARTS = 1000, 10, 4   # (a restart builds a whole signer: only RESTARTS sequences take one)
KINDS = ("push", "lines", "replay", "seal", "reuse", "invalid", "clear")
WEIGHTS = (3, 30, 8, 28, 8, 4, 5)


class Steps(Outages):
    def setUp(self):
        super().setUp()
        self.quiet()
        self.counting, self.taken = False, 0
        real_step = spool.step

        def step(k):
            self.taken += self.counting
            return real_step(k)
        patcher = mock.patch.object(spool, "step", step)
        patcher.start()
        self.addCleanup(patcher.stop)

    def quiet(self):
        self.s.quotas.take_event = lambda *a, **k: None   # (the buckets pace real time: not the point here)
        self.s.quotas.take_lines = lambda *a, **k: None

    def reset(self, snapshots):
        self.restart(snapshots=snapshots)
        self.quiet()

    def junk(self, i):
        return {"i": i, "ts": now_ts(), "event": "pre", "tool_call_id": f"j{i}", "tool": "Bash",
                "args": {"command": "x"}, "decision": "allowed", "mac": "0" * 64}

    def known(self, rid):
        return self.s.log.runs[("default", rid)].get("spool_next", 0)

    def seal(self, rid, n, dropped, honest):
        if not honest:
            return {"n": n, "dropped": dropped, "mac": "0" * 64, "last": True}
        key = bytes.fromhex(self.s.tokens.spool_key("default", rid))
        return {"n": n, "dropped": dropped, "mac": spool.seal(spool.key_at(key, n), n, dropped), "last": True}

    def send(self, rid, lines, seal, cs):
        """(keys stepped, the refusal's code or None) of one call."""
        self.counting, before = True, self.taken
        try:
            self.send_batch(self.run, lines, seal, cs, rid)
            code = None
        except RPCError as e:
            code = e.code
        finally:
            self.counting = False
        return self.taken - before, code

    def make(self, rnd, kind, known):
        """(lines, seal, the client_seq to use, whether the call is invalid, the indexes it names past `known`)."""
        honest = rnd.random() < .3
        dropped = rnd.choice((0, 0, 1, 3, 40))
        top = known + spool.MAX_LINES
        if kind == "push":
            i = known + spool.MAX_LINES - 1
            return [self.junk(i)], self.seal(self.run["run_id"], i + 1, 0, False), None, False, i + 1 - known
        if kind in ("lines", "reuse"):
            start = known + (rnd.choice((0, 0, 0, 1, 5, 30)))
            idx = list(range(start, min(start + rnd.randint(1, 4), top)))
            n = min(idx[-1] + 1 + rnd.choice((0, 0, 0, 2, 30)), top)
            return [self.junk(i) for i in idx], self.seal(self.run["run_id"], n, dropped, honest), None, False, n - known
        if kind == "replay" and known:
            idx = sorted(rnd.sample(range(known), min(known, rnd.randint(1, 3))))
            n = idx[-1] + 1 + rnd.choice((0, 0, 3))
            return [self.junk(i) for i in idx], self.seal(self.run["run_id"], n, dropped, honest), None, False, max(0, n - known)
        if kind == "invalid":
            if rnd.random() < .5:   # an index past the bound
                return [self.junk(top + 1)], self.seal(self.run["run_id"], top + 2, 0, False), None, True, 0
            return [self.junk(known + 3)], self.seal(self.run["run_id"], known + 2, 0, False), None, True, 0   # a seal under its line
        n = rnd.choice((0, max(known - 1, 0), known, known, known + 1, known + 1, known + 30, top))
        return [], self.seal(self.run["run_id"], min(n, top), dropped, honest), None, False, max(0, min(n, top) - known)

    def test_a_spool_call_steps_a_bounded_number_of_keys_whatever_the_agent_sends(self):
        for seed in range(SEQUENCES):
            rnd = random.Random(seed)
            self.run = self.register(ME)
            self.live()
            rid, cs, cold, used = self.run["run_id"], 1, False, [0]
            for op in range(OPS):
                known = self.known(rid)
                kind = rnd.choices(KINDS, WEIGHTS)[0]
                if op < 2 and rnd.random() < .7:
                    kind = "push"
                if kind == "clear":
                    self.s._spool_keys.clear()
                    cold = known > 0
                    continue
                if op == 6 and seed % (SEQUENCES // RESTARTS) == 0:   # (with and without a snapshot, as the seed says)
                    self.reset(seed % (2 * (SEQUENCES // RESTARTS)) == 0)
                    cold = known > 0
                    continue
                lines, seal, _, invalid, span = self.make(rnd, kind, known)
                use = rnd.choice(used) if kind == "reuse" else cs
                steps, code = self.send(rid, lines, seal, use)
                where = f"seed {seed} op {op} {kind}: known {known}, span {span}, cold {cold}, steps {steps}, refused {code}"
                if invalid:
                    self.assertEqual((code, steps), ("invalid_request", 0), where)
                    continue
                allowed = span + 1
                self.assertLessEqual(steps, allowed + (known if cold else 0), where)
                if steps > allowed:   # (the one warm-up: the cache is filled now)
                    cold = False
                if code is None:
                    used.append(use)
                    cs += 1
                elif kind != "reuse":
                    self.fail(f"refused for a reason the sequence doesn't mean: {where}")
            self.call(ME, "close_run", **self.run)   # (the open-runs quota)

    def reach(self, rid, target):
        """The agent's own calls, one junk line at the end of what a call may name, until the signer's next is `target`."""
        cs = 1
        while self.known(rid) + spool.MAX_LINES <= target:
            i = self.known(rid) + spool.MAX_LINES - 1
            self.send_batch(self.run, [self.junk(i)], self.seal(rid, i + 1, 0, False), cs, rid)
            cs += 1
        return cs

    def seals_past_next(self, rid, cs, calls):
        """The steps of `calls` calls with no line and a seal one past the signer's next."""
        known = self.known(rid)
        return known, [self.send(rid, [], self.seal(rid, known + 1, 0, False), cs + j)[0] for j in range(calls)]

    def test_a_cold_cache_is_filled_by_the_first_call_that_needs_a_key_past_next_c1(self):
        """C1: a call with no line and a seal past next left the cache empty, so after a restart every such call stepped from
        the root (130,006 steps, about 34 ms) for as long as the agent sent them."""
        self.live()
        rid = self.run["run_id"]
        cs = self.reach(rid, 3000)
        self.reset(snapshots=True)
        known, per = self.seals_past_next(rid, cs, 10)
        self.assertEqual(per, [known + 1] + [1] * 9)   # (the warm-up to next once, then the seal's one step)

    def test_an_evicted_cache_is_filled_the_same_way_c2(self):
        """C2: the same after 256 other spools evicted it, with no restart."""
        self.live()
        rid = self.run["run_id"]
        cs = self.reach(rid, 3000)
        mine = self.run
        for _ in range(257):
            r = self.register(ME)
            self.call(ME, "spool", **r, stream="s", client_seq=0, spooled_under=r["run_id"], lines=[self.junk(0)],
                      seal={"n": 1, "dropped": 0, "mac": "0" * 64})
            self.call(ME, "close_run", **r)
        self.assertNotIn(("default", rid), self.s._spool_keys)
        self.run = mine
        known, per = self.seals_past_next(rid, cs, 10)
        self.assertEqual(per, [known + 1] + [1] * 9)

    def test_a_refused_call_leaves_the_cache_at_the_records_next_c3(self):
        """C3: the cache was stored before the call was recorded, so one that the signer refused (a client_seq it had)
        left it 1,000 past the record, and every later call stepped from the root, honest flushes included."""
        self.live()
        rid = self.run["run_id"]
        cs = self.reach(rid, 3000)
        known = self.known(rid)
        steps, code = self.send(rid, [self.junk(known + 999)], self.seal(rid, known + 1000, 0, False), 0)
        self.assertEqual(code, "client_seq_reused")
        self.assertEqual(self.s._spool_keys[("default", rid)][0], known)
        self.assertEqual(self.known(rid), known)
        _, per = self.seals_past_next(rid, cs, 5)
        self.assertEqual(per, [1] * 5)
        self.assertEqual([self.send(rid, [], self.seal(rid, known, 7 + j, False), cs + 5 + j)[0] for j in range(5)], [0] * 5)
