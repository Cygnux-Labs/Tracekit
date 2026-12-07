"""Token usage and cost (#9): normalisation per provider, every capture path, export, `tracekit cost`.
python3 -m pytest tests/test_usage.py -q"""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit import autotrace, install, otlp, otlp_wire, schema, usage  # noqa: E402
from tracekit.otel import to_otlp_json  # noqa: E402
from tracekit.proxy import SSEScan  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tests"))
import test_autotrace as T  # noqa: E402
import test_otlp as O  # noqa: E402
from factories import ev, patch_env, run_start, write_jsonl  # noqa: E402


class Normalise(unittest.TestCase):
    def test_providers_agree_on_shape(self):
        self.assertEqual(usage.from_openai({"prompt_tokens": 100, "completion_tokens": 20, "prompt_tokens_details": {"cached_tokens": 60},
                                            "completion_tokens_details": {"reasoning_tokens": 5}}),
                         {"input_tokens": 40, "output_tokens": 20, "cache_read_tokens": 60, "cache_write_tokens": None, "reasoning_tokens": 5})
        self.assertEqual(usage.from_openai({"input_tokens": 10, "output_tokens": 3, "input_tokens_details": {"cached_tokens": 4}})["input_tokens"], 6)
        # OpenAI counts cache writes inside the input too: they get their own bucket, as Anthropic reports them
        for u in ({"prompt_tokens": 100, "completion_tokens": 1, "prompt_tokens_details": {"cached_tokens": 60, "cache_write_tokens": 30}},
                  {"input_tokens": 100, "output_tokens": 1, "input_tokens_details": {"cached_tokens": 60, "cache_write_tokens": 30}}):
            self.assertEqual({k: v for k, v in usage.from_openai(u).items() if k.startswith(("input", "cache"))},
                             {"input_tokens": 10, "cache_read_tokens": 60, "cache_write_tokens": 30})
        self.assertEqual(usage.from_anthropic({"input_tokens": 7, "output_tokens": 9, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 50}),
                         {"input_tokens": 7, "output_tokens": 9, "cache_read_tokens": 100, "cache_write_tokens": 50, "reasoning_tokens": None})
        self.assertEqual(usage.from_gemini({"prompt_token_count": 30, "candidates_token_count": 8, "cached_content_token_count": 10,
                                            "thoughts_token_count": 2})["input_tokens"], 20)
        # Gemini reports thoughts apart from candidates: both are output, and reasoning is part of it
        self.assertEqual(usage.from_gemini({"prompt_token_count": 30, "candidates_token_count": 8,
                                            "thoughts_token_count": 2}),
                         {"input_tokens": 30, "output_tokens": 10, "cache_read_tokens": None, "cache_write_tokens": None,
                          "reasoning_tokens": 2})
        self.assertEqual(usage.from_otel({"gen_ai.usage.input_tokens": 12, "gen_ai.usage.output_tokens": 4})["output_tokens"], 4)
        self.assertEqual(usage.from_otel({"llm.token_count.prompt": 5, "llm.token_count.completion": 1})["input_tokens"], 5)

    def test_codex_counts_cached_and_reasoning_tokens_inside_input_and_output(self):
        self.assertEqual(usage.from_codex({"input_tokens": 16097, "cached_input_tokens": 13696, "cache_write_input_tokens": 0,
                                           "output_tokens": 38, "reasoning_output_tokens": 0}),
                         {"input_tokens": 2401, "output_tokens": 38, "cache_read_tokens": 13696, "cache_write_tokens": None,
                          "reasoning_tokens": 0})
        self.assertEqual(usage.from_codex({"input_tokens": 100, "cached_input_tokens": 60, "cache_write_input_tokens": 30,
                                           "output_tokens": 20, "reasoning_output_tokens": 5}),
                         {"input_tokens": 10, "output_tokens": 20, "cache_read_tokens": 60, "cache_write_tokens": 30,
                          "reasoning_tokens": 5})
        for bad in (None, {}, {"input_tokens": "lots"}, {"input_tokens": -5, "output_tokens": True}):
            self.assertIsNone(usage.from_codex(bad), bad)
        self.assertEqual(usage.from_codex({"input_tokens": 5, "cached_input_tokens": "x", "output_tokens": 1,
                                           "reasoning_output_tokens": -1})["input_tokens"], 5)

    def test_garbage_is_dropped_not_recorded(self):
        for bad in (None, {}, {"prompt_tokens": "lots"}, {"input_tokens": -5, "output_tokens": True}, {"input_tokens": 10 ** 15}):
            self.assertIsNone(usage.from_openai(bad) if bad is None or "prompt_tokens" in bad else usage.from_anthropic(bad), bad)

    def test_a_count_past_a_float_is_dropped_not_raised(self):
        """A JSON number past a float (1e999 reads as inf) raised OverflowError out of _int: the LLM gateway's
        response parsing stopped on it, as the TIPS page's transcript reading did."""
        inf = json.loads("1e999")
        self.assertIsNone(usage.from_anthropic({"input_tokens": inf, "output_tokens": inf}))
        self.assertEqual(usage.from_openai({"prompt_tokens": inf, "completion_tokens": 7})["output_tokens"], 7)
        from tracekit import parsers
        out = parsers.parse("anthropic:messages", {"id": "msg_1", "model": "m", "stop_reason": "end_turn", "content": [],
                                                   "usage": {"input_tokens": 50, "output_tokens": inf}})
        self.assertEqual((out["usage"]["input_tokens"], out["usage"]["output_tokens"]), (50, 0))

    def test_streaming_merge(self):
        start = usage.from_anthropic({"input_tokens": 50, "output_tokens": 1})
        end = usage.from_anthropic({"output_tokens": 30})
        self.assertEqual((usage.merge(start, end)["input_tokens"], usage.merge(start, end)["output_tokens"]), (50, 30))


class Capture(unittest.TestCase):
    @unittest.skipUnless(T.openai is not None and T.anthropic is not None and T.httpx is not None,
                         "openai and anthropic SDKs not installed")
    def test_sdk_records_usage(self):
        t = T.FakeTracer()
        autotrace.instrument(t)
        try:
            c = T.openai.OpenAI(api_key="k", base_url="http://mock/v1", http_client=T.httpx.Client(transport=T.transport(lambda r: (200, T.OPENAI_CHAT, False))))
            c.chat.completions.create(model="m", messages=[])
            a = T.anthropic.Anthropic(api_key="k", base_url="http://mock", http_client=T.httpx.Client(transport=T.transport(lambda r: (200, T.sse(T.ANTHROPIC_EVENTS), True))))
            list(a.messages.create(model="c", max_tokens=5, messages=[], stream=True))
        finally:
            autotrace.uninstrument()
        resp = t.pairs()[1]
        self.assertEqual((resp[0]["usage"]["input_tokens"], resp[0]["usage"]["output_tokens"]), (10, 5))
        self.assertEqual((resp[1]["usage"]["input_tokens"], resp[1]["usage"]["output_tokens"]), (3, 4))  # start + final delta merged

    def test_proxy_scanner(self):
        s = SSEScan()
        for event in T.ANTHROPIC_EVENTS:
            s.feed(f"data: {json.dumps(event)}\n".encode())
        self.assertEqual((s.usage["input_tokens"], s.usage["output_tokens"]), (3, 4))

    def test_otel_ingest_and_schema(self):
        doc = O.payload(O.span("2222222222222222", "chat", {"gen_ai.operation.name": "chat", "gen_ai.request.model": "m",
                                                            "gen_ai.usage.input_tokens": 120, "gen_ai.usage.output_tokens": 30,
                                                            "gen_ai.usage.cache_read.input_tokens": 100}))
        items, _ = otlp.Mapper(cwd="/").plan(otlp_wire.decode(json.dumps(doc).encode(), "application/json")[0])
        resp = next(ev for _, ev, _, _ in items if ev["data"].get("phase") == "response")
        self.assertEqual(schema.validate(resp), [])
        self.assertEqual(resp["data"]["usage"], {"input_tokens": 20, "output_tokens": 30, "cache_read_tokens": 100,
                                                 "cache_write_tokens": None, "reasoning_tokens": None})
        bad = json.loads(json.dumps(resp))
        bad["data"]["usage"]["input_tokens"] = -1
        self.assertTrue(schema.validate(bad))

    def test_export_round_trips_semconv_totals(self):
        req = {"seq": 1, "id": "a" * 32, "ts": "2026-10-07T00:00:00.000000Z", "run_id": "r", "agent_id": "main", "source": "sdk",
               "type": "model.exchange", "data": {"exchange_id": "x", "phase": "request", "streamed": False}}
        resp = dict(req, seq=2, data={"exchange_id": "x", "phase": "response", "streamed": False, "upstream": "sdk:openai:chat",
                                      "usage": {"input_tokens": 20, "output_tokens": 30, "cache_read_tokens": 100}})
        spans = [s for rs in to_otlp_json([req, resp])["resourceSpans"] for ss in rs["scopeSpans"] for s in ss["spans"]]
        attrs = {a["key"]: a["value"] for s in spans for a in s["attributes"]}
        self.assertEqual(attrs["gen_ai.usage.input_tokens"], {"intValue": "120"})  # semconv: cached input is part of input
        self.assertEqual(usage.from_otel({"gen_ai.usage.input_tokens": 120, "gen_ai.usage.output_tokens": 30,
                                          "gen_ai.usage.cache_read.input_tokens": 100})["input_tokens"], 20)

    def test_otel_ingest_does_not_count_created_cache_input_twice(self):
        doc = O.payload(O.span("3333333333333333", "chat", {"gen_ai.operation.name": "chat", "gen_ai.request.model": "m",
                                                            "gen_ai.usage.input_tokens": 170, "gen_ai.usage.output_tokens": 30,
                                                            "gen_ai.usage.cache_read.input_tokens": 100,
                                                            "gen_ai.usage.cache_creation.input_tokens": 50}))
        items, _ = otlp.Mapper(cwd="/").plan(otlp_wire.decode(json.dumps(doc).encode(), "application/json")[0])
        resp = next(ev for _, ev, _, _ in items if ev["data"].get("phase") == "response")
        self.assertEqual(resp["data"]["usage"]["input_tokens"], 20)
        self.assertEqual(resp["data"]["usage"]["cache_write_tokens"], 50)

    def test_export_counts_created_cache_input_in_the_semconv_total(self):
        req = {"seq": 1, "id": "a" * 32, "ts": "2026-10-07T00:00:00.000000Z", "run_id": "r", "agent_id": "main", "source": "sdk",
               "type": "model.exchange", "data": {"exchange_id": "x", "phase": "request", "streamed": False}}
        resp = dict(req, seq=2, data={"exchange_id": "x", "phase": "response", "streamed": False, "upstream": "sdk:openai:chat",
                                      "usage": {"input_tokens": 20, "output_tokens": 30, "cache_read_tokens": 100,
                                                "cache_write_tokens": 50}})
        spans = [s for rs in to_otlp_json([req, resp])["resourceSpans"] for ss in rs["scopeSpans"] for s in ss["spans"]]
        attrs = {a["key"]: a["value"] for s in spans for a in s["attributes"]}
        self.assertEqual(attrs["gen_ai.usage.input_tokens"], {"intValue": "170"})
        self.assertEqual(usage.from_otel({"gen_ai.usage.input_tokens": 170, "gen_ai.usage.output_tokens": 30,
                                          "gen_ai.usage.cache_read.input_tokens": 100,
                                          "gen_ai.usage.cache_creation.input_tokens": 50})["input_tokens"], 20)


class Cost(unittest.TestCase):
    def _ledger(self, events):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        write_jsonl(os.path.join(d, "ledger", "ledger.jsonl"), [{"event": event} for event in events])
        return d

    def _prices(self, home):
        path = os.path.join(home, "prices.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"currency": "USD", "per": 1000,
                       "models": {"m": {"input": 1, "output": 2, "cache_read": 0.5}}}, f)
        return path

    def _cost(self, home, *args):
        import io
        from unittest import mock
        from tracekit import cost
        with mock.patch("sys.stderr", io.StringIO()) as err, mock.patch("sys.stdout", io.StringIO()) as out:
            result = cost.main(["--home", home, "--format", "json", *args])
        return result, json.loads(out.getvalue()), err.getvalue()

    def _formatted(self, home, fmt, *args):
        import io
        from unittest import mock
        from tracekit import cost
        with mock.patch("sys.stderr", io.StringIO()) as err, mock.patch("sys.stdout", io.StringIO()) as out:
            result = cost.main(["--home", home, "--format", fmt, *args])
        return result, out.getvalue(), err.getvalue()

    def test_cli_groups_cost_by_agent_and_identity(self):
        alice = run_start(run="alice")
        alice["data"].update({"agent": {"name": "codex"}, "os_user": "alice", "os_user_attested": True})
        bob = run_start(run="bob")
        bob["data"].update({"agent": {"name": "claude"}, "os_user": "bob", "os_user_attested": False})
        late = run_start(run="late")
        late["data"].update({"agent": {"name": "codex"}, "os_user": "alice", "os_user_attested": True})
        exchanges = [
            ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 100, "output_tokens": 10}}, run="late"),
            alice,
            ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 200, "output_tokens": 20}}, run="alice"),
            bob,
            ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 300, "output_tokens": 30}}, run="bob"),
            ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 400, "output_tokens": 40}}, run="missing"),
            late,
        ]
        for event in exchanges:
            event["ts"] = "2026-12-02T12:00:00Z"
        home = self._ledger(exchanges)
        prices = self._prices(home)
        _, by_run, run_err = self._cost(home, "--by", "run", "--prices", prices, "--since", "2026-12-02")
        _, by_agent, agent_err = self._cost(home, "--by", "agent", "--prices", prices, "--since", "2026-12-02")
        _, by_identity, identity_err = self._cost(home, "--by", "identity", "--prices", prices, "--since", "2026-12-02")
        self.assertEqual({r["agent"] for r in by_agent[:-1]}, {"codex", "claude", "?"})
        self.assertEqual({r["identity"] for r in by_identity[:-1]}, {"alice", "bob (not attested)", "?"})
        for rows, key in ((by_run, "run"), (by_agent, "agent"), (by_identity, "identity")):
            self.assertIsNone(rows[-1][key])
            for col in ("calls", "input", "output", "cache_read", "cache_write", "reasoning", "unpriced"):
                self.assertEqual(rows[-1][col], sum(r[col] for r in rows[:-1]))
        self.assertAlmostEqual(by_agent[-1]["cost_usd"], by_run[-1]["cost_usd"])
        self.assertAlmostEqual(by_identity[-1]["cost_usd"], by_run[-1]["cost_usd"])
        self.assertEqual(run_err + agent_err + identity_err, "")

    def test_cli_since_excludes_old_exchanges_and_rejects_future(self):
        import datetime
        import io
        from unittest import mock
        from tracekit import cost
        now = datetime.datetime.now(datetime.timezone.utc)
        old = (now - datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        new = (now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_client = ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 100, "output_tokens": 10}}, run="old-client")
        old_client.update(ts=old, ts_signed=new)
        old_signed = ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 200, "output_tokens": 20}}, run="old-signed")
        old_signed.update(ts=new, ts_signed=old)
        fallback = ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 300, "output_tokens": 30}}, run="fallback")
        fallback["ts"] = new
        bad = ev("model.exchange", {"phase": "response", "model": "m", "usage": {"input_tokens": 400, "output_tokens": 40}}, run="bad-ts")
        bad.update(ts=new, ts_signed="not-a-time")
        home = self._ledger([old_client, old_signed, fallback, bad])
        _, all_rows, _ = self._cost(home)
        _, recent_rows, recent_err = self._cost(home, "--since", "1d")
        self.assertEqual({r["run"] for r in all_rows[:-1]}, {"old-client", "old-signed", "fallback", "bad-ts"})
        self.assertEqual({r["run"] for r in recent_rows[:-1]}, {"old-client", "fallback"})
        self.assertIsNone(recent_rows[-1]["run"])
        self.assertIn("tracekit cost: 1 model exchange without a readable time left out of --since\n", recent_err)
        future = (now + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with mock.patch("sys.stderr", io.StringIO()) as err, self.assertRaises(SystemExit) as raised:
            cost.main(["--home", home, "--since", future])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--since must be in the past", err.getvalue())

    def test_cli_prefers_attested_run_start_identity(self):
        attested_first = run_start(run="attested-first")
        attested_first["data"].update({"os_user": "signed-first", "os_user_attested": True})
        unattested_later = run_start(run="attested-first")
        unattested_later["data"].update({"os_user": "claimed-later", "os_user_attested": False})
        unattested_first = run_start(run="attested-later")
        unattested_first["data"].update({"os_user": "claimed-first", "os_user_attested": False})
        attested_later = run_start(run="attested-later")
        attested_later["data"].update({"os_user": "signed-later", "os_user_attested": True})
        exchange_one = ev("model.exchange", {"phase": "response", "model": "m",
                                              "usage": {"input_tokens": 1, "output_tokens": 1}}, run="attested-first")
        exchange_two = ev("model.exchange", {"phase": "response", "model": "m",
                                              "usage": {"input_tokens": 1, "output_tokens": 1}}, run="attested-later")
        home = self._ledger([attested_first, unattested_later, unattested_first, attested_later,
                             exchange_one, exchange_two])
        _, rows, _ = self._cost(home, "--by", "identity")
        self.assertEqual({row["identity"] for row in rows[:-1]}, {"signed-first", "signed-later"})
        self.assertIsNone(rows[-1]["identity"])

    def test_cli_without_prices_explains_tokens_only(self):
        event = ev("model.exchange", {"phase": "response", "model": "m",
                                      "usage": {"input_tokens": 12, "output_tokens": 3}}, run="r")
        home = self._ledger([event])
        result, rows, err = self._cost(home)
        self.assertEqual(result, 0)
        self.assertEqual((rows[0]["input"], rows[0]["output"]), (12, 3))
        self.assertNotIn("cost_usd", rows[0])
        self.assertIsNone(rows[-1]["run"])
        self.assertEqual(err, "tracekit cost: tokens only: pass --prices FILE for cost\n")
        _, priced, priced_err = self._cost(home, "--prices", self._prices(home))
        self.assertIn("cost_usd", priced[0])
        self.assertNotIn("tokens only", priced_err)

    def test_cli_help_describes_agent_identity_and_since(self):
        import io
        from unittest import mock
        from tracekit import cost
        patch_env(self, COLUMNS="200")
        with mock.patch("sys.stdout", io.StringIO()) as out, self.assertRaises(SystemExit) as raised:
            cost.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("{run,model,agent,identity}", out.getvalue())
        self.assertIn("--since", out.getvalue())
        self.assertIn("signer's time", out.getvalue())
        self.assertIn("signer-recorded OS user", out.getvalue())
        self.assertIn("(not attested)", out.getvalue())
        self.assertIn("self-reported", out.getvalue())
        self.assertIn("run.start", out.getvalue())
        self.assertIn("UTC unless", out.getvalue())
        self.assertIn("client's time", out.getvalue())
        self.assertIn("'?' row", out.getvalue())
        self.assertIn("the table labels it (total)", out.getvalue())
        self.assertIn("null in JSON", out.getvalue())
        self.assertIn("empty in CSV", out.getvalue())
        self.assertIn("leaves out token columns that are 0 in every row", " ".join(out.getvalue().split()))
        self.assertIn("JSON and CSV", out.getvalue())
        self.assertIn("keep every column", out.getvalue())
        self.assertIn("no call in that row has a price", out.getvalue())

    def test_cli_totals_in_json_csv_and_table(self):
        import csv
        import io
        starts = []
        exchanges = []
        for run, agent, n in (("r1", "planner", 10), ("r2", "reviewer", 20)):
            start = run_start(run=run)
            start["data"]["agent"]["name"] = agent
            starts.append(start)
            exchanges.append(ev("model.exchange", {"phase": "response", "model": "m", "usage": {
                "input_tokens": n, "output_tokens": n // 2, "cache_read_tokens": n + 1,
                "cache_write_tokens": n + 2, "reasoning_tokens": n + 3}}, run=run))
        home = self._ledger(starts + exchanges)
        prices = self._prices(home)
        _, rows, _ = self._cost(home, "--by", "agent", "--prices", prices)
        self.assertIsNone(rows[-1]["agent"])
        for col in ("calls", "input", "output", "cache_read", "cache_write", "reasoning", "unpriced"):
            self.assertEqual(rows[-1][col], sum(row[col] for row in rows[:-1]))
        self.assertAlmostEqual(rows[-1]["cost_usd"], sum(row["cost_usd"] for row in rows[:-1]))

        _, text, _ = self._formatted(home, "csv", "--by", "agent", "--prices", prices)
        csv_rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(csv_rows[-1]["agent"], "")
        for col in ("calls", "input", "output", "cache_read", "cache_write", "reasoning", "unpriced"):
            self.assertEqual(int(csv_rows[-1][col]), sum(int(row[col]) for row in csv_rows[:-1]))
        self.assertAlmostEqual(float(csv_rows[-1]["cost_usd"]), sum(float(row["cost_usd"]) for row in csv_rows[:-1]))

        _, text, _ = self._formatted(home, "table", "--by", "agent", "--prices", prices)
        lines = text.splitlines()
        self.assertEqual(lines[-3], lines[1])
        self.assertTrue(lines[-2].startswith("(total)"))
        self.assertEqual(lines[-1], "(2 rows)")

    def test_cli_total_does_not_collide_with_agent_named_total(self):
        events = []
        for run, agent, tokens in (("r1", "total", 10), ("r2", "other", 20)):
            start = run_start(run=run)
            start["data"]["agent"]["name"] = agent
            events += [start, ev("model.exchange", {"phase": "response", "model": "m",
                                                     "usage": {"input_tokens": tokens, "output_tokens": 1}}, run=run)]
        home = self._ledger(events)
        _, rows, _ = self._cost(home, "--by", "agent", "--prices", self._prices(home))
        self.assertEqual(sum(row["agent"] is None for row in rows), 1)
        self.assertIsNone(rows[-1]["agent"])
        self.assertEqual(next(row for row in rows[:-1] if row["agent"] == "total")["calls"], 1)
        for col in ("calls", "input", "output", "cache_read", "cache_write", "reasoning", "unpriced"):
            self.assertEqual(rows[-1][col], sum(row[col] for row in rows[:-1]))
        _, text, _ = self._formatted(home, "table", "--by", "agent", "--prices", self._prices(home))
        lines = text.splitlines()
        self.assertEqual(([line.split()[0] for line in lines[2:-1] if line != lines[1]],
                          lines[-3] == lines[1], lines[-2].split()[0]),
                         (["other", "total", "(total)"], True, "(total)"))

    def test_cli_total_cost_sums_visible_rounded_row_costs(self):
        events = []
        for n in range(3):
            run = "r" + str(n)
            events.append(ev("model.exchange", {"phase": "response", "model": "m",
                                                  "usage": {"input_tokens": 1, "output_tokens": 0}}, run=run))
        home = self._ledger(events)
        prices = os.path.join(home, "rounding-prices.json")
        with open(prices, "w", encoding="utf-8") as f:
            json.dump({"currency": "USD", "per": 3000000, "models": {"m": {"input": 1}}}, f)
        _, rows, _ = self._cost(home, "--prices", prices)
        self.assertEqual(rows[-1]["cost_usd"], round(sum(row["cost_usd"] for row in rows[:-1]), 6))

    def test_cli_priced_and_unpriced_calls_stay_typed(self):
        import csv
        import io
        mixed = run_start(run="mixed")
        mixed["data"]["agent"]["name"] = "mixed"
        unknown = run_start(run="unknown")
        unknown["data"]["agent"]["name"] = "unknown"
        home = self._ledger([
            mixed, unknown,
            ev("model.exchange", {"phase": "response", "model": "m",
                                  "usage": {"input_tokens": 10, "output_tokens": 2}}, run="mixed"),
            ev("model.exchange", {"phase": "response", "model": "x",
                                  "usage": {"input_tokens": 20, "output_tokens": 3}}, run="mixed"),
            ev("model.exchange", {"phase": "response", "model": "x",
                                  "usage": {"input_tokens": 30, "output_tokens": 4}}, run="unknown"),
        ])
        prices = self._prices(home)
        _, rows, _ = self._cost(home, "--by", "agent", "--prices", prices)
        groups = {row["agent"]: row for row in rows[:-1]}
        self.assertIsInstance(groups["mixed"]["cost_usd"], (int, float))
        self.assertNotIsInstance(groups["mixed"]["cost_usd"], str)
        self.assertEqual(groups["mixed"]["unpriced"], 1)
        self.assertIsNone(groups["unknown"]["cost_usd"])
        self.assertEqual(groups["unknown"]["unpriced"], groups["unknown"]["calls"])
        self.assertEqual(rows[-1]["cost_usd"], groups["mixed"]["cost_usd"])
        self.assertEqual(rows[-1]["unpriced"], sum(row["unpriced"] for row in rows[:-1]))

        _, text, _ = self._formatted(home, "csv", "--by", "agent", "--prices", prices)
        csv_rows = {row["agent"]: row for row in csv.DictReader(io.StringIO(text))}
        self.assertEqual(csv_rows["unknown"]["cost_usd"], "")
        self.assertEqual(int(csv_rows["unknown"]["unpriced"]), 1)

        _, text, _ = self._formatted(home, "table", "--by", "agent", "--prices", prices)
        self.assertNotIn("(+", text)
        self.assertNotIn("unpriced)", text)
        header = text.splitlines()[0].split()
        self.assertIn("unpriced", header)
        unknown_line = next(line for line in text.splitlines() if line.startswith("unknown"))
        self.assertEqual(dict(zip(header, unknown_line.split()))["cost_usd"], "-")
        self.assertTrue(all(len(line) <= 80 for line in text.splitlines()))

        unpriced_home = self._ledger([ev("model.exchange", {"phase": "response", "model": "x",
                                                             "usage": {"input_tokens": 1, "output_tokens": 1}})])
        _, unpriced_rows, _ = self._cost(unpriced_home, "--prices", self._prices(unpriced_home))
        self.assertIsNone(unpriced_rows[-1]["cost_usd"])
        _, unpriced_table, _ = self._formatted(unpriced_home, "table", "--prices", self._prices(unpriced_home))
        self.assertIn("-", unpriced_table.splitlines()[-2].split())

    def test_cli_fully_priced_table_hides_unpriced_and_fits_80_columns(self):
        events = []
        for run, agent in (("r1", "reviewer"), ("r2", "planner")):
            start = run_start(run=run)
            start["data"]["agent"]["name"] = agent
            events += [start, ev("model.exchange", {"phase": "response", "model": "m",
                                                     "usage": {"input_tokens": 10, "output_tokens": 2}}, run=run)]
        home = self._ledger(events)
        prices = self._prices(home)
        _, rows, _ = self._cost(home, "--by", "agent", "--prices", prices)
        self.assertTrue(all(row["unpriced"] == 0 for row in rows))
        _, text, _ = self._formatted(home, "table", "--by", "agent", "--prices", prices)
        self.assertNotIn("unpriced", text.splitlines()[0])
        self.assertTrue(all(len(line) <= 80 for line in text.splitlines()))

    def test_cli_table_hides_only_all_zero_token_columns(self):
        import csv
        import io
        home = self._ledger([
            ev("model.exchange", {"phase": "response", "model": "m",
                                  "usage": {"input_tokens": 10, "output_tokens": 0}}, run="r1"),
            ev("model.exchange", {"phase": "response", "model": "m",
                                  "usage": {"input_tokens": 20, "output_tokens": 2}}, run="r2"),
        ])
        _, table, _ = self._formatted(home, "table")
        _, json_rows, _ = self._cost(home)
        _, csv_text, _ = self._formatted(home, "csv")
        csv_rows = list(csv.DictReader(io.StringIO(csv_text)))
        all_columns = ["run", "calls", "input", "output", "cache_read", "cache_write", "reasoning"]
        self.assertEqual((table.splitlines()[0].split(), list(json_rows[0]), list(csv_rows[0])),
                         (["run", "calls", "input", "output"], all_columns, all_columns))

    def test_cli_total_without_prices_for_every_grouping(self):
        start = run_start(run="r")
        home = self._ledger([start, ev("model.exchange", {"phase": "response", "model": "m",
                                                          "usage": {"input_tokens": 10, "output_tokens": 2}}, run="r")])
        for by in ("run", "model", "agent", "identity"):
            with self.subTest(by=by):
                _, rows, _ = self._cost(home, "--by", by)
                self.assertIsNone(rows[-1][by])
                self.assertEqual(rows[-1]["calls"], sum(row["calls"] for row in rows[:-1]))

    def test_cli_no_groups_has_no_total(self):
        home = self._ledger([run_start()])
        _, rows, err = self._cost(home, "--prices", self._prices(home))
        self.assertEqual(rows, [])
        self.assertEqual(err, "tracekit cost: no model exchanges with token usage recorded\n")

    def test_prices_match_and_never_guess(self):
        p = usage.Prices({"per": 1_000_000, "models": {"gpt-4o*": {"input": 2, "output": 10, "cache_read": 1}, "gpt-4o-mini*": {"input": 1, "output": 1}}})
        u = {"input_tokens": 1_000_000, "output_tokens": 100_000, "cache_read_tokens": 1_000_000}
        self.assertAlmostEqual(p.cost("gpt-4o-2024", u), 2 + 1 + 1)
        self.assertAlmostEqual(p.cost("gpt-4o-mini-x", {"input_tokens": 1_000_000, "output_tokens": 0}), 1)  # longest glob wins
        self.assertIsNone(p.cost("unknown-model", u))
        with self.assertRaises(ValueError):
            usage.Prices({"nope": 1})

    def test_missing_ledger_is_an_error_not_an_empty_table(self):
        import io
        from unittest import mock
        from tracekit import cost
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch("sys.stderr", io.StringIO()) as err, mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(cost.main(["--home", d]), 2)
        self.assertIn("no ledger at " + os.path.join(d, "ledger", "ledger.jsonl"), err.getvalue())
        self.assertEqual(out.getvalue(), "")

    @unittest.skipUnless(T.openai is not None and T.httpx is not None, "openai SDK not installed")
    def test_cli_end_to_end(self):
        import subprocess
        d = tempfile.mkdtemp()
        patch_env(self, TRACEKIT_CLIENT_HOME=os.path.join(d, "client"))
        home = os.path.join(d, "signer")
        install.init_dev(home, [], start=True)
        try:
            import tracekit_sdk
            tracekit_sdk.init(agent="b", session_id="cost-1", cwd=d)
            c = T.openai.OpenAI(api_key="k", base_url="http://mock/v1", http_client=T.httpx.Client(transport=T.transport(lambda r: (200, T.OPENAI_CHAT, False))))
            for _ in range(3):
                c.chat.completions.create(model="gpt-4o", messages=[])
            tracekit_sdk.shutdown()
            prices = os.path.join(d, "p.json")
            json.dump({"models": {"gpt-4o*": {"input": 1000000, "output": 2000000}}}, open(prices, "w"))
            out = subprocess.run([sys.executable, "-m", "tracekit", "cost", "--home", home,
                                  "--prices", prices, "--format", "json"], capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(out.returncode, 0, out.stderr)
            row = json.loads(out.stdout)[0]
            self.assertEqual((row["run"], row["calls"], row["input"], row["output"], row["cost_usd"]), ("cost-1", 3, 30, 15, 60.0))
            # the observer shows the same cost, live or over an exported bundle (#9)
            from tracekit import bundle
            tkb, html = os.path.join(d, "c.tkb"), os.path.join(d, "c.html")
            bundle.export(home, tkb, run="cost-1")
            p = subprocess.run([sys.executable, "-m", "tracekit", "observe", "--bundle", tkb, "--prices", prices, "--export", html],
                               capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("verified", p.stderr)
            boot = json.loads(open(html, encoding="utf-8").read().split("const BOOT = ", 1)[1].split(";\n", 1)[0])
            self.assertEqual([r["cost"] for r in boot if r.get("event") == "tk_model"], [20.0, 20.0, 20.0])
        finally:
            install.stop_dev_daemon(home)
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
