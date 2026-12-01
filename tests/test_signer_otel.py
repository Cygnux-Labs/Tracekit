"""OpenTelemetry on the v2 signer (tracekit/signer/otel.py): OTLP/HTTP import on the HTTPS listener (authenticated,
authorized per identity, runs keyed by tenant and trace id, a dedupe that survives restarts and snapshots, idle
closing), the hardened wire decoder, and span export of v2 runs (`tracekit export --v2 --otel`, `otel_out`)."""
import http.client
import json
import os
import random
import shutil
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import test_signer_service as ts
from factories import wait_for
from test_otlp import NS, TRACE, agent_trace, payload, span
from tracekit import cli, otlp_wire, schema
from tracekit.identity.base import CallerIdentity
from tracekit.signer import otel as signer_otel
from tracekit.signer import service as svc
from tracekit.signer.quotas import Limits
from tracekit.signer.rpc_schema import RPCError
from tracekit.verify import v2

APP = CallerIdentity("token", "http", True)
JSON = "application/json"
TOOL = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "Bash",
        "gen_ai.tool.call.arguments": json.dumps({"command": "cat SECRET-ARG-MARKER"}),
        "gen_ai.tool.call.result": "SECRET-RESULT-MARKER"}


def body(*spans, service="svc-a"):
    return json.dumps(payload(*spans, service=service)).encode()


def ld(field, data):
    """One length-delimited protobuf field."""
    n, out = len(data), bytearray([field << 3 | 2])
    while True:
        out.append(n & 0x7F | (0x80 if n > 0x7F else 0))
        n >>= 7
        if not n:
            return bytes(out) + data


class Signer(unittest.TestCase):
    def open(self, **kw):
        kw.setdefault("authorize", {"token:http": ["otlp_import", "status"]})
        s = svc.SignerService(self.dir, policy=ts.PAY_ASKS, tenants={"token:http": "acme"}, **kw)
        self.addCleanup(s.close)
        return s

    def setUp(self):
        self.dir = ts.tmpdir(self)

    def post(self, s, data, ctype=JSON, identity=APP):
        status, _, out = s.otlp(identity, data, ctype, None)
        return status, json.loads(out or b"{}") if ctype == JSON else out

    def events(self, typ=None):
        return [r["event"] for r in ts.records(self.dir) if typ in (None, r["event"]["type"])]


class TestImport(Signer):
    def test_identity_without_otlp_import_is_refused(self):
        s = self.open(authorize={"token:http": ["status"]})
        for identity in (APP, ts.ME):   # an unconfigured uid keeps every RPC method, never otlp_import
            with self.assertRaises(RPCError) as cm:
                self.post(s, json.dumps(agent_trace()).encode(), identity=identity)
            self.assertEqual(cm.exception.code, "forbidden")
        self.assertEqual(self.events("run.registered"), [])

    def test_a_suspended_identity_can_not_import(self):
        s = self.open()
        with open(os.path.join(self.dir, "suspensions.json"), "w") as f:
            json.dump({"acme": {"token:http": {}}}, f)
        with self.assertRaisesRegex(RPCError, "is suspended"):
            self.post(s, json.dumps(agent_trace()).encode())
        self.assertEqual(self.events("run.registered"), [])

    def test_runs_are_keyed_by_tenant_and_trace_id_not_service_name(self):
        s = self.open()
        other = "6" * 32
        self.assertEqual(self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", TOOL)))[0], 200)
        self.post(s, body(span("bbbbbbbbbbbbbbbb", "t", TOOL), service="svc-b"))   # another service, the same trace
        self.post(s, body(span("cccccccccccccccc", "t", TOOL, trace=other)))       # the same service, another trace
        regs = self.events("run.registered")
        self.assertEqual(sorted(e["run_id"] for e in regs), sorted([f"otel:{other}", f"otel:{TRACE}"]))
        for e in regs:
            self.assertEqual((e["tenant"], e["source"], e["tier"], e["data"]["fidelity"]), ("acme", "import", "T3", "none"))
        calls = [e for e in self.events("tool.call") if e["run_id"] == f"otel:{TRACE}"]
        self.assertEqual(sorted(e["span_id"] for e in calls), ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"])
        for r in ts.records(self.dir):
            self.assertEqual(schema.validate(r["event"]), [], r["event"]["type"])

    def test_a_run_registered_over_rpc_is_never_written_to(self):
        s = self.open(authorize={"token:http": ["otlp_import", "register_run"]})
        s.call(APP, "register_run", {"request_id": "r", "run_id": f"otel:{TRACE}", "agent": {"name": "a"}})
        status, out = self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", TOOL)))
        self.assertEqual((status, out["partialSuccess"]["rejectedSpans"]), (200, "1"))
        self.assertEqual(self.events("tool.call"), [])

    def test_an_import_run_takes_spans_from_the_identity_that_started_it_only(self):
        other = CallerIdentity("token", "other", True, {"tenant": "acme"})
        s = self.open(authorize={"token:http": ["otlp_import"], "token:other": ["otlp_import"]})
        self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", TOOL)))
        status, out = self.post(s, body(span("bbbbbbbbbbbbbbbb", "t", TOOL)), identity=other)
        self.assertEqual((status, out["partialSuccess"]["rejectedSpans"]), (200, "1"))
        self.assertEqual([e["span_id"] for e in self.events("tool.call")], ["aaaaaaaaaaaaaaaa"])

    def test_a_resent_batch_writes_nothing_after_a_restart_or_from_a_snapshot(self):
        data = json.dumps(agent_trace()).encode()
        s = self.open()
        self.assertEqual(self.post(s, data), (200, {}))
        n = len(self.events())
        s.close()
        for snapshot in (True, False):
            if not snapshot:   # replay the log in full
                shutil.rmtree(os.path.join(self.dir, "store", "snapshots"))
            s = self.open()
            self.assertEqual(s._beats, {})   # no follower sends an OTLP import's run heartbeats: none is awaited
            self.assertEqual(self.post(s, data), (200, {}))
            s.close()
            self.assertEqual(len(self.events()), n, snapshot)
        self.assertEqual(len(self.events("run.registered")), 1)
        self.assertEqual(len(self.events("tool.call")), 1)

    def test_an_idle_import_run_closes_and_goes_final(self):
        s = self.open(idle_s=0, grace_s=0)
        rootless = agent_trace()
        rootless["resourceSpans"][0]["scopeSpans"][0]["spans"].pop()   # its root span not sent (yet)
        self.post(s, json.dumps(rootless).encode())
        s.sweep(now=time.monotonic() + 1)
        s.sweep(now=time.monotonic() + 2)
        run = [e for e in self.events() if e["run_id"] == f"otel:{TRACE}"]
        self.assertEqual([e["type"] for e in run], ["run.registered", "model.exchange", "tool.call", "tool.result",
                                                    "run.closing", "run.final"])
        self.assertEqual(run[-2]["data"]["reason"], "idle_timeout")
        self.assertNotIn("coverage", run[-1]["data"])   # an import is not reconciled
        self.assertEqual(self.post(s, json.dumps(agent_trace()).encode())[1]["partialSuccess"]["rejectedSpans"], "3")

    def test_a_traces_root_span_closes_its_run(self):
        """agentgateway sends each MCP request as a trace of its own: a run open per trace until idle_s would spend
        its open_runs (100) in 100 calls, and every batch after be refused."""
        s = self.open(grace_s=0)
        call = {"mcp.method.name": "tools/call", "mcp.target": "everything", "gen_ai.tool.name": "echo",
                "http.method": "POST", "http.path": "/mcp"}
        for i in range(150):
            sp = span(f"{i + 1:016x}", "tools/call", call, parent=None, trace=f"{i + 1:032x}")
            self.assertEqual(self.post(s, json.dumps(payload(sp, service="agentgateway")).encode()), (200, {}), i)
        self.assertEqual(len(self.events("run.closing")), 150)
        self.assertEqual({e["data"]["reason"] for e in self.events("run.closing")}, {"close_run"})
        s.sweep(now=time.monotonic() + 1)
        self.assertEqual(len(self.events("run.final")), 150)

    def test_deep_json_is_a_400_and_writes_nothing(self):
        s = self.open()
        deep = b'{"resourceSpans":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
        with self.assertRaises(otlp_wire.WireError):
            otlp_wire.decode(deep, JSON)
        n = len(self.events())
        self.assertEqual(self.post(s, deep)[0], 400)
        self.assertEqual(self.post(s, b'{"resourceSpans": [{"resource": "x"}]}')[0], 400)   # an unexpected shape
        self.assertEqual(len(self.events()), n)

    def test_an_oversized_protobuf_array_is_refused(self):
        def request(n):
            values = b"".join(ld(1, ld(1, b"x")) for _ in range(n))   # ArrayValue.values: AnyValue{string_value}
            attr = ld(1, b"k") + ld(2, ld(5, values))                  # KeyValue{key, value: AnyValue{array_value}}
            sp = ld(1, bytes.fromhex(TRACE)) + ld(2, b"\x01" * 8) + ld(9, attr)
            return ld(1, ld(2, ld(2, sp)))                             # request.resource_spans.scope_spans.spans
        self.assertEqual(len(otlp_wire.decode(request(otlp_wire.MAX_ATTRS), "application/x-protobuf")[0]), 1)
        with self.assertRaisesRegex(otlp_wire.WireError, "array values"):
            otlp_wire.decode(request(otlp_wire.MAX_ATTRS + 1), "application/x-protobuf")
        s = self.open()
        n = len(self.events())
        self.assertEqual(self.post(s, request(otlp_wire.MAX_ATTRS + 1), "application/x-protobuf")[0], 400)
        self.assertEqual(len(self.events()), n)

    def test_agentgateway_mcp_request_spans_import_as_tool_calls(self):
        # what agentgateway emits per MCP request (crates/agentgateway/src/telemetry/{log,trc}.rs, mcp/upstream/mod.rs,
        # httpproxy.rs start_grpc_span): a SERVER span named for the method, with CLIENT children under it
        call = {"mcp.method.name": "tools/call", "mcp.target": "everything", "gen_ai.tool.name": "echo"}
        req = {"gateway": "bind/3000", "listener": "listener0", "http.method": "POST", "http.host": "localhost:3000",
               "http.path": "/mcp", "http.status": 200, "mcp.session.id": "4f6c1c7e-1d4e-4d0a-9a43-0b7c0e3c2b11"}
        spans = [span("aaaaaaaaaaaaaaaa", "tools/call", {**req, **call}, parent=None, end=12),
                 span("bbbbbbbbbbbbbbbb", "Guardrail", {**call, "agentgateway.outbound.kind": "Policy",
                                                        "agentgateway.outbound.subtype": "Guardrail", "http.method": "POST",
                                                        "http.host": "127.0.0.1",
                                                        "http.path": "/agentgateway.dev.ext_mcp.ExtMcp/CheckRequest",
                                                        "grpc.status": 0}, parent="aaaaaaaaaaaaaaaa", start=1, end=2),
                 span("cccccccccccccccc", "tools/call everything_echo", {**call, "agentgateway.outbound.kind": "Primary",
                                                                         "agentgateway.outbound.subtype": "Mcp"},
                      parent="aaaaaaaaaaaaaaaa", start=3, end=11),
                 span("dddddddddddddddd", "tools/call", {**req, **call, "mcp.error.code": -32001,
                                                         "mcp.error.message": "denied by policy: R-WIPE"},
                      parent=None, start=20, end=21, trace="7" * 32),
                 span("eeeeeeeeeeeeeeee", "tools/list", {**req, "mcp.method.name": "tools/list"}, parent=None)]
        for sp in spans:
            sp["kind"] = 3 if sp["name"] in ("Guardrail", "tools/call everything_echo") else 2
        status, out = self.post(self.open(), body(*spans, service="agentgateway"))
        self.assertEqual((status, out), (200, {}))
        self.assertEqual([(e["span_id"], e["data"]["name"], e["tier"]) for e in self.events("tool.call")],
                         [("aaaaaaaaaaaaaaaa", "mcp:everything/echo", "T3"), ("dddddddddddddddd", "mcp:everything/echo", "T3")])
        self.assertEqual([e["data"]["ok"] for e in self.events("tool.result")], [True, False])

    def test_docker_mcp_gateway_spans_import_as_tool_calls(self):
        # what docker/mcp-gateway (v0.44.3, pkg/telemetry/telemetry.go:413-422 StartToolCallSpan,
        # pkg/gateway/handlers.go:68-73 and pkg/gateway/tool_policy.go:71-84) emits: a CLIENT span (kind=3) named mcp.tool.call
        call = {"mcp.tool.name": "fetch", "mcp.server.name": "curl", "mcp.server.type": "docker",
                "mcp.server.image": "mcp/curl:latest"}
        spans = [span("aaaaaaaaaaaaaaaa", "mcp.tool.call", call, parent=None, end=12),
                 span("bbbbbbbbbbbbbbbb", "mcp.tool.call", call, parent=None, start=20, end=21, status=2, trace="8" * 32),
                 span("cccccccccccccccc", "mcp.tool.call", {"mcp.tool.name": "fetch"}, parent=None, start=25, end=26, trace="a" * 32),
                 span("dddddddddddddddd", "mcp.tool.call", {"mcp.server.name": "curl", "mcp.server.type": "docker"},
                      parent=None, start=30, end=31, trace="9" * 32),
                 span("eeeeeeeeeeeeeeee", "mcp.list.tools", {"mcp.list.type": "tools"}, parent=None)]
        for sp in spans:
            sp["kind"] = 2 if sp["name"] == "mcp.list.tools" else 3
        status, out = self.post(self.open(), body(*spans, service="docker-mcp-gateway"))
        self.assertEqual((status, out), (200, {}))
        self.assertEqual([(e["span_id"], e["data"]["name"], e["tier"]) for e in self.events("tool.call")],
                         [("aaaaaaaaaaaaaaaa", "mcp:curl/fetch", "T3"), ("bbbbbbbbbbbbbbbb", "mcp:curl/fetch", "T3"),
                          ("cccccccccccccccc", "fetch", "T3")])
        self.assertEqual([e["data"]["ok"] for e in self.events("tool.result")], [True, False, True])

    def test_span_count_cap(self):
        s = self.open(otlp={"max_spans": 1})
        status, out = self.post(s, json.dumps(agent_trace()).encode())
        self.assertEqual((status, out["partialSuccess"]["rejectedSpans"]), (200, "4"))
        self.assertEqual(self.events("run.registered"), [])


def agent(sid, name, parent, start, end, op="invoke_agent"):
    return span(sid, f"{op} {name}", {"gen_ai.operation.name": op, "gen_ai.agent.name": name,
                                      "gen_ai.agent.id": "id-" + name}, parent=parent, start=start, end=end)


def tool(sid, parent, start, end, name="search"):
    return span(sid, f"execute_tool {name}", {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": name,
                                              "gen_ai.tool.call.id": "call-" + sid,
                                              "gen_ai.tool.call.arguments": json.dumps({"q": "x"}),
                                              "gen_ai.tool.call.result": "ok"}, parent=parent, start=start, end=end)


def chat(sid, parent, start, end):
    return span(sid, "chat gpt-4o", {"gen_ai.operation.name": "chat", "gen_ai.provider.name": "openai",
                                     "gen_ai.request.model": "gpt-4o"}, parent=parent, start=start, end=end)


ORCH, RESEARCH, WRITER, CHECKER, RUNNING = (f"{n:016x}" for n in (0xa1, 0xa2, 0xa3, 0xa4, 0xb1))
RESEARCH_RUN, WRITER_RUN, CHECKER_RUN = (f"otel:{TRACE}:{x}" for x in (RESEARCH, WRITER, CHECKER))
# who made each call, by the spans: an orchestrator that asks for a tool itself and starts two sub-agents; the first
# has a framework span ("running tools") between it and its tool call, and a sub-agent of its own
NESTED = {
    "c0": ORCH, "t0": ORCH, "c1": RESEARCH, "t1": RESEARCH, "t3": CHECKER, "c2": WRITER, "t2": WRITER}
OWNER = {ORCH: f"otel:{TRACE}", RESEARCH: RESEARCH_RUN, WRITER: WRITER_RUN, CHECKER: CHECKER_RUN}


def nested():
    return [
        agent(ORCH, "orchestrator", None, 0, 100),
        chat("00000000000000c0", ORCH, 1, 5),
        tool("00000000000000d0", ORCH, 6, 9, "delegate"),
        agent(RESEARCH, "researcher", ORCH, 10, 40),
        chat("00000000000000c1", RESEARCH, 11, 15),
        span(RUNNING, "running tools", {}, parent=RESEARCH, start=16, end=30),
        tool("00000000000000d1", RUNNING, 17, 20),
        agent(CHECKER, "fact-checker", RESEARCH, 31, 39),
        tool("00000000000000d3", CHECKER, 32, 35, "check"),
        agent(WRITER, "writer", ORCH, 50, 90),
        chat("00000000000000c2", WRITER, 51, 55),
        tool("00000000000000d2", WRITER, 56, 60, "write")]


CALLS = {"00000000000000c0": ORCH, "00000000000000d0": ORCH, "00000000000000c1": RESEARCH,
         "00000000000000d1": RESEARCH, "00000000000000d3": CHECKER, "00000000000000c2": WRITER,
         "00000000000000d2": WRITER}


class TestAgents(Signer):
    def where(self):
        """{span id: the run its records are in} of the model and tool records."""
        return {e["span_id"]: e["run_id"] for e in self.events() if e["type"] in ("tool.call", "model.exchange")}

    def tree(self):
        """{run id: (its parent run, agent name, session)} of every run, from its run.registered."""
        return {e["run_id"]: (e["data"].get("parent_run"), e["data"]["agent"]["name"], e["data"].get("session"))
                for e in self.events("run.registered")}

    def test_a_nested_agent_trace_is_a_tree_of_runs_and_each_call_is_under_its_agent(self):
        s = self.open()
        self.assertEqual(self.post(s, body(*nested())), (200, {}))
        top = f"otel:{TRACE}"
        self.assertEqual(self.tree(), {
            top: (None, "orchestrator", None),
            RESEARCH_RUN: (top, "researcher", top),
            CHECKER_RUN: (RESEARCH_RUN, "fact-checker", top),
            WRITER_RUN: (top, "writer", top)})
        self.assertEqual(self.where(), {sid: OWNER[agent_] for sid, agent_ in CALLS.items()})
        for e in self.events():
            self.assertEqual(schema.validate(e), [], e["type"])
        for e in self.events("run.registered") + self.events("tool.call") + self.events("model.exchange"):
            self.assertEqual((e["source"], e["tier"]), ("import", "T3"), e["type"])
        for e in self.events("run.registered"):
            self.assertEqual(e["data"]["fidelity"], "none")
        self.assertEqual([e["type"] for e in self.events() if e["run_id"] == WRITER_RUN],
                         ["run.registered", "model.exchange", "tool.call", "tool.result", "run.closing"])
        self.assertEqual({e["run_id"] for e in self.events("run.closing")}, {top, RESEARCH_RUN, CHECKER_RUN, WRITER_RUN})
        self.assertEqual(self.events("ext"), [])   # every call was placed
        s.sweep(now=time.monotonic() + 10)
        self.assertEqual(len(self.events("run.final")), 4)
        self.assertEqual(self.post(s, body(*nested()))[1]["partialSuccess"]["rejectedSpans"], "11")   # all final now

    def test_the_order_spans_arrive_in_does_not_change_which_run_they_land_in(self):
        for seed in range(12):
            with self.subTest(seed=seed):
                dir_ = ts.tmpdir(self)
                s = svc.SignerService(dir_, policy=ts.PAY_ASKS, tenants={"token:http": "acme"},
                                      authorize={"token:http": ["otlp_import"]})
                self.addCleanup(s.close)
                spans = nested()
                random.Random(seed).shuffle(spans)
                for sp in spans:   # the same start for all: the order they are written in is the order they came in
                    sp["startTimeUnixNano"] = sp["endTimeUnixNano"] = str(NS)
                self.assertEqual(self.post(s, body(*spans)), (200, {}))
                recs = [r["event"] for r in ts.records(dir_)]
                self.assertEqual({e["span_id"]: e["run_id"] for e in recs if e["type"] in ("tool.call", "model.exchange")},
                                 {sid: OWNER[agent_] for sid, agent_ in CALLS.items()})
                self.assertEqual({e["run_id"]: e["data"].get("parent_run") for e in recs if e["type"] == "run.registered"},
                                 {f"otel:{TRACE}": None, RESEARCH_RUN: f"otel:{TRACE}", CHECKER_RUN: RESEARCH_RUN,
                                  WRITER_RUN: f"otel:{TRACE}"})
                self.assertEqual([e for e in recs if e["type"] == "ext"], [])

    def test_a_trace_with_no_agent_spans_is_one_run_with_no_notes(self):
        s = self.open()
        spans = [span("1111111111111111", "POST /chat", {"http.request.method": "POST"}, parent=None, start=0, end=30),
                 span("2222222222222222", "running tools", {}, start=1, end=20),
                 tool("3333333333333333", "2222222222222222", 2, 5), chat("4444444444444444", "2222222222222222", 6, 9),
                 tool("5555555555555555", "9999999999999999", 10, 12)]   # its parent never came
        self.assertEqual(self.post(s, body(*spans)), (200, {}))
        run = self.events("run.registered")
        self.assertEqual([(e["run_id"], e["data"]["agent"]["name"], "parent_run" in e["data"]) for e in run],
                         [(f"otel:{TRACE}", "svc-a", False)])
        self.assertEqual([e["type"] for e in self.events() if e["type"] not in ("run.final", "signer.epoch")],
                         ["run.registered", "tool.call", "tool.result", "model.exchange", "tool.call", "tool.result",
                          "run.closing"])

    def test_a_resent_batch_writes_nothing_also_after_a_restart(self):
        data = body(*nested())
        s = self.open()
        self.post(s, data)
        n = len(self.events())
        s.close()
        for snapshot in (True, False):
            if not snapshot:
                shutil.rmtree(os.path.join(self.dir, "store", "snapshots"))
            s = self.open()
            self.assertEqual(self.post(s, data), (200, {}))
            s.close()
            self.assertEqual(len(self.events()), n, snapshot)
        self.assertEqual(len(self.events("run.registered")), 4)

    def test_a_batch_split_between_agent_and_spans_puts_late_spans_in_the_agents_run(self):
        spans = nested()
        first = [sp for sp in spans if sp["spanId"] not in (RESEARCH, "00000000000000d3", CHECKER)]
        s = self.open()
        self.assertEqual(self.post(s, body(*first)), (200, {}))   # the researcher's span comes in the next batch
        self.assertEqual(self.where()["00000000000000d1"], f"otel:{TRACE}")   # d1: its parent is a span not seen
        notes = self.events("ext")   # a signed note before each call that could not be placed
        self.assertEqual([(e["span_id"], e["data"]["name"], e["data"]["parent_span_id"]) for e in notes],
                         [("00000000000000c1", "otel.unplaced", RESEARCH), ("00000000000000d1", "otel.unplaced", RESEARCH)])
        self.assertIn("had not arrived", notes[0]["data"]["reason"])
        late = [sp for sp in spans if sp["spanId"] in (RESEARCH, "00000000000000d3", CHECKER)]
        self.assertEqual(self.post(s, body(*late)), (200, {}))
        self.assertEqual(self.tree()[RESEARCH_RUN], (f"otel:{TRACE}", "researcher", f"otel:{TRACE}"))
        self.assertEqual(self.where()["00000000000000d3"], CHECKER_RUN)
        n = len(self.events())
        self.assertEqual(self.post(s, body(*first)), (200, {}))   # the first batch again, the agent now known
        self.assertEqual(self.post(s, body(*late)), (200, {}))
        self.assertEqual(len(self.events()), n)

    def test_a_span_that_comes_after_its_agent_goes_in_the_agents_run(self):
        s = self.open()
        self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), agent(RESEARCH, "researcher", ORCH, 10, 40),
                          tool("00000000000000d1", RESEARCH, 12, 14)))
        self.post(s, body(tool("00000000000000d4", RESEARCH, 15, 16)))   # an agent's late span, within grace_s
        self.assertEqual(self.where(), {"00000000000000d1": RESEARCH_RUN, "00000000000000d4": RESEARCH_RUN})
        self.assertEqual(self.events("ext"), [])

    def test_a_create_agent_span_is_a_run_only_when_calls_are_under_it(self):
        s = self.open()
        building = "00000000000000e1"
        self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), agent(building, "empty", ORCH, 1, 2, "create_agent"),
                          agent(RESEARCH, "researcher", ORCH, 3, 40, "create_agent"), tool("00000000000000d1", RESEARCH, 12, 14)))
        self.assertEqual(sorted(self.tree()), sorted([f"otel:{TRACE}", RESEARCH_RUN]))

    def test_agent_spans_that_name_each_other_as_parents_do_not_loop(self):
        s = self.open()
        self.assertEqual(self.post(s, body(agent(RESEARCH, "a", WRITER, 0, 9), agent(WRITER, "b", RESEARCH, 1, 8),
                                           tool("00000000000000d1", WRITER, 2, 3)))[0], 200)
        self.assertEqual(self.tree()[WRITER_RUN][1], "b")

    def test_a_trace_of_many_agents_does_not_hold_them_all_open(self):
        s = self.open(limits=Limits(open_runs=3))
        agents = [agent(f"{0xc00 + i:016x}", f"worker-{i}", ORCH, 10 * i + 1, 10 * i + 9) for i in range(8)]
        calls = [tool(f"{0xd00 + i:016x}", f"{0xc00 + i:016x}", 10 * i + 2, 10 * i + 3) for i in range(8)]
        self.assertEqual(self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), *agents, *calls)), (200, {}))
        self.assertEqual(len(self.events("run.registered")), 9)

    def test_a_sub_agent_run_is_exported_with_its_trace_and_span_id_and_its_parents(self):
        s = self.open()
        self.post(s, body(*nested()))
        s.checkpoint()

        def root(run):
            return signer_otel.payload(list(s.log.storage.iter_run("acme", run)))["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        top, researcher, checker = root(f"otel:{TRACE}"), root(RESEARCH_RUN), root(CHECKER_RUN)
        self.assertEqual((researcher["traceId"], researcher["spanId"], researcher["name"]),
                         (TRACE, RESEARCH, "invoke_agent researcher"))
        self.assertNotIn("parentSpanId", top)
        self.assertEqual((researcher["parentSpanId"], checker["parentSpanId"]), (top["spanId"], RESEARCH))

    def test_a_nested_agent_that_comes_after_its_root_in_an_earlier_batch_has_no_note(self):
        s = self.open()
        self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100)))   # the root is a run of its own: the trace's
        self.post(s, body(agent(RESEARCH, "researcher", ORCH, 10, 40), tool("00000000000000d1", RESEARCH, 12, 14)))
        s.close()
        s = self.open()
        self.post(s, body(agent(WRITER, "writer", ORCH, 50, 90), tool("00000000000000d2", WRITER, 56, 60, "write")))
        self.assertEqual(self.events("ext"), [])
        top = f"otel:{TRACE}"
        self.assertEqual(self.tree(), {top: (None, "orchestrator", None), RESEARCH_RUN: (top, "researcher", top),
                                       WRITER_RUN: (top, "writer", top)})

    def test_a_retried_span_is_not_written_again_when_its_batch_omits_a_framework_parent(self):
        s = self.open()
        self.post(s, body(*nested()))
        n = len(self.events())
        self.assertEqual(self.post(s, body(tool("00000000000000d1", RUNNING, 17, 20))), (200, {}))   # RUNNING not sent
        self.assertEqual(len(self.events()), n)
        self.assertEqual(self.where()["00000000000000d1"], RESEARCH_RUN)

    def test_a_retried_span_is_found_in_its_agents_run_after_a_restart_too(self):
        s = self.open()
        self.post(s, body(*nested()))
        n = len(self.events())
        s.close()
        s = self.open()
        self.assertEqual(self.post(s, body(tool("00000000000000d1", RUNNING, 17, 20))), (200, {}))
        self.assertEqual(len(self.events()), n)

    def test_copies_of_a_span_that_differ_are_placed_as_the_first_is(self):
        s = self.open()
        self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), agent(RESEARCH, "researcher", ORCH, 10, 40),
                          agent(WRITER, "writer", ORCH, 50, 90), tool("00000000000000d1", WRITER, 60, 61),
                          tool("00000000000000d1", RESEARCH, 12, 14)))
        self.assertEqual(self.where(), {"00000000000000d1": RESEARCH_RUN})

    def test_a_refused_request_adds_nothing_to_the_index_of_agent_runs(self):
        s = self.open(limits=Limits(open_runs=3))
        self.post(s, body(*nested()[:3]))
        before = {k: set(v) for k, v in s._agent_runs.items()}
        spans = []
        for i in range(6):
            sp = agent(f"{0xa00 + i:016x}", f"w{i}", f"{0xb00 + i:016x}", i, 9)
            sp["traceId"] = f"{i + 1:032x}"
            spans.append(sp)
        status, out = self.post(s, body(*spans))
        self.assertEqual(status, 503)
        self.assertEqual(s._agent_runs, before)

    def test_a_span_sent_twice_in_one_request_is_written_once_and_does_not_multiply_its_children(self):
        s = self.open()
        ids = [f"{0xf000 + i:016x}" for i in range(40)]
        chain = [agent(sid, f"a{i}", ids[i - 1] if i else None, i, 900) for i, sid in enumerate(ids)]
        self.assertEqual(self.post(s, body(*chain, *chain, tool("00000000000000d9", ids[-1], 50, 60), tool("00000000000000d9", ids[-1], 50, 60)))[0], 200)
        self.assertEqual(len(self.events("run.registered")), 40)
        self.assertEqual(len(self.events("tool.call")), 1)

    def test_parallel_agents_that_all_start_before_their_calls_are_not_all_open_at_once(self):
        s = self.open(limits=Limits(open_runs=3))
        agents = [agent(f"{0xc00 + i:016x}", f"worker-{i}", ORCH, 1 + i, 90) for i in range(8)]
        calls = [tool(f"{0xd00 + i:016x}", f"{0xc00 + i:016x}", 20 + i, 30 + i) for i in range(8)]
        self.assertEqual(self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), *agents, *calls)), (200, {}))
        self.assertEqual(len(self.events("run.registered")), 9)
        self.assertEqual(self.where(), {f"{0xd00 + i:016x}": f"otel:{TRACE}:{0xc00 + i:016x}" for i in range(8)})

    def test_deep_chains_and_long_loops_of_agent_spans_import_without_exhausting_the_stack(self):
        s = self.open(limits=Limits(open_runs=1000))
        ids = [f"{0xe000 + i:016x}" for i in range(500)]
        chain = [agent(sid, f"a{i}", ids[i - 1] if i else None, 400 - i, 900) for i, sid in enumerate(ids)]
        self.assertEqual(self.post(s, body(*chain)), (200, {}))
        self.assertEqual(len(self.events("run.registered")), 500)
        self.assertEqual(self.tree()[f"otel:{TRACE}:{ids[-1]}"][0], f"otel:{TRACE}:{ids[-2]}")
        t2 = "c" * 32
        loop = [agent(sid, f"b{i}", ids[(i + 1) % 500], i, 900) for i, sid in enumerate(ids)]
        for sp in loop:
            sp["traceId"] = t2
        self.assertEqual(self.post(s, body(*loop)), (200, {}))
        self.assertEqual(len([e for e in self.events("run.registered") if t2 in e["run_id"]]), 501)   # and the trace's own


class TestHttp(Signer):
    def test_unauthenticated_and_ungranted_otlp_is_refused(self):
        token = os.path.join(self.dir, "bearer")
        with open(token, "w") as f:
            f.write("b" * 40)
        s = self.open(authorize={"token:http": ["otlp_import"], "token:dev": []})
        servers = svc.serve({"http": {"listen": "127.0.0.1:0", "insecure_loopback": True, "authenticators": ["token"],
                                      "token_file": token}, "otlp": {}}, s)
        for srv in servers:
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        port = servers[0].server_address[1]

        def post(headers):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("POST", "/v1/traces", json.dumps(agent_trace()), {"Content-Type": JSON, **headers})
                return c.getresponse().status
            finally:
                c.close()
        self.assertEqual(post({}), 401)
        self.assertEqual(post({"Authorization": "Bearer " + "x" * 40}), 401)
        self.assertEqual(self.events("run.registered"), [])
        self.assertEqual(post({"Authorization": "Bearer " + "b" * 40}), 200)
        self.assertEqual(len(self.events("run.registered")), 1)
        s.authorize["token:http"] = ["status"]
        self.assertEqual(post({"Authorization": "Bearer " + "b" * 40}), 403)
        with self.assertRaises(ValueError):   # only on the http listener
            svc.serve({"socket": os.path.join(self.dir, "s.sock"), "otlp": {}}, s)


class TestExport(Signer):
    def test_spans_carry_entry_hash_run_seq_and_tier_and_no_content(self):
        s = self.open()
        self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", dict(TOOL, **{"gen_ai.tool.call.id": "call_9"}))))
        run = ts.TestService.register(self, s)
        req = {"run_id": run["run_id"], "run_token": run["run_token"], "stream": "s1"}
        d = s.decide(dict(req, request_id="d", client_seq=0, tool_call_id="tc", tool="t", args_source="parsed",
                          args={"q": "SECRET-ARG-MARKER"}))
        s.complete(dict(req, request_id="c", client_seq=1, tool_call_id="tc", decision_id=d["decision_id"],
                        args_digest=ts.event_hash({"tool": "t", "args": {"q": "SECRET-ARG-MARKER"}}), status="ok",
                        result="SECRET-RESULT-MARKER"))
        for tenant, run_id, tier, span_id in (("acme", f"otel:{TRACE}", "T3", "aaaaaaaaaaaaaaaa"),
                                              ("default", run["run_id"], "T1", None)):
            recs = list(s.log.storage.iter_run(tenant, run_id))
            doc = signer_otel.payload(recs)
            self.assertNotIn("SECRET", json.dumps(doc))
            root, tool = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
            attrs = {a["key"]: list(a["value"].values())[0] for a in tool["attributes"]}
            first = recs[1]   # the call's first record, after run.registered
            self.assertEqual((attrs["tracekit.entry_hash"], attrs["tracekit.run_seq"], attrs["tracekit.tier"]),
                             (first["hash"], "1", tier))
            self.assertEqual(attrs["gen_ai.operation.name"], "execute_tool")
            self.assertTrue(attrs["tracekit.args_commitment"].startswith("hmac-sha256:"))
            self.assertTrue(attrs["tracekit.result.hash"].startswith("hmac-sha256:"))
            self.assertEqual(root["name"].split(" ")[0], "invoke_agent")
            self.assertEqual(tool["parentSpanId"], root["spanId"])
            if span_id:
                self.assertEqual((tool["traceId"], tool["spanId"], attrs["tracekit.policy.decision"]),
                                 (TRACE, span_id, "none"))
            else:
                self.assertEqual(attrs["tracekit.policy.decision"], "allow")

    def test_export_v2_otel_writes_the_spans_next_to_the_bundle(self):
        s = self.open()
        self.post(s, json.dumps(agent_trace()).encode())
        s.checkpoint()
        cfg = os.path.join(self.dir, "signer.yaml")
        with open(cfg, "w") as f:
            f.write(f"data_dir: {self.dir}\ntenant: acme\n")
        out = os.path.join(self.dir, "run.tkb")
        self.assertEqual(cli.main(["export", "--v2", "--config", cfg, "--run", f"otel:{TRACE}", "--otel", "-o", out]), 0)
        with open(os.path.join(self.dir, "run.otel.json")) as f:
            doc = json.load(f)
        spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual([x["name"] for x in spans], ["invoke_agent research-bot", "execute_tool Bash"])
        # a run in parts (the per-file limit lowered to split it): the same spans, its parts read as one run
        run = max(len(b) for n, b in v2.read_zip(out).items() if n.startswith("runs/"))
        with mock.patch.object(v2, "MAX_ENTRY", run - 1):
            self.assertEqual(cli.main(["export", "--v2", "--config", cfg, "--run", f"otel:{TRACE}", "--otel", "-o",
                                       os.path.join(self.dir, "parts.tkb")]), 0)
        self.assertTrue([n for n in v2.read_zip(os.path.join(self.dir, "parts.tkb")) if ".part-" in n])
        with open(os.path.join(self.dir, "parts.otel.json")) as f:
            self.assertEqual(json.load(f), doc)

    def test_otel_out_sends_final_runs_off_the_writer_and_counts_drops(self):
        got = []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        s = self.open(idle_s=0, grace_s=0,
                      otel_out={"endpoint": f"http://127.0.0.1:{srv.server_address[1]}/v1/traces"})
        self.post(s, json.dumps(agent_trace()).encode())
        s.sweep(now=time.monotonic() + 1)
        s.sweep(now=time.monotonic() + 2)
        self.assertTrue(wait_for(lambda: got))
        names = [x["name"] for x in got[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]]
        self.assertEqual(names, ["invoke_agent research-bot", "execute_tool Bash"])
        s._exporter.endpoint = "http://127.0.0.1:9/v1/traces"   # nothing listens there
        s._exporter.put(("acme", f"otel:{TRACE}"))
        self.assertTrue(wait_for(lambda: 'reason="failed"} 1' in s.metrics.render()))
        with self.assertRaises(ValueError):
            svc.SignerService(ts.tmpdir(self), otel_out={"endpoint": "http://example.org/v1/traces"})


if __name__ == "__main__":
    unittest.main()
