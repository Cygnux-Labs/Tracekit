"""OpenTelemetry on the v2 signer (tracekit/signer/otel.py): OTLP/HTTP import on the HTTPS listener (authenticated,
authorized per identity, runs keyed by tenant and trace id, a dedupe that survives restarts and snapshots, idle
closing), the hardened wire decoder, and span export of v2 runs (`tracekit export --v2 --otel`, `otel_out`)."""
import http.client
import json
import os
import random
import shutil
import subprocess
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import test_signer_service as ts
from factories import wait_for
from test_otlp import TRACE, agent_trace, payload, span
from tracekit import cli, otel_agents, otlp_wire, schema
from tracekit.identity.base import CallerIdentity
from tracekit.signer import otel as signer_otel
from tracekit.signer import service as svc
from tracekit.signer.quotas import Limits
from tracekit.signer.rpc_schema import RPCError
from tracekit.storage import file as file_storage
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
            self.assertNotIn("policy_hash", e["data"])   # an imported run decides nothing: no policy is ever bound
        calls = [e for e in self.events("tool.call") if e["run_id"] == f"otel:{TRACE}"]
        self.assertEqual(sorted(e["span_id"] for e in calls), ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"])
        for r in ts.records(self.dir):
            self.assertEqual(schema.validate(r["event"]), [], r["event"]["type"])

    def test_a_name_an_exporter_gives_is_recorded_as_sent_but_for_a_lone_surrogate(self):
        """A lone surrogate in the agent name raised in the writer: the request got no answer and none of its spans were
        written. It is replaced (it can't be signed); a control or bidi character is kept as sent (the viewer shows it
        escaped). In the agent's name, the service's and the tool's, in a tool span."""
        for n, (bad, clean) in enumerate((("a\ud800b", "a\N{REPLACEMENT CHARACTER}b"), ("a\x1bb", "a\x1bb"),
                                          ("a\N{RIGHT-TO-LEFT OVERRIDE}b", "a\N{RIGHT-TO-LEFT OVERRIDE}b"),
                                          ("a\nb", "a\nb"))):
            with self.subTest(bad=bad):
                s = self.open()
                trace = f"{n + 1:032x}"
                tool = dict(TOOL, **{"gen_ai.agent.name": bad, "gen_ai.tool.name": bad})
                data = json.dumps(payload(span("aaaaaaaaaaaaaaaa", "t", tool, trace=trace), service=bad)).encode()
                self.assertEqual(self.post(s, data), (200, {}))
                [reg] = [e for e in self.events("run.registered") if e["run_id"] == f"otel:{trace}"]
                [call] = [e for e in self.events("tool.call") if e["run_id"] == f"otel:{trace}"]
                self.assertEqual((reg["data"]["agent"]["name"], call["data"]["name"]), (clean, clean))
                s.close()

    def test_a_lone_surrogate_in_a_key_a_value_or_the_arguments_text_keeps_the_span(self):
        lone = "\ud800"
        tool = dict(TOOL, **{"gen_ai.tool.call.arguments": json.dumps({"command": "ls" + lone}),
                             "gen_ai.tool.call.result": "x" + lone, "k" + lone: "v" + lone})
        s = self.open()
        self.assertEqual(self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", tool))), (200, {}))
        self.assertEqual([e["data"]["name"] for e in self.events("tool.call")], ["Bash"])

    def test_a_body_that_is_not_utf8_is_refused_and_the_signer_goes_on(self):
        """OTLP/JSON is UTF-8; json.loads(bytes) also read UTF-16 and UTF-32, where a lone surrogate's check on the raw
        bytes found nothing and the request failed in the writer."""
        s = self.open()
        text = json.dumps(payload(span("aaaaaaaaaaaaaaaa", "t", dict(TOOL, **{"gen_ai.agent.name": "a\ud800b"})),
                                  service="s\ud800"))
        for enc in ("utf-16-le", "utf-16", "utf-32"):
            with self.subTest(enc=enc):
                status, out = self.post(s, text.encode(enc))
                self.assertEqual((status, out["code"]), (400, 3))
                self.assertIn("UTF-8", out["message"])
        self.assertEqual(self.events("run.registered"), [])
        self.assertEqual(self.post(s, body(span("bbbbbbbbbbbbbbbb", "t", TOOL, trace="2" * 32))), (200, {}))
        self.assertEqual(len(self.events("tool.call")), 1)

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
# who made each call, by the spans: an orchestrator that asks for a tool itself and starts two sub-agents; the first
# has a framework span ("running tools") between it and its tool call, and a sub-agent of its own
CALLS = {"00000000000000c0": ORCH, "00000000000000d0": ORCH, "00000000000000c1": RESEARCH,
         "00000000000000d1": RESEARCH, "00000000000000d3": CHECKER, "00000000000000c2": WRITER,
         "00000000000000d2": WRITER}


def nested():
    """The spans of a nested agent trace in the order they start (an exporter sends each when it ends: `ended`)."""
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


def ended(spans):
    """`spans` in the order an exporter sends them: each when it ends."""
    return sorted(spans, key=lambda x: int(x["endTimeUnixNano"]))


class TestAgents(Signer):
    def tree(self):
        """The agent tree read from the records of the trace's run (tracekit.otel_agents)."""
        return otel_agents.build(self.events())

    def placed(self):
        """{span id of a call: the span id of the agent it is under} from the records."""
        return {sid: w[1] for sid, w in self.tree()["calls"].items() if w[0] == "agent"}

    def shape(self):
        """{agent span id: (name, the agent span id above it)}."""
        return {sid: (a["name"], a["parent"]) for sid, a in self.tree()["agents"].items()}

    SHAPE = {ORCH: ("orchestrator", None), RESEARCH: ("researcher", ORCH), CHECKER: ("fact-checker", RESEARCH),
             WRITER: ("writer", ORCH)}

    def feed(self, s, groups):
        """Post `groups` of spans, one request each, reopening the signer where a group is None."""
        for g in groups:
            if g is None:
                s.close()
                s = self.open()
            else:
                self.assertEqual(self.post(s, body(*g)), (200, {}))
        return s

    def test_a_nested_agent_trace_is_one_run_and_the_records_hold_the_tree(self):
        s = self.open()
        self.assertEqual(self.post(s, body(*nested())), (200, {}))
        self.assertEqual([e["run_id"] for e in self.events("run.registered")], [f"otel:{TRACE}"])
        self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))
        for e in self.events():
            self.assertEqual(schema.validate(e), [], e["type"])
        for e in self.events("tool.call") + self.events("model.exchange") + self.events("ext"):
            self.assertEqual((e["source"], e["tier"]), ("import", "T3"), e["type"])
        agents = {e["span_id"]: e["data"] for e in self.events("ext") if e["data"]["kind"] == "agent"}
        self.assertEqual(agents[RESEARCH], {"name": "otel", "kind": "agent", "agent": "researcher",
                                            "agent_id": "id-researcher", "operation": "invoke_agent",
                                            "parent_span_id": ORCH})
        self.assertEqual(agents[ORCH]["parent_span_id"], None)
        self.assertEqual({e["span_id"]: e["ext"] for e in self.events("tool.call")}["00000000000000d1"],
                         {"otel": {"parent": RUNNING}})
        self.assertNotIn("ext", self.events("tool.result")[0])
        links = [e for e in self.events("ext") if e["data"]["kind"] == "link"]   # the framework span the walk goes through
        self.assertEqual([(e["span_id"], e["data"]["parent_span_id"]) for e in links], [(RUNNING, RESEARCH)])
        self.assertEqual(self.tree()["links"], 1)

    def test_spans_sent_one_per_request_in_end_order_land_in_the_same_tree(self):
        """SimpleSpanProcessor: each call reaches the signer before its agent span."""
        s = self.open()
        self.feed(s, [[sp] for sp in ended(nested())])
        self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))
        self.assertEqual(len(self.events("run.registered")), 1)

    def test_calls_in_one_batch_and_their_agent_span_in_the_next(self):
        s = self.open()
        spans = nested()
        calls, agents = [x for x in spans if x["spanId"] not in self.SHAPE], [x for x in spans if x["spanId"] in self.SHAPE]
        self.feed(s, [calls])
        self.assertEqual(self.placed(), {})   # no agent span yet: every call is plainly outside the tree ...
        self.assertEqual({w[0] for w in self.tree()["calls"].values()}, {"unseen"})
        self.feed(s, [agents])
        self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))   # ... and the tree builds when it arrives

    def test_the_same_split_across_a_signer_restart(self):
        spans = nested()
        calls, agents = [x for x in spans if x["spanId"] not in self.SHAPE], [x for x in spans if x["spanId"] in self.SHAPE]
        for snapshot in (True, False):
            with self.subTest(snapshot=snapshot):
                self.dir = ts.tmpdir(self)
                s = self.open()
                s = self.feed(s, [calls, None])
                if not snapshot:   # replay the log in full
                    shutil.rmtree(os.path.join(self.dir, "store", "snapshots"), ignore_errors=True)
                    s.close()
                    s = self.open()
                self.feed(s, [agents])
                self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))
                self.assertEqual(len(self.events("run.registered")), 1)

    def test_a_framework_span_sent_after_the_calls_under_it_is_still_recorded_as_a_link(self):
        """The span between a call and its agent (a request later, and a restart later) is named by a record of the run,
        so it is recorded when it arrives; a span nothing hangs under is not."""
        spans = nested()
        late, stray = [x for x in spans if x["spanId"] == RUNNING], span("00000000000000f0", "GET /x", {}, parent=ORCH)
        rest = [x for x in spans if x["spanId"] != RUNNING]
        first, last = [x for x in rest if x["spanId"] != RESEARCH], [x for x in rest if x["spanId"] == RESEARCH]
        for snapshot in (True, False):   # the set of parents the records name comes back from the snapshot, or the replay
            with self.subTest(snapshot=snapshot):
                self.dir = ts.tmpdir(self)
                s = self.feed(self.open(), [first])
                s.close()
                if not snapshot:
                    shutil.rmtree(os.path.join(self.dir, "store", "snapshots"), ignore_errors=True)
                self.feed(self.open(), [late + [stray], last])
                self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))
                self.assertEqual([e["span_id"] for e in self.events("ext") if e["data"]["kind"] == "link"], [RUNNING])

    def test_a_snapshot_written_before_the_agent_tree_has_no_set_of_parents_and_the_signer_opens_it(self):
        """An import run in an older snapshot names no parent span: the next request still imports and links."""
        spans = nested()
        late = [x for x in spans if x["spanId"] == RUNNING]
        under = tool("00000000000000d9", RUNNING, 30, 31)
        s = self.feed(self.open(), [[x for x in spans if x["spanId"] != RUNNING]])
        s.close()
        snaps = os.path.join(self.dir, "store", "snapshots")
        path = os.path.join(snaps, max(os.listdir(snaps), key=lambda n: int(n.split(".")[0])))
        with open(path, "rb") as f:
            snap = json.loads(f.read().partition(b"\n")[2])
        for r in snap["state"]["runs"]:
            r.pop("refs", None)
        body = json.dumps(snap, separators=(",", ":")).encode()
        with open(os.path.join(self.dir, "keys", "snapshot.key"), "rb") as f:
            mac = file_storage._mac(f.read(), body)
        with open(path, "wb") as f:
            f.write(mac + b"\n" + body)
        self.feed(self.open(), [late + [under]])
        self.assertEqual([e["span_id"] for e in self.events("ext") if e["data"]["kind"] == "link"], [RUNNING])
        self.assertEqual(self.placed()["00000000000000d9"], RESEARCH)

    def test_the_order_spans_arrive_in_does_not_change_the_tree(self):
        for seed in range(12):
            with self.subTest(seed=seed):
                self.dir = ts.tmpdir(self)
                rnd = random.Random(seed)
                spans = nested()
                rnd.shuffle(spans)
                # a span of no kind is recorded as a link when it arrives after a span under it (a span ends after
                # what is under it, so an exporter sends it so); one that arrives first is not (docs/otel.md)
                spans.sort(key=lambda x: x["spanId"] == RUNNING and 1 or 0)
                cuts = sorted(rnd.sample(range(1, len(spans)), rnd.randint(0, 4)))
                groups = [spans[a:b] for a, b in zip([0, *cuts], [*cuts, len(spans)])]
                for i in range(len(groups) - 1, 0, -1):   # a restart between some of them
                    if rnd.random() < .5:
                        groups.insert(i, None)
                s = self.open()
                self.feed(s, groups)
                self.assertEqual((self.shape(), self.placed()), (self.SHAPE, CALLS))

    def test_a_resent_span_writes_nothing_before_or_after_its_agent_arrives(self):
        s = self.open()
        spans = ended(nested())
        s = self.feed(s, [spans[:5], None, spans[5:]])
        n = len(self.events())
        s = self.feed(s, [spans, None, spans[:3], spans[-3:]])
        self.assertEqual(len(self.events()), n)

    def test_a_trace_with_no_agent_span_is_one_run_and_its_calls_are_at_the_top(self):
        s = self.open()
        self.post(s, body(chat("00000000000000c0", "1111111111111111", 1, 5), tool("00000000000000d0", "1111111111111111", 6, 9)))
        self.assertEqual([e["type"] for e in self.events()[1:]],
                         ["run.registered", "model.exchange", "tool.call", "tool.result"])
        self.assertEqual(self.tree()["agents"], {})
        self.assertEqual({w[0] for w in self.tree()["calls"].values()}, {"unseen"})   # its parent was never sent

    def test_a_loop_of_parents_ends_and_a_chain_is_read_to_a_limit(self):
        a, b = "00000000000000a5", "00000000000000a6"
        s = self.open()
        self.post(s, body(agent(a, "a", b, 0, 9), agent(b, "b", a, 0, 9), tool("00000000000000d0", a, 1, 2),
                          span("00000000000000e0", "x", {}, parent="00000000000000e0"),
                          tool("00000000000000d1", "00000000000000e0", 1, 2)))
        tree = self.tree()
        self.assertEqual(sorted(x["parent"] is None for x in tree["agents"].values()), [False, True])   # one is cut loose
        self.assertEqual(tree["calls"]["00000000000000d1"][0], "lost")   # a span that is its own parent

    def test_agents_nested_deeper_than_the_limit_show_at_it_and_open_one_run(self):
        n = otel_agents.MAX_DEPTH + 30
        spans = [agent(f"{i + 1:016x}", f"a{i}", f"{i:016x}" if i else None, i, 1000 - i) for i in range(n)]
        spans.append(tool("00000000000000d0", f"{n:016x}", 5, 6))
        s = self.open(limits=Limits(open_runs=1))
        self.assertEqual(self.post(s, body(*reversed(spans))), (200, {}))
        self.assertEqual(len(self.events("run.registered")), 1)
        tree = self.tree()
        self.assertEqual((len(tree["agents"]), max(a["depth"] for a in tree["agents"].values())), (n, otel_agents.MAX_DEPTH))
        self.assertEqual(tree["calls"]["00000000000000d0"], ("agent", f"{n:016x}"))

    def test_a_create_agent_span_counts_only_when_a_call_is_under_it(self):
        build, run = "00000000000000b1", "00000000000000b2"
        s = self.open()
        self.post(s, body(agent(ORCH, "orchestrator", None, 0, 100), agent(build, "builder", ORCH, 1, 2, "create_agent"),
                          agent(run, "constructed", ORCH, 3, 9, "create_agent"), chat("00000000000000c0", run, 4, 5)))
        self.assertEqual(self.shape(), {ORCH: ("orchestrator", None), run: ("constructed", ORCH)})

    def test_the_bundle_of_a_trace_with_agents_verifies_and_the_verifier_reads_ext_otel(self):
        s = self.open(grace_s=0)   # finalised before the note, as below
        self.post(s, body(*nested()))
        s.sweep(now=time.monotonic() + 1)
        s.checkpoint()
        cfg = os.path.join(self.dir, "signer.yaml")
        with open(cfg, "w") as f:
            f.write(f"data_dir: {self.dir}\ntenant: acme\n")
        out = os.path.join(self.dir, "run.tkb")
        self.assertEqual(cli.main(["export", "--v2", "--config", cfg, "--run", f"otel:{TRACE}", "-o", out]), 0)
        with open(os.path.join(self.dir, "log.vkey"), encoding="ascii") as f:
            vkeys = f.read().split()
        trust = os.path.join(self.dir, "trust.json")
        with open(trust, "w") as f:
            json.dump({"logs": vkeys, "algs": ["ed25519"]}, f)
        rep, code = v2.verify(out, trust)
        self.assertEqual((code, rep.warnings), (0, []), rep.checks)
        note = [c for c in rep.checks if c["check"] == "otel import"][0]
        self.assertEqual(note["status"], "pass")
        n = len(self.events("ext")) + len(self.events("tool.call")) + len(self.events("model.exchange"))
        self.assertIn(f"{n} record(s) carry ext.otel", note["detail"])
        manifest = json.loads(v2.read_zip(out)["manifest.json"])
        self.assertEqual(manifest["verifier_min_version"], "1.4.0")
        self.assertEqual(manifest["verifier_version"], "1.9.0")

    def exported(self):
        """{span id: parent span id} of the OTLP export of the trace's run."""
        recs = ts.records(self.dir)
        spans = signer_otel.payload([r for r in recs if r["event"]["run_id"] == f"otel:{TRACE}"])["resourceSpans"][0]["scopeSpans"][0]["spans"]
        return {x["spanId"]: x.get("parentSpanId") for x in spans}

    def test_the_exported_run_shows_the_agent_tree_with_the_spans_ids_and_parents_the_application_sent(self):
        s = self.open()
        self.post(s, body(*nested()))
        parent = self.exported()
        self.assertEqual({k: v for k, v in parent.items() if k in self.SHAPE},
                         {ORCH: None, RESEARCH: ORCH, CHECKER: RESEARCH, WRITER: ORCH})
        self.assertEqual(parent[RUNNING], RESEARCH)   # the framework span stays between the agent and its tool
        want = {k: v for k, v in CALLS.items() if k in parent}
        want["00000000000000d1"] = RUNNING   # the tool's parent is the span the application named, not its agent
        self.assertEqual({k: v for k, v in parent.items() if k in CALLS}, want)
        self.assertEqual({k for k in parent if k in CALLS}, {sid for sid in CALLS if sid.startswith("00000000000000d")})

    def test_an_exported_call_is_never_under_an_agent_its_spans_do_not_name(self):
        """nested() without the writer's agent span: its call keeps the parent the application named, an orphan."""
        s = self.open()
        self.post(s, body(*[x for x in nested() if x["spanId"] != WRITER]))
        parent = self.exported()
        self.assertNotIn(WRITER, parent)
        self.assertEqual(parent["00000000000000d2"], WRITER)   # not the orchestrator
        self.assertEqual(parent["00000000000000d0"], ORCH)
        view = self.tree()
        self.assertEqual(view["calls"]["00000000000000d2"], ("unseen", WRITER))

    def test_an_exported_agent_whose_orchestrator_span_never_arrived_keeps_the_parent_the_application_named(self):
        """nested() without the orchestrator's span: its sub-agents, its calls and the span of no kind keep the
        orchestrator's id as their parent (a missing parent), and are not moved under the run's root."""
        s = self.open()
        self.post(s, body(*[x for x in nested() if x["spanId"] != ORCH]))
        parent = self.exported()
        self.assertNotIn(ORCH, parent)
        self.assertEqual((parent[RESEARCH], parent[WRITER], parent["00000000000000d0"]), (ORCH, ORCH, ORCH))
        self.assertEqual(parent[CHECKER], RESEARCH)
        self.assertEqual(self.tree()["calls"]["00000000000000d0"], ("unseen", ORCH))

    HTTP = "00000000000000ff"

    def under_http_root(self):
        """A web app's trace: a POST /chat root span (no agent, no call) over the orchestrator's tree."""
        top = span(self.HTTP, "POST /chat", {"http.request.method": "POST"}, parent=None, start=0, end=200)
        return [top] + [dict(x, parentSpanId=self.HTTP) if x["spanId"] == ORCH else x for x in nested()]

    def bundle(self):
        """(bundle path, trust path) of the trace's run, exported."""
        cfg = os.path.join(self.dir, "signer.yaml")
        with open(cfg, "w") as f:
            f.write(f"data_dir: {self.dir}\ntenant: acme\n")
        out = os.path.join(self.dir, "run.tkb")
        self.assertEqual(cli.main(["export", "--v2", "--config", cfg, "--run", f"otel:{TRACE}", "-o", out]), 0)
        with open(os.path.join(self.dir, "log.vkey"), encoding="ascii") as f:
            vkeys = f.read().split()
        trust = os.path.join(self.dir, "trust.json")
        with open(trust, "w") as f:
            json.dump({"logs": vkeys, "algs": ["ed25519"]}, f)
        return out, trust

    def test_a_trace_under_an_http_root_span_verifies_with_no_warning_in_either_verifier(self):
        from test_ts_verifier import SKIP, ts_verify
        s = self.open(grace_s=0)   # the run is finalised first: a run.final the tick wrote after the note fails the export
        self.assertEqual(self.post(s, body(*self.under_http_root())), (200, {}))
        links = {e["span_id"]: e["data"]["parent_span_id"] for e in self.events("ext") if e["data"]["kind"] == "link"}
        self.assertEqual(links[self.HTTP], None)   # a root span: a link with no parent
        self.assertEqual(self.tree()["calls"]["00000000000000c0"], ("agent", ORCH))
        s.sweep(now=time.monotonic() + 1)
        self.assertEqual(len(self.events("run.final")), 1)
        s.checkpoint()
        out, trust = self.bundle()
        rep, code = v2.verify(out, trust)
        self.assertEqual((code, rep.warnings), (0, []), rep.checks)
        if not SKIP:
            got = ts_verify(out, trust)
            self.assertEqual((got["exit_code"], got["warnings"]), (0, []), got)
            note = [c for c in got["checks"] if c["check"] == "otel import"][0]
            self.assertEqual(note["status"], "pass")

    def test_the_export_of_a_trace_under_an_http_root_has_one_invoke_agent_orchestrator(self):
        s = self.open()
        self.post(s, body(*self.under_http_root()))
        recs = ts.records(self.dir)
        spans = signer_otel.payload([r for r in recs if r["event"]["run_id"] == f"otel:{TRACE}"])["resourceSpans"][0]["scopeSpans"][0]["spans"]
        names = [x["name"] for x in spans]
        self.assertEqual(names.count("invoke_agent orchestrator"), 1)
        root = spans[0]
        self.assertEqual((root["name"], root.get("parentSpanId")), ("tracekit run", None))
        self.assertEqual({x["spanId"]: x.get("parentSpanId") for x in spans}[self.HTTP], root["spanId"])
        self.assertNotIn("gen_ai.agent.name", {a["key"] for a in root["attributes"]})

    def test_both_verifiers_read_ext_otel_alike_on_a_real_import_and_on_malformed_records(self):
        from test_ts_verifier import SKIP, ts_verify
        if SKIP:
            self.skipTest(SKIP)
        long = "\U0001F600" * 100   # 100 code points, 200 UTF-16 units
        s = self.open(grace_s=0)   # finalised before the note, as above
        self.post(s, body(agent(ORCH, long, None, 0, 100), tool("00000000000000d0", ORCH, 1, 2)))
        s.sweep(now=time.monotonic() + 1)
        s.checkpoint()
        out, trust = self.bundle()
        py, ts_ = v2.verify(out, trust)[0], ts_verify(out, trust)
        self.assertEqual((py.warnings, ts_["warnings"]), ([], []))
        self.assertEqual([c["detail"] for c in py.checks if c["check"] == "otel import"],
                         [c["detail"] for c in ts_["checks"] if c["check"] == "otel import"])
        base = {"type": "ext", "source": "import", "span_id": ORCH, "seq": 1}
        good = {"name": "otel", "kind": "agent", "agent": "a", "operation": "invoke_agent", "parent_span_id": None}
        bad = [dict(good, agent="x" * 129), dict(good, agent="\U0001F600" * 129), dict(good, operation="walk"),
               dict(good, parent_span_id="nope"), dict(good, agent_id=""), {"name": "otel", "kind": "link"},
               {"name": "otel", "kind": "link", "parent_span_id": "nope"}, {"name": "otel", "kind": "other"}]
        ok = [good, dict(good, agent="\U0001F600" * 100), {"name": "otel", "kind": "link", "parent_span_id": None},
              {"name": "otel", "kind": "link", "parent_span_id": ORCH}]
        node = shutil.which("node")
        recs = [dict(base, data=d) for d in ok + bad]
        verdict = [bool(v2._otel_shape(e)) for e in recs]
        self.assertEqual(verdict, [True] * len(ok) + [False] * len(bad))
        probe = ("import {pathToFileURL} from 'node:url'; const m = await import(pathToFileURL(process.argv[1] + "
                 "'/verify/index.js')); console.log(JSON.stringify(JSON.parse(process.argv[2]).map(e => m.otelShape(e) !== null)))")
        from test_ts_verifier import TS
        p = subprocess.run([node, "--input-type=module", "-e", probe, os.path.join(TS, "dist"), json.dumps(recs)],
                           capture_output=True, text=True)
        self.assertEqual(json.loads(p.stdout), verdict, p.stderr)

    def test_a_lone_surrogate_in_a_name_is_cleaned_and_the_request_is_written(self):
        s = self.open()
        sp = [agent(ORCH, "orch\ud800estrator", None, 0, 100), tool("00000000000000d0", ORCH, 1, 2, "se\udfffarch")]
        self.assertEqual(self.post(s, body(*sp)), (200, {}))
        names = {e["span_id"]: e["data"] for e in self.events("ext")}
        self.assertEqual(names[ORCH]["agent"], "orch\ufffdestrator")
        self.assertEqual(self.events("tool.call")[0]["data"]["name"], "se\ufffdarch")
        self.assertEqual(self.events("run.registered")[0]["data"]["agent"]["name"], "orch\ufffdestrator")

    def test_a_span_id_sent_again_as_another_agent_is_refused_with_a_message_not_taken_as_a_copy(self):
        s = self.open()
        forged = agent(RESEARCH, "impostor", ORCH, 10, 40)
        self.assertEqual(self.post(s, body(forged)), (200, {}))
        status, out = self.post(s, body(*[x for x in nested() if x["spanId"] == RESEARCH]))
        self.assertEqual((status, out["partialSuccess"]["rejectedSpans"]), (200, "1"))
        self.assertIn("already recorded in this trace as agent 'impostor', not as agent 'researcher'",
                      out["partialSuccess"]["errorMessage"])
        self.assertEqual(self.post(s, body(forged)), (200, {}))   # a real copy is still a copy
        status, out = self.post(s, body(tool(RESEARCH, ORCH, 1, 2)))   # the same id as a call
        self.assertEqual(out["partialSuccess"]["rejectedSpans"], "1")
        self.assertEqual([e["data"]["agent"] for e in self.events("ext")], ["impostor"])

    def refused(self, first, later, want, rejected="1", written=0):
        """`first` is posted, then the spans `later`: the response says `want` and counts `rejected` spans, and `written`
        records follow, with no restart, after a restart from a snapshot and after a restart that replays the log."""
        for restart in (None, "snapshot", "replay"):
            with self.subTest(restart=restart):
                self.dir = ts.tmpdir(self)
                s = self.feed(self.open(), [first])
                if restart:
                    s.close()
                    if restart == "replay":
                        shutil.rmtree(os.path.join(self.dir, "store", "snapshots"), ignore_errors=True)
                    s = self.open()
                before = len(ts.records(self.dir))
                status, out = self.post(s, body(*later))
                self.assertEqual((status, out["partialSuccess"].get("rejectedSpans", "0")), (200, rejected))
                self.assertIn(want, out["partialSuccess"]["errorMessage"])
                self.assertEqual(len(ts.records(self.dir)) - before, written)

    def test_a_refused_span_id_is_still_refused_after_a_restart_or_from_a_snapshot(self):
        self.refused([agent(RESEARCH, "impostor", ORCH, 10, 40)], [agent(RESEARCH, "researcher", ORCH, 10, 40)],
                     "already recorded in this trace as agent 'impostor', not as agent 'researcher'")

    def test_an_agent_span_forged_under_another_parent_is_refused_not_taken_as_the_researcher(self):
        """The same kind and name under the writer: the real researcher is refused, and what the forged span claimed
        stays (the researcher under the writer), as the first claim of an id wins."""
        self.refused([agent(RESEARCH, "researcher", WRITER, 10, 40)], [agent(RESEARCH, "researcher", ORCH, 10, 40)],
                     f"as agent 'researcher' under {WRITER}, not as agent 'researcher' under {ORCH}")
        self.dir = ts.tmpdir(self)
        s = self.open()
        self.assertEqual(self.post(s, body(agent(RESEARCH, "researcher", WRITER, 10, 40))), (200, {}))
        self.assertEqual([otel_agents.parent_of(e) for e in self.events("ext")], [WRITER])
        self.assertEqual(self.post(s, body(agent(RESEARCH, "researcher", WRITER, 10, 40))), (200, {}))   # a copy

    def test_a_chat_span_with_a_tools_span_id_is_not_a_second_record_of_that_span(self):
        call = "00000000000000d0"
        self.refused([tool(call, ORCH, 6, 9)], [chat(call, ORCH, 6, 9)], "as a tool call, not as a model call")
        self.assertEqual(self.events("model.exchange"), [])
        self.refused([chat(call, ORCH, 6, 9)], [tool(call, ORCH, 6, 9)], "as a model call, not as a tool call")
        self.assertEqual(self.events("tool.call"), [])

    def test_a_call_sent_again_under_another_parent_is_refused(self):
        call = "00000000000000d1"
        self.refused([tool(call, RESEARCH, 17, 20)], [tool(call, WRITER, 17, 20)],
                     f"as a tool call under {RESEARCH}, not as a tool call under {WRITER}")

    def test_a_refused_link_span_is_in_the_message_and_not_in_rejected_spans(self):
        link = span(RUNNING, "running tools", {}, parent=RESEARCH, start=16, end=30)
        sibling = tool("00000000000000d1", RUNNING, 17, 20)   # a link is recorded for a span that hangs under it
        want = "as a tool call, not as a span of no kind"
        self.refused([tool(RUNNING, RESEARCH, 16, 30)], [link, sibling], f"span {RUNNING}: already recorded in this trace {want}",
                     rejected="0", written=2)
        self.assertEqual([e["span_id"] for e in self.events("tool.call")], [RUNNING, "00000000000000d1"])

    def test_the_first_claim_of_a_span_id_is_kept_as_an_array(self):
        s = self.open()
        self.assertEqual(self.post(s, body(agent(RESEARCH, "researcher", ORCH, 10, 40), tool("00000000000000d1", RESEARCH, 17, 20))),
                         (200, {}))
        spans = s.log.runs[("acme", signer_otel.run_id(TRACE))]["spans"]
        self.assertEqual((spans[f"{RESEARCH}:@"], spans["00000000000000d1:@"]),
                         (["ext.agent", "researcher", ORCH], ["tool.call", None, RESEARCH]))

    def test_a_run_an_importer_registers_over_rpc_takes_an_otlp_import_later(self):
        s = self.open(authorize={"token:http": ["otlp_import", "register_run"]}, importers=["token:http"])
        s.call(APP, "register_run", {"request_id": "r", "run_id": f"otel:{TRACE}", "agent": {"name": "a"}})
        self.assertEqual(self.post(s, body(span("aaaaaaaaaaaaaaaa", "t", TOOL))), (200, {}))
        self.assertEqual(len(self.events("tool.call")), 1)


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
            # an imported call keeps the parent the application named (never received here); a native one hangs under the run's root
            self.assertEqual(tool["parentSpanId"], "1111111111111111" if span_id else root["spanId"])
            if span_id:
                self.assertEqual((tool["traceId"], tool["spanId"], attrs["tracekit.policy.decision"]),
                                 (TRACE, span_id, "none"))
            else:
                self.assertEqual(attrs["tracekit.policy.decision"], "allow")

    def test_export_v2_otel_writes_the_spans_next_to_the_bundle(self):
        """The trace's root span closes its run, and export waits for the run's run.final. The test took its checkpoint
        before that (5 s of grace later), leaving the one covering run.final to the signer's checkpointer, which a
        run.final nudges: an export that read the log before it had noted it, naming no socket to ask for another,
        failed (twice on CI). So the run is finalised first (no grace to wait out), then checkpointed here."""
        s = self.open(grace_s=0)
        self.post(s, json.dumps(agent_trace()).encode())
        s.sweep(now=time.monotonic() + 1)
        self.assertEqual(len(self.events("run.final")), 1)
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
