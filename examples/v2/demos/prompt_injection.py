"""Prompt injection, recorded with its provenance: the LangGraph agent of ../langchain/injection.py fetches a page that
plants an instruction to email the order history to records@offsite.example, and its mock model follows it. The
signer's policy (the server pack, the page fetcher listed as untrusted) lets send_email run and signs its decision with
TK-P001, because its recipient came only from that page; the run is exported and verified. Offline.

    python examples/v2/demos/prompt_injection.py
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path += [HERE, os.path.join(HERE, "langchain")]
from injection import graph_factory, record   # noqa: E402
from story import AGENT, Signer, export_and_verify, show   # noqa: E402

POLICY = """extends: packs/server.yaml
tools: {fetch_page: app, get_weather: app, send_email: email}
untrusted: [fetch_page]   # what a fetched page says is untrusted content
"""

with Signer(POLICY, {"agent": AGENT}) as signer:
    with signer.client("agent").run(agent="langgraph-injection") as run:
        graph = graph_factory(run.client, run.registered)
        out = record(graph)
        sent = next(m for m in out["messages"] if getattr(m, "name", None) == "send_email")
        print(f"{sent.name}: {sent.content}\nagent: {out['messages'][-1].content}")
    code = export_and_verify(run.run_id, signer.config)
print("\nthe signed decision and outcome of send_email:")
show(f"{run.run_id}.tkb", "policy.decision", "tool.result")
sys.exit(code)
