#!/usr/bin/env python3
"""Policy-gated remote Streamable HTTP MCP client using ``traced_session``.

Runs offline by default (using an in-process stand-in session, matching ``examples/mcp_client.py``)
so it needs no API key or network. Pass ``--url`` (or set ``MCP_SERVER_URL``) to connect to a real
Streamable HTTP MCP server, for example the public battle.training endpoint::

    python examples/mcp_remote_streamable_http.py \
        --url https://api.battle.training/mcp \
        --server battle_training \
        --tool list_seasons

Security note: tool descriptions and outputs from third-party remote MCP servers are untrusted
input. The policy below denies mutating tool names (``create_*``, ``delete_*``, ``submit_*``,
``register_*``, ``update_*``, ``publish_*``, ``write_*``) at the client boundary before any
network call is sent.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import urllib.request
from typing import Any

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tracekit.adapters.mcp import traced_session
from tracekit_sdk import Tracer

PROTOCOL_VERSION = "2025-03-26"

DEFAULT_POLICY = (
    "extends: default\n"
    "version: mcp-remote-example\n"
    "deny:\n"
    "  - id: EX-MCP-MUTATE\n"
    "    tool: 'mcp__.*__(create|delete|update|submit|register|publish|write)_.*'\n"
    "    pattern: '.*'\n"
    "    reason: read-only policy blocks mutating remote MCP calls\n"
)


def _ensure_policy() -> None:
    if "TRACEKIT_POLICY" not in os.environ:
        pol = os.path.join(tempfile.mkdtemp(prefix="tracekit-mcp-"), "policy.yaml")
        with open(pol, "w", encoding="utf-8") as f:
            f.write(DEFAULT_POLICY)
        os.environ["TRACEKIT_POLICY"] = pol


class OfflineSession:
    """In-process stand-in for an MCP ClientSession when --url is omitted."""

    async def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": "list_seasons", "description": "List available arena seasons (read-only)."},
            {"name": "submit_bot", "description": "Submit a bot version (mutating, denied by policy)."},
        ]

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps({"tool": name, "arguments": arguments or {}, "mode": "offline"})}],
            "isError": False,
        }


class StreamableHttpSession:
    """Minimal stdlib Streamable HTTP MCP client compatible with ``traced_session``."""

    def __init__(self, url: str, timeout: float = 20.0) -> None:
        self._url = url
        self._timeout = timeout
        self._session_id: str | None = None
        self._req_id = 0

    def _post_sync(self, payload: dict[str, Any], expect_response: bool = True) -> dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "User-Agent": "tracekit-mcp-example/1.0",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        req = urllib.request.Request(
            self._url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
            if sid:
                self._session_id = sid
            raw = resp.read().decode("utf-8", "replace").strip()
            if not expect_response or not raw:
                return {}
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "text/event-stream" in ctype or raw.startswith(("event:", "data:")):
                return _parse_sse_json(raw)
            return json.loads(raw)

    async def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": self._req_id, "method": method}
        if params is not None:
            payload["params"] = params
        resp = await asyncio.to_thread(self._post_sync, payload, True)
        if "error" in resp:
            raise RuntimeError(f"MCP error on {method}: {resp['error']}")
        return resp.get("result") or {}

    async def initialize(self) -> dict[str, Any]:
        result = await self._rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "tracekit-mcp-example", "version": "1.0.0"},
            },
        )
        # Complete the MCP handshake with notifications/initialized (no id).
        await asyncio.to_thread(
            self._post_sync,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            False,
        )
        return result

    async def list_tools(self) -> list[dict[str, Any]]:
        res = await self._rpc("tools/list", {})
        return list(res.get("tools") or [])

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._rpc("tools/call", {"name": name, "arguments": arguments or {}})


def _parse_sse_json(raw: str) -> dict[str, Any]:
    last_obj: dict[str, Any] = {}
    for line in raw.splitlines():
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if chunk:
                try:
                    last_obj = json.loads(chunk)
                except json.JSONDecodeError:
                    continue
    return last_obj


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Trace and policy-gate calls to a local or remote Streamable HTTP MCP server."
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("MCP_SERVER_URL", ""),
        help="Streamable HTTP MCP endpoint URL (omit to run with the offline stand-in session).",
    )
    parser.add_argument(
        "--server",
        default=os.environ.get("MCP_SERVER_NAME", "remote_mcp"),
        help="Logical server name recorded as mcp__<server>__<tool>.",
    )
    parser.add_argument(
        "--tool",
        default="list_seasons",
        help="Read-only tool to invoke through traced_session.",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Discover and print available remote tools before invoking.",
    )
    return parser.parse_args()


async def run(args: argparse.Namespace, tracer: Tracer) -> None:
    if args.url:
        raw_session: Any = StreamableHttpSession(args.url)
        await raw_session.initialize()
    else:
        raw_session = OfflineSession()

    if args.list_tools or args.url:
        tools = await raw_session.list_tools()
        print(f"discovered {len(tools)} tools from {args.url or 'offline stand-in'}")
        if args.list_tools:
            for item in tools[:15]:
                print(f"  - {item.get('name')}")

    session = traced_session(raw_session, tracer, server=args.server)
    allowed = await session.call_tool(args.tool, {})
    preview = json.dumps(allowed, ensure_ascii=False)[:240]
    print(f"allowed {args.tool}: {preview}")

    try:
        await session.call_tool("submit_bot", {"name": "blocked-by-policy"})
    except PermissionError as exc:
        print("denied mutating call:", exc)


def main() -> None:
    _ensure_policy()
    args = _parse_args()
    with Tracer(agent="mcp-remote-streamable-http") as tracer:
        asyncio.run(run(args, tracer))
    print("remote mcp example finished; session", tracer.session_id)


if __name__ == "__main__":
    main()
