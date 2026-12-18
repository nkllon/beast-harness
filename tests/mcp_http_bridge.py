"""Test helper: a stdio MCP endpoint that forwards tools/call to a streamable-HTTP server.

Stands in for ``beast-harness-mcp-proxy`` (which needs fastmcp and a bearer) so tests can
run several beast-peer processes against ONE live server, the way production does.
Usage: python tests/mcp_http_bridge.py http://127.0.0.1:PORT/mcp
"""

from __future__ import annotations

import asyncio
import json
import sys

from mcp import ClientSession

try:
    from mcp.client.streamable_http import streamable_http_client as _client

    READ_TIMEOUT: object = 300.0
except ImportError:  # mcp 1.x takes a timedelta
    from datetime import timedelta

    from mcp.client.streamable_http import streamablehttp_client as _client  # type: ignore

    READ_TIMEOUT = timedelta(seconds=300)


def _dump(result: object) -> dict:
    return result.model_dump(mode="json", by_alias=True, exclude_none=True)  # type: ignore[attr-defined]


async def main(url: str) -> None:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    async with _client(url) as streams, ClientSession(streams[0], streams[1]) as session:
        await session.initialize()
        while line := await reader.readline():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict) or "id" not in msg:
                continue
            if msg.get("method") == "initialize":
                result: dict = {
                    "protocolVersion": msg["params"]["protocolVersion"],
                    "capabilities": {},
                    "serverInfo": {"name": "mcp-http-bridge", "version": "1"},
                }
            elif msg.get("method") == "tools/call":
                params = msg["params"]
                result = _dump(
                    await session.call_tool(
                        params["name"],
                        params.get("arguments") or {},
                        read_timeout_seconds=READ_TIMEOUT,
                    )
                )
            else:
                result = {}
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n"
            )
            sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
