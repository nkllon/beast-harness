"""Test helper: a stdio MCP endpoint standing in for the real proxy, in front of a fake server.

Usage: python tests/fake_ring_proxy.py http://127.0.0.1:PORT/mcp
It reports trouble the way the proxy contract says: an error result carrying plain text and a
fixed code in ``_meta.beast_harness_failure`` taken from the exception type or HTTP status.
A server reply with ``no_code`` is reported without the code; one with ``rpc_error`` as a
JSON-RPC error. The helper must never read the text.
"""

from __future__ import annotations

import http.client
import json
import sys
import urllib.error
import urllib.request


def _fail(text: str, code: object, with_code: bool = True) -> dict:
    out: dict = {"content": [{"type": "text", "text": text}], "isError": True}
    if with_code:
        out["_meta"] = {"beast_harness_failure": code}
    return out


def _call(url: str, name: str, arguments: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps({"tool": name, "arguments": arguments}).encode(),
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return _fail(
            f"Client error '{exc.code} {exc.reason}' for url '{url}'", {"http_status": exc.code}
        )
    except http.client.RemoteDisconnected:
        return _fail("Server disconnected without sending a response.", "lost")
    except (urllib.error.URLError, OSError):
        return _fail("All connection attempts failed", "unreachable")
    if "rpc_error" in body:
        return {"__rpc_error__": body["rpc_error"]}
    if "tool_error" in body:
        return _fail(body["tool_error"], "tool", with_code="no_code" not in body)
    return {"content": [{"type": "text", "text": json.dumps(body)}]}


def main(url: str) -> None:
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        if msg.get("method") == "tools/call":
            params = msg["params"]
            result = _call(url, params["name"], params.get("arguments") or {})
        elif msg.get("method") == "initialize":
            result = {
                "protocolVersion": msg["params"]["protocolVersion"],
                "capabilities": {},
                "serverInfo": {"name": "fake-ring-proxy", "version": "1"},
            }
        else:
            result = {}
        if "__rpc_error__" in result:
            reply = {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32000, **result["__rpc_error__"]},
            }
        else:
            reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main(sys.argv[1])
