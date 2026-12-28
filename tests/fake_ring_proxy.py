"""Test helper: a stdio MCP endpoint standing in for the real proxy, in front of a fake server.

Usage: python tests/fake_ring_proxy.py http://127.0.0.1:PORT/mcp
It reports trouble the way the real proxy does: as an error result carrying plain text.
"""

from __future__ import annotations

import http.client
import json
import sys
import urllib.error
import urllib.request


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
        text = f"Client error '{exc.code} {exc.reason}' for url '{url}'"
        return {"content": [{"type": "text", "text": text}], "isError": True}
    except http.client.RemoteDisconnected:
        text = "Server disconnected without sending a response."
        return {"content": [{"type": "text", "text": text}], "isError": True}
    except (urllib.error.URLError, OSError):
        return {
            "content": [{"type": "text", "text": "All connection attempts failed"}],
            "isError": True,
        }
    if "tool_error" in body:
        return {"content": [{"type": "text", "text": body["tool_error"]}], "isError": True}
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
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main(sys.argv[1])
