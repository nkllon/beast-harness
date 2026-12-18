#!/usr/bin/env python3
"""Zane host runner: carry out harness container replacement requests via the eudorus deploy path.

The harness container never touches Docker. An operator calls ``harness_reconcile`` with
``request_replacement=True`` on the operator endpoint (/ops/mcp); that records a request. This
runner, run on zane by the operator (or a timer the operator installs), then:

1. lists pending requests over /ops/mcp with the operator bearer (read from stdin or a file);
2. resolves the active model through the existing eudorus deploy path in ``--dry-run`` mode
   (``ops/beast-harness/zane/beast-harness-zane-deploy.sh``), which reads ModelOps itself;
3. marks the request ``superseded`` if the model moved on since the request, or
   ``already_current`` if the running container already uses the modeled image;
4. otherwise claims it and runs the same deploy script for real. That script replaces the
   container, verifies it and rolls back on failure. The request is only a trigger: what gets
   deployed comes from the active model, never from the request;
5. waits for /healthz and records ``completed`` or ``failed`` on the (new or restored) harness.

Without ``--execute`` it only prints what it would do and changes nothing. It never prints the
operator bearer or any secret. Standard library only, so it runs with the host's python3.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "http://100.67.155.96:8127"
OPS_PATH = "/ops/mcp"
DEPLOY_SCRIPT = Path("ops/beast-harness/zane/beast-harness-zane-deploy.sh")
PROTOCOL_VERSION = "2025-03-26"


class RunnerError(RuntimeError):
    pass


def _parse_mcp_body(raw: bytes, content_type: str) -> dict[str, Any]:
    text = raw.decode("utf-8")
    if "text/event-stream" in content_type:
        last: dict[str, Any] | None = None
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    candidate = json.loads(payload)
                    if isinstance(candidate, dict) and "id" in candidate:
                        last = candidate
        if last is None:
            raise RunnerError("No JSON-RPC response in the event stream.")
        return last
    return json.loads(text) if text.strip() else {}


class OpsMcpClient:
    """Minimal Streamable HTTP MCP client for the operator endpoint (stdlib only)."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 120.0) -> None:
        self._url = base_url.rstrip("/") + OPS_PATH
        self._token = token
        self._timeout = timeout
        self._session: str | None = None
        self._next_id = 0
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _post(self, message: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        req = urllib.request.Request(
            self._url, data=json.dumps(message).encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            raise RunnerError(f"Operator endpoint returned HTTP {exc.code}.") from None
        except (urllib.error.URLError, OSError) as exc:
            raise RunnerError(f"Operator endpoint unreachable ({type(exc).__name__}).") from None
        return _parse_mcp_body(body, resp_headers.get("content-type", "")), resp_headers

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        resp, headers = self._post(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params}
        )
        if method == "initialize":
            self._session = headers.get("mcp-session-id")
        if "error" in resp:
            raise RunnerError(f"MCP {method} failed: {resp['error'].get('message', 'error')}")
        return resp.get("result", {})

    def connect(self) -> None:
        self._session = None
        self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "beast-harness-reconcile-runner", "version": "1"},
            },
        )
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if self._session is None:
            self.connect()
        result = self._request("tools/call", {"name": tool, "arguments": arguments})
        texts = [c.get("text", "") for c in result.get("content", []) if c.get("type") == "text"]
        if not texts:
            raise RunnerError(f"{tool} returned no text content.")
        payload = json.loads(texts[0])
        if not payload.get("ok"):
            raise RunnerError(
                f"{tool} failed: {payload.get('error_type')}: {payload.get('message')}"
            )
        return payload


@dataclass(frozen=True)
class ModelTarget:
    package_id: str
    source_commit: str
    image_reference: str
    container_name: str


def parse_deploy_dry_run(stdout: str) -> ModelTarget:
    data = json.loads(stdout)
    args = data.get("docker_run_args")
    receipt = data.get("receipt") or {}
    if not isinstance(args, list) or len(args) < 3 or "--name" not in args:
        raise RunnerError("Deploy dry-run returned no docker run arguments.")
    name_idx = args.index("--name") + 1
    return ModelTarget(
        package_id=str(receipt.get("package_id", "")).strip(),
        source_commit=str(receipt.get("source_commit", "")).strip(),
        image_reference=str(args[-1]).strip(),
        container_name=str(args[name_idx]).strip(),
    )


Runner = Callable[..., subprocess.CompletedProcess]


@dataclass
class ReconcileRunner:
    client: OpsMcpClient
    eudorus_root: Path
    environment: str
    base_url: str
    execute: bool
    run: Runner = subprocess.run
    health_timeout: float = 180.0
    sleep: Callable[[float], None] = time.sleep
    log: Callable[[str], None] = print

    def _deploy_cmd(self, *, dry_run: bool) -> list[str]:
        cmd = [str(self.eudorus_root / DEPLOY_SCRIPT), "--environment", self.environment]
        if dry_run:
            cmd.append("--dry-run")
        return cmd

    def model_target(self) -> ModelTarget:
        proc = self.run(
            self._deploy_cmd(dry_run=True),
            capture_output=True,
            text=True,
            check=False,
            cwd=self.eudorus_root,
        )
        if proc.returncode != 0:
            raise RunnerError(f"Deploy dry-run failed (rc={proc.returncode}).")
        return parse_deploy_dry_run(proc.stdout)

    def running_image(self, container: str) -> str | None:
        proc = self.run(
            ["docker", "container", "inspect", "--format", "{{.Config.Image}}", container],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.strip() or None

    def _update(self, request_id: str, status: str, note: str) -> None:
        self.client.call(
            "harness_ops_update_replacement",
            {"request_id": request_id, "status": status, "note": note},
        )

    def _wait_healthy(self) -> bool:
        deadline = time.monotonic() + self.health_timeout
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while time.monotonic() < deadline:
            try:
                with opener.open(self.base_url.rstrip("/") + "/healthz", timeout=5) as resp:
                    if resp.status == 200:
                        return True
            except (urllib.error.URLError, OSError):
                pass
            self.sleep(3)
        return False

    def run_once(self) -> dict[str, Any]:
        pending = self.client.call("harness_ops_replacements", {"status": "pending"})
        requests = pending.get("replacements") or []
        if not requests:
            self.log("No pending replacement requests.")
            return {"action": "none"}
        req = requests[0]
        request_id = str(req["receipt_id"])
        target = self.model_target()
        decision: dict[str, Any] = {
            "request_id": request_id,
            "model_package_id": target.package_id,
            "model_image_reference": target.image_reference,
        }
        if target.package_id != req.get("package_id") or target.image_reference != req.get(
            "expected_image_reference"
        ):
            decision["action"] = "superseded"
        elif self.running_image(target.container_name) == target.image_reference:
            decision["action"] = "already_current"
        else:
            decision["action"] = "deploy"
        self.log(json.dumps(decision, sort_keys=True))
        if not self.execute:
            self.log("Dry run: nothing changed (pass --execute to act).")
            return {**decision, "executed": False}

        if decision["action"] in {"superseded", "already_current"}:
            self._update(request_id, decision["action"], f"model {target.package_id}")
            return {**decision, "executed": True}

        self._update(request_id, "claimed", f"deploying {target.image_reference}")
        proc = self.run(self._deploy_cmd(dry_run=False), check=False, cwd=self.eudorus_root)
        healthy = self._wait_healthy()
        if not healthy:
            raise RunnerError(
                f"Harness not healthy after deploy (rc={proc.returncode}); request "
                f"{request_id} stays claimed for the operator to inspect."
            )
        # The container behind base_url changed (or was restored): start a new MCP session.
        self.client.connect()
        status = "completed" if proc.returncode == 0 else "failed"
        self._update(request_id, status, f"deploy rc={proc.returncode} {target.image_reference}")
        return {**decision, "executed": True, "status": status, "deploy_rc": proc.returncode}


def _read_token(args: argparse.Namespace) -> str:
    if args.operator_token_file:
        token = Path(args.operator_token_file).read_text(encoding="utf-8").strip()
    else:
        token = sys.stdin.read().strip()
    if not token:
        raise RunnerError("Operator bearer is empty.")
    return token


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--eudorus-root", type=Path, required=True)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument(
        "--environment", choices=("production", "development"), default="production"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--operator-token-stdin", action="store_true")
    group.add_argument("--operator-token-file")
    parser.add_argument("--execute", action="store_true", help="Act; default is a dry run.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    root = args.eudorus_root.resolve()
    if not (root / DEPLOY_SCRIPT).is_file():
        parser.error(f"{DEPLOY_SCRIPT} not found under --eudorus-root")
    try:
        runner = ReconcileRunner(
            client=OpsMcpClient(args.base_url, _read_token(args)),
            eudorus_root=root,
            environment=args.environment,
            base_url=args.base_url,
            execute=args.execute,
        )
        result = runner.run_once()
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
