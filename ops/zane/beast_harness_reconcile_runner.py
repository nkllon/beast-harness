#!/usr/bin/env python3
"""Zane host runner: carry out harness container replacement requests via the eudorus deploy path.

The harness container never touches Docker. An operator calls ``harness_reconcile`` with
``request_replacement=True`` on the operator endpoint (/ops/mcp); that records a request. This
runner, run on zane by the operator (or a timer the operator installs), then:

1. lists pending requests over /ops/mcp with the operator bearer (read from stdin or a file);
2. resolves the active model through the existing eudorus deploy path in ``--dry-run`` mode
   (``ops/beast-harness/zane/beast-harness-zane-deploy.sh``), which reads ModelOps itself;
3. marks the request ``superseded`` if the model moved on since the request, or
   ``already_current`` if the running container already runs the modeled image (compared by
   immutable image id, so a reused tag never counts);
4. otherwise claims it and runs the same deploy script for real. That script replaces the
   container, verifies it and rolls back on failure. The request is only a trigger: what gets
   deployed comes from the active model, never from the request;
5. waits for /healthz, re-reads the model and the running image id, and records ``completed``
   only if the deploy produced exactly what the request asked for (``superseded`` if the model
   moved during the deploy, ``failed`` otherwise).

Without ``--execute`` it only prints what it would do and changes nothing. It never prints the
operator bearer; deploy output goes to a private 0600 log file, not to stdout. The bearer never
follows a redirect and is sent over plain http only to a loopback or tailnet address. Standard
library only, so it runs with the host's python3. Exit status: 0 done or nothing to do, 1 runner
error, 2 the deploy failed.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_BASE_URL = "http://100.67.155.96:8127"
OPS_PATH = "/ops/mcp"
DEPLOY_SCRIPT = Path("ops/beast-harness/zane/beast-harness-zane-deploy.sh")
PROTOCOL_VERSION = "2025-03-26"
_IMAGE_REF_RE = re.compile(
    r"^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?$"
)
_TAILNET = ipaddress.ip_network("100.64.0.0/10")


class RunnerError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise RunnerError(f"Refusing HTTP {code} redirect: the operator bearer never follows one.")


def require_safe_base_url(base_url: str) -> str:
    """https anywhere; plain http only to loopback or a Tailscale (100.64.0.0/10) address."""
    parsed = urlparse(base_url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RunnerError("--base-url must not carry credentials, a query or a fragment.")
    if parsed.scheme == "https" and parsed.hostname:
        return base_url.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname:
        try:
            addr = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            addr = None
        if parsed.hostname == "localhost" or (
            addr is not None and (addr.is_loopback or addr in _TAILNET)
        ):
            return base_url.rstrip("/")
    raise RunnerError("--base-url must be https, or http to a loopback or tailnet address.")


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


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
        self._url = require_safe_base_url(base_url) + OPS_PATH
        self._token = token
        self._timeout = timeout
        self._session: str | None = None
        self._initialized = False
        self._next_id = 0
        self._opener = _opener()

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
        self._initialized = False
        self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "beast-harness-reconcile-runner", "version": "1"},
            },
        )
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._initialized = True

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._initialized:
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
    image = str(args[-1]).strip()
    package_id = str(receipt.get("package_id", "")).strip()
    if not _IMAGE_REF_RE.match(image) or not package_id:
        raise RunnerError("Deploy dry-run returned no valid image reference or package id.")
    return ModelTarget(
        package_id=package_id,
        source_commit=str(receipt.get("source_commit", "")).strip(),
        image_reference=image,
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
    log_dir: Path = field(
        default_factory=lambda: Path.home() / ".local" / "state" / "beast-harness-reconcile"
    )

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

    def _inspect(self, cmd: list[str]) -> str | None:
        proc = self.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.strip() or None

    def runs_model_image(self, target: ModelTarget) -> bool:
        """True only when the container runs the exact image (by immutable id) that the
        modeled reference resolves to on this host. A reused tag never counts as current."""
        running_id = self._inspect(
            ["docker", "container", "inspect", "--format", "{{.Image}}", target.container_name]
        )
        model_id = self._inspect(
            ["docker", "image", "inspect", "--format", "{{.Id}}", target.image_reference]
        )
        return bool(running_id and model_id and running_id == model_id)

    @staticmethod
    def _matches_request(target: ModelTarget, req: dict[str, Any]) -> bool:
        return target.package_id == req.get("package_id") and target.image_reference == req.get(
            "expected_image_reference"
        )

    def _update(self, request_id: str, status: str, **detail: Any) -> None:
        self.client.call(
            "harness_ops_update_replacement",
            {"request_id": request_id, "status": status, **detail},
        )

    def _wait_healthy(self) -> bool:
        deadline = time.monotonic() + self.health_timeout
        opener = _opener()
        url = require_safe_base_url(self.base_url) + "/healthz"
        while time.monotonic() < deadline:
            try:
                with opener.open(url, timeout=5) as resp:
                    if resp.status == 200:
                        return True
            except (urllib.error.URLError, OSError, RunnerError):
                pass
            self.sleep(3)
        return False

    def _write_deploy_log(self, request_id: str, proc: subprocess.CompletedProcess) -> Path:
        """Deploy output goes to a private file, never to this runner's stdout."""
        self.log_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.log_dir, 0o700)
        path = self.log_dir / f"{request_id}.deploy.log"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"rc={proc.returncode}\n--- stdout ---\n{proc.stdout or ''}")
            fh.write(f"\n--- stderr ---\n{proc.stderr or ''}")
        return path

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
        if not self._matches_request(target, req):
            decision["action"] = "superseded"
        elif self.runs_model_image(target):
            decision["action"] = "already_current"
        else:
            decision["action"] = "deploy"
        self.log(json.dumps(decision, sort_keys=True))
        if not self.execute:
            self.log("Dry run: nothing changed (pass --execute to act).")
            return {**decision, "executed": False}

        ident = {"package_id": target.package_id, "image_reference": target.image_reference}
        if decision["action"] in {"superseded", "already_current"}:
            self._update(request_id, decision["action"], **ident)
            return {**decision, "executed": True, "status": decision["action"]}

        self._update(request_id, "claimed", **ident)
        proc = self.run(
            self._deploy_cmd(dry_run=False),
            check=False,
            cwd=self.eudorus_root,
            capture_output=True,
            text=True,
        )
        log_path = self._write_deploy_log(request_id, proc)
        if not self._wait_healthy():
            raise RunnerError(
                f"Harness not healthy after deploy (rc={proc.returncode}); request "
                f"{request_id} stays claimed for the operator to inspect ({log_path})."
            )
        # The container behind base_url changed (or was restored): start a new MCP session.
        self.client.connect()
        if proc.returncode != 0:
            status = "failed"
        else:
            # The deploy re-reads the model; confirm it deployed what this request asked for.
            after = self.model_target()
            if not self._matches_request(after, req):
                status = "superseded"
            elif self.runs_model_image(after):
                status = "completed"
            else:
                status = "failed"
        self._update(request_id, status, deploy_rc=proc.returncode, **ident)
        return {
            **decision,
            "executed": True,
            "status": status,
            "deploy_rc": proc.returncode,
            "deploy_log": str(log_path),
        }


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
    return 2 if result.get("status") == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
