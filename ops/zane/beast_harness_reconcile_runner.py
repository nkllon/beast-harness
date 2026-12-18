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

Only one runner works on a host at a time: each run holds an exclusive lock on one fixed
host path, the deployment model's ``hostLockFile`` (on zane
``/Users/Shared/eudorus-beast-harness/host.lock``; ``--lock-file`` overrides), from stale-claim
recovery through the final status update. The eudorus deploy and rollback take the same lock;
the deploy this runner starts takes over the held lock (``--held-lock-fd``) and refuses
(``--expect-package-id``) if the model moved past the package decided on. A runner whose lock
is not the modeled one stops before deciding anything. A claim can therefore only go stale once
the runner and its deploy have both exited. A dry run takes the same lock and creates the lock
file and the private log directory, nothing else.

Without ``--execute`` it only prints what it would do and changes no request or container.
It never prints the operator bearer. Deploy output is never printed or stored: a private 0600
log keeps only its exit status, sizes and digests. The bearer never follows a redirect and is
sent over plain http only to a loopback or tailnet address. Standard library only, so it runs
with the host's python3. Exit status: 0 done or nothing to do, 1 runner error, 2 the deploy
failed.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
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
_RECEIPT_ID_RE = re.compile(r"^ops-[0-9a-f]{20}$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_PRINTABLE_RE = re.compile(r"[^ -~]")
DEFAULT_CLAIM_TIMEOUT_SECONDS = 1800.0
# One path for every account on the host, shared with the eudorus deploy and rollback, which
# take the same lock and refuse a held descriptor of any other file. On zane (macOS) this is the
# modeled bhzd:hostLockFile under the shared sticky /Users/Shared; Linux has /run/lock.
DEFAULT_LOCK_FILE = Path(
    "/Users/Shared/eudorus-beast-harness/host.lock"
    if sys.platform == "darwin"
    else "/run/lock/beast-harness-reconcile.lock"
)
# Exit code of the eudorus deploy when a precondition fails before anything changed (its
# DeployRefused; every other failure exits 1 or 2). Nothing to wait for or reconnect to.
DEPLOY_REFUSED_RC = 3
_BEARER_RE = re.compile(r"^[\x21-\x7e]{1,4096}$")


def _safe_text(value: Any, limit: int = 200) -> str:
    return _PRINTABLE_RE.sub("?", str(value))[:limit]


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
        except ValueError:
            raise RunnerError("Operator request could not be built (malformed header).") from None
        try:
            return _parse_mcp_body(body, resp_headers.get("content-type", "")), resp_headers
        except (ValueError, UnicodeDecodeError):
            raise RunnerError("Operator endpoint returned a malformed response.") from None

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        resp, headers = self._post(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params}
        )
        if method == "initialize":
            self._session = headers.get("mcp-session-id")
        if not isinstance(resp, dict):
            raise RunnerError(f"MCP {method} returned an unexpected response.")
        if resp.get("error") is not None:
            error = resp["error"]
            message = error.get("message", "error") if isinstance(error, dict) else "error"
            raise RunnerError(f"MCP {method} failed: {_safe_text(message)}")
        result = resp.get("result")
        if result is None:
            return {}
        if not isinstance(result, dict):
            raise RunnerError(f"MCP {method} returned an unexpected result.")
        return result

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
        content = result.get("content")
        texts = [
            c.get("text", "")
            for c in (content if isinstance(content, list) else [])
            if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str)
        ]
        if not texts:
            raise RunnerError(f"{tool} returned no text content.")
        try:
            payload = json.loads(texts[0])
        except ValueError:
            raise RunnerError(f"{tool} returned malformed JSON.") from None
        if not isinstance(payload, dict):
            raise RunnerError(f"{tool} returned an unexpected payload.")
        if payload.get("ok") is not True:
            raise RunnerError(
                f"{tool} failed: {_safe_text(payload.get('error_type'), 60)}: "
                f"{_safe_text(payload.get('message'))}"
            )
        return payload


@dataclass(frozen=True)
class ModelTarget:
    package_id: str
    source_commit: str
    image_reference: str
    container_name: str
    host_lock_file: str | None = None


def parse_deploy_dry_run(stdout: str) -> ModelTarget:
    try:
        data = json.loads(stdout)
    except ValueError:
        # Fixed text: the payload is never echoed into the runner's error or logs.
        raise RunnerError("Deploy dry-run did not return valid JSON.") from None
    if not isinstance(data, dict):
        raise RunnerError("Deploy dry-run returned an unexpected payload.")
    args = data.get("docker_run_args")
    receipt = data.get("receipt") or {}
    if not isinstance(args, list) or len(args) < 3 or "--name" not in args:
        raise RunnerError("Deploy dry-run returned no docker run arguments.")
    name_idx = args.index("--name") + 1
    image, container = args[-1], args[name_idx] if name_idx < len(args) else None
    package_id, commit = receipt.get("package_id"), receipt.get("source_commit") or ""
    if not (
        isinstance(image, str)
        and _IMAGE_REF_RE.fullmatch(image)
        and isinstance(container, str)
        and _CONTAINER_RE.fullmatch(container)
        and isinstance(package_id, str)
        and _IDENT_RE.fullmatch(package_id)
        and isinstance(commit, str)
    ):
        raise RunnerError("Deploy dry-run returned an invalid image, container or package id.")
    lock = data.get("host_lock_file")
    if lock is not None and not (
        isinstance(lock, str) and lock.startswith("/") and not _PRINTABLE_RE.search(lock)
    ):
        raise RunnerError("Deploy dry-run returned an invalid host lock path.")
    return ModelTarget(
        package_id=package_id,
        source_commit=commit,
        image_reference=image,
        container_name=container,
        host_lock_file=lock,
    )


Runner = Callable[..., subprocess.CompletedProcess]


def _replacement_list(payload: dict[str, Any]) -> list[Any]:
    items = payload.get("replacements")
    if not isinstance(items, list):
        raise RunnerError("harness_ops_replacements returned an unexpected payload.")
    return items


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
    claim_timeout: float = DEFAULT_CLAIM_TIMEOUT_SECONDS
    now: Callable[[], float] = time.time
    lock_file: Path = DEFAULT_LOCK_FILE
    _lock_fd: int | None = field(default=None, init=False, repr=False)

    def _deploy_cmd(self, *, dry_run: bool, package_id: str | None = None) -> list[str]:
        cmd = [str(self.eudorus_root / DEPLOY_SCRIPT), "--environment", self.environment]
        if dry_run:
            cmd.append("--dry-run")
            return cmd
        if package_id is None or self._lock_fd is None:
            raise RunnerError("A deploy needs the decided package id and the held host lock.")
        # The deploy refuses if the model moved past the package decided on here, and takes
        # over the host lock this run already holds instead of waiting on it.
        cmd += ["--expect-package-id", package_id, "--held-lock-fd", str(self._lock_fd)]
        return cmd

    def _require_modeled_lock(self, target: ModelTarget) -> None:
        if target.host_lock_file is None:
            if self.execute:
                raise RunnerError(
                    "The eudorus deploy reports no host_lock_file; it predates the modeled host "
                    "lock and would reject --held-lock-fd. Update the eudorus checkout."
                )
            return
        try:
            same = os.path.samefile(target.host_lock_file, self.lock_file)
        except OSError:
            same = False
        if not same:
            raise RunnerError(
                f"Runner lock {self.lock_file} is not the modeled host lock "
                f"{target.host_lock_file}; pass --lock-file {target.host_lock_file}."
            )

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

    def _running_container(self, target: ModelTarget) -> tuple[str | None, str | None]:
        """Immutable image id and the image reference a running container was created from, read
        in one inspect (None, None if it is not running)."""
        raw = self._inspect(
            [
                "docker",
                "container",
                "inspect",
                "--format",
                "{{json .State.Running}} {{json .Image}} {{json .Config.Image}}",
                target.container_name,
            ]
        )
        parts = raw.split(" ") if raw else []
        if len(parts) != 3:
            return None, None
        try:
            running, image_id, reference = (json.loads(part) for part in parts)
        except ValueError:
            return None, None
        if running is not True:
            # A stopped container never counts as running the build. (One caught between
            # restarts while crash-looping is caught by the post-deploy health check.)
            return None, None
        return (
            image_id if isinstance(image_id, str) and image_id else None,
            reference if isinstance(reference, str) and reference else None,
        )

    def _image_facts(self, ref: str) -> tuple[str | None, str | None]:
        """Immutable id and baked build revision of one image, read in a single inspect so
        the two always describe the same image even if a tag moves meanwhile."""
        raw = self._inspect(
            ["docker", "image", "inspect", "--format", "{{json .Id}} {{json .Config.Env}}", ref]
        )
        if not raw or " " not in raw:
            return None, None
        id_part, env_part = raw.split(" ", 1)
        try:
            image_id = json.loads(id_part)
            env = json.loads(env_part)
        except ValueError:
            return None, None
        if not isinstance(image_id, str) or not image_id:
            return None, None
        revision = None
        for item in env if isinstance(env, list) else []:
            if isinstance(item, str) and item.startswith("BEAST_HARNESS_IMAGE_REVISION="):
                value = item.split("=", 1)[1].strip().lower()
                revision = value if _SHA_RE.fullmatch(value) else None
        return image_id, revision

    def _requested_build_id(self, target: ModelTarget, req: dict[str, Any]) -> str | None:
        """Immutable id of the local image behind the modeled tag, only if that image carries
        the requested revision. A stale local tag can then neither count as current nor be
        (re)deployed as the new build."""
        image_id, revision = self._image_facts(target.image_reference)
        if image_id and revision == req.get("expected_image_revision"):
            return image_id
        return None

    def _runs_exactly(self, target: ModelTarget, req: dict[str, Any], build_id: str) -> bool:
        """The container runs exactly the verified build: its own immutable image id equals
        build_id, it was created from the requested image reference (so a reference-only
        change is still deployed, even onto the same image bytes), and the revision is read
        from that id directly, with no tag lookup in between."""
        running_id, running_ref = self._running_container(target)
        if not running_id or running_id != build_id:
            return False
        if running_ref != req.get("expected_image_reference"):
            return False
        _, revision = self._image_facts(running_id)
        return revision == req.get("expected_image_revision")

    @staticmethod
    def _matches_request(target: ModelTarget, req: dict[str, Any]) -> bool:
        if target.package_id != req.get("package_id"):
            return False
        if target.image_reference != req.get("expected_image_reference"):
            return False
        req_commit = req.get("source_commit") or ""
        return not (target.source_commit and req_commit and target.source_commit != req_commit)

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
        """A structured summary only: exit status, sizes and digests of the deploy output.
        The output itself is never stored or printed; rerun the deploy by hand to read it."""
        import hashlib

        if not _RECEIPT_ID_RE.fullmatch(request_id):
            raise RunnerError("Refusing to log for an invalid request id.")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.log_dir, 0o700)
        path = self.log_dir / f"{request_id}.deploy.json"
        summary = {"request_id": request_id, "deploy_rc": proc.returncode}
        for stream in ("stdout", "stderr"):
            data = (getattr(proc, stream) or "").encode("utf-8", "replace")
            summary[f"{stream}_bytes"] = len(data)
            summary[f"{stream}_sha256"] = hashlib.sha256(data).hexdigest()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, sort_keys=True)
        return path

    def _fail_stale_claims(self) -> list[str]:
        """A claimed request older than claim_timeout (runner crash, health timeout) blocks
        every new request; fail it so the operator can request again."""
        claimed = self.client.call("harness_ops_replacements", {"status": "claimed"})
        failed: list[str] = []
        for req in _replacement_list(claimed):
            if not isinstance(req, dict):
                continue
            request_id = req.get("receipt_id")
            if not isinstance(request_id, str) or not _RECEIPT_ID_RE.fullmatch(request_id):
                continue
            updated = req.get("updated_at")
            try:
                from datetime import datetime

                age = self.now() - datetime.fromisoformat(str(updated)).timestamp()
            except (TypeError, ValueError):
                age = self.claim_timeout + 1
            if age > self.claim_timeout:
                if self.execute:
                    self._update(request_id, "failed", reason="stale_claim")
                failed.append(request_id)
        return failed

    @contextlib.contextmanager
    def _host_lock(self):
        """Exclusive, non-blocking host lock held for a whole run, at one fixed path for every
        account on the host. The deploy child inherits the lock descriptor, so the lock is held
        until both the runner and any deploy it started have exited: a claim can only go stale
        once nothing is working on it. A lock file owned by another account cannot be opened,
        which fails closed rather than running a second, unsynchronised runner."""
        try:
            # The shared lock directory (on zane under the sticky /Users/Shared) is created
            # once, readable by every account; the lock file itself is private.
            if not self.lock_file.parent.is_dir():
                self.lock_file.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(self.lock_file.parent, 0o755)  # not left to the umask
            fd = os.open(self.lock_file, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise RunnerError(
                f"Cannot open the runner lock {self.lock_file} ({exc.strerror}); run every "
                "reconcile runner on this host as the same account, or pass --lock-file."
            ) from None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RunnerError(
                    "Another reconcile runner, or a deploy it started, is active on this host."
                ) from None
            self._lock_fd = fd
            yield
        finally:
            self._lock_fd = None
            os.close(fd)

    def run_once(self) -> dict[str, Any]:
        with self._host_lock():
            return self._run_locked()

    def _run_locked(self) -> dict[str, Any]:
        if self.execute:
            # Nothing is written, not even a stale-claim failure, under a lock that is not the
            # modeled one.
            self._require_modeled_lock(self.model_target())
        stale = self._fail_stale_claims()
        if stale:
            self.log(json.dumps({"stale_claims": stale, "failed": self.execute}, sort_keys=True))
        pending = self.client.call("harness_ops_replacements", {"status": "pending"})
        requests = [
            r
            for r in _replacement_list(pending)
            if isinstance(r, dict)
            and isinstance(r.get("receipt_id"), str)
            and _RECEIPT_ID_RE.fullmatch(r["receipt_id"])
        ]
        if not requests:
            self.log("No pending replacement requests.")
            return {"action": "none", "stale_claims": stale}
        req = requests[0]
        request_id = req["receipt_id"]
        target = self.model_target()
        self._require_modeled_lock(target)
        decision: dict[str, Any] = {
            "request_id": request_id,
            "model_package_id": target.package_id,
            "model_image_reference": target.image_reference,
        }
        build_id = self._requested_build_id(target, req)
        if not self._matches_request(target, req):
            decision["action"] = "superseded"
        elif build_id is None:
            decision["action"] = "image_revision_unavailable"
        elif self._runs_exactly(target, req, build_id):
            decision["action"] = "already_current"
        else:
            decision["action"] = "deploy"
        self.log(json.dumps(decision, sort_keys=True))
        if not self.execute:
            self.log("Dry run: nothing changed (pass --execute to act).")
            return {**decision, "executed": False}

        if decision["action"] == "superseded":
            self._update(request_id, "superseded", reason="model_moved")
            return {**decision, "executed": True, "status": "superseded"}
        if decision["action"] == "already_current":
            self._update(request_id, "already_current")
            return {**decision, "executed": True, "status": "already_current"}
        if decision["action"] == "image_revision_unavailable":
            # Build or pull the requested revision on this host first; deploying the stale
            # local tag would change nothing.
            self._update(request_id, "claimed")
            self._update(request_id, "failed", reason="image_revision_unavailable")
            return {**decision, "executed": True, "status": "failed"}

        self._update(request_id, "claimed")
        # Last look right before the mutation, to keep the window to the deploy minimal.
        final_target = self.model_target()
        if not self._matches_request(final_target, req):
            self._update(request_id, "superseded", reason="model_moved")
            return {**decision, "executed": True, "status": "superseded"}
        final_build_id = self._requested_build_id(final_target, req)
        if final_build_id is None:
            # The local tag moved since the first inspection.
            self._update(request_id, "failed", reason="image_revision_unavailable")
            return {**decision, "executed": True, "status": "failed"}
        proc = self.run(
            self._deploy_cmd(dry_run=False, package_id=final_target.package_id),
            check=False,
            cwd=self.eudorus_root,
            capture_output=True,
            text=True,
            # The deploy keeps the host lock for as long as it runs, even if this runner dies.
            pass_fds=(self._lock_fd,) if self._lock_fd is not None else (),
        )
        log_path = self._write_deploy_log(request_id, proc)
        if proc.returncode == DEPLOY_REFUSED_RC:
            # A precondition failed before the deploy changed anything: no health wait.
            moved = not self._matches_request(self.model_target(), req)
            status, reason = (
                ("superseded", "model_moved") if moved else ("failed", "deploy_refused")
            )
            self._update(request_id, status, reason=reason, deploy_rc=proc.returncode)
            return {
                **decision,
                "executed": True,
                "status": status,
                "deploy_rc": proc.returncode,
                "deploy_log": str(log_path),
            }
        if not self._wait_healthy():
            raise RunnerError(
                f"Harness not healthy after deploy (rc={proc.returncode}); request "
                f"{request_id} stays claimed until the stale-claim timeout ({log_path})."
            )
        # The container behind base_url changed (or was restored): start a new MCP session.
        self.client.connect()
        reason: str | None
        if proc.returncode != 0:
            status, reason = "failed", "deploy_failed"
        else:
            # The deploy re-reads the model; confirm it deployed what this request asked for.
            after = self.model_target()
            if not self._matches_request(after, req):
                status, reason = "superseded", "model_moved"
            elif self._runs_exactly(after, req, final_build_id):
                # Exactly the image verified just before the deploy, not merely another
                # image that carries the same revision.
                status, reason = "completed", None
            else:
                status, reason = "failed", "post_deploy_mismatch"
        update: dict[str, Any] = {"deploy_rc": proc.returncode}
        if reason:
            update["reason"] = reason
        self._update(request_id, status, **update)
        return {
            **decision,
            "executed": True,
            "status": status,
            "deploy_rc": proc.returncode,
            "deploy_log": str(log_path),
        }


def _read_token(args: argparse.Namespace) -> str:
    try:
        if args.operator_token_file:
            token = Path(args.operator_token_file).read_text(encoding="utf-8").strip()
        else:
            token = sys.stdin.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise RunnerError(f"Cannot read the operator bearer ({type(exc).__name__}).") from None
    if not token:
        raise RunnerError("Operator bearer is empty.")
    # Checked before it goes into a header: http.client would otherwise put a malformed
    # value (say a second line in the token file) verbatim into an exception message.
    if not _BEARER_RE.fullmatch(token):
        raise RunnerError("Operator bearer is malformed (expected one line of visible ASCII).")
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
    parser.add_argument(
        "--claim-timeout-seconds", type=float, default=DEFAULT_CLAIM_TIMEOUT_SECONDS
    )
    parser.add_argument("--lock-file", type=Path, default=DEFAULT_LOCK_FILE)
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
            claim_timeout=args.claim_timeout_seconds,
            lock_file=args.lock_file,
        )
        result = runner.run_once()
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result.get("status") == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
