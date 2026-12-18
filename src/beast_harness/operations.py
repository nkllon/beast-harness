"""Operator reconcile: compare the running harness with its active ModelOps deployment model.

The harness reads the model; the model never depends on the harness. The model is read only
through the ModelOps public HTTP API (``POST /v1/modelops/semantic-package``) with a short-lived
HMAC-SHA256 service token in the ModelOps ``v1.`` format. Nothing here imports eudorus.

What a reconcile can do:

* report drift between the active ``bhzd:plan`` contract and what this process observes;
* apply in place what the process owns (1Password secret references and the enabled-driver
  allowlist), without a restart;
* record a container replacement request when the image differs. The container never touches
  Docker: a host-side runner (``ops/zane/beast_harness_reconcile_runner.py``) picks the request
  up and runs the existing eudorus deploy path, which takes its authority from the active model,
  never from the request.

Every call leaves a receipt in an append-only ledger under the harness state directory. Receipts
and reports carry names, ids, digests and match/drift states only: never a secret value and
never a secret reference.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from beast_harness.secrets import ChainedSecretProvider
from beast_harness.types import HarnessError, ensure_directory

TARGET_GRAPH_ID = "urn:eudorus:beast-harness-zane-deployment"
BHZD = "urn:eudorus:beast-harness-zane-deployment:"
PLAN_NODE = f"{BHZD}plan"
SEMANTIC_PACKAGE_PATH = "/v1/modelops/semantic-package"

SIGNING_KEY_SECRET_NAME = "MODELOPS_SIGNING_KEY"
OP_REF_ENV_PREFIX = "BEAST_HARNESS_OP_REF_"
_ENV_VAR_RE = re.compile(r"^BEAST_HARNESS_OP_REF_[A-Z0-9_]+$")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_RECEIPT_ID_RE = re.compile(r"^ops-[0-9a-f]{20}$")
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_RECENT_TAIL_BYTES = 512 * 1024
_DENIED_RECEIPT_WINDOW_SECONDS = 60.0

# Container-level contract fields the process cannot observe from inside the container.
# The deploy path applies them and its verifier checks them on the host.
HOST_OBSERVED_FIELDS: tuple[str, ...] = (
    "containerName",
    "hostName",
    "bindAddress",
    "hostPort",
    "containerPort",
    "stateVolume",
    "stateMountPath",
    "secretsVolume",
    "secretsMountPath",
    "runAsUid",
    "runAsGid",
    "readOnlyRootFilesystem",
    "noNewPrivileges",
    "seccompProfile",
    "cpuLimit",
    "containerMemoryMiB",
    "pidsLimit",
    "restartPolicy",
    "logDriver",
    "logMaxSize",
    "logMaxFile",
    "backgroundFacetDriver",
)

RECONCILE_MODES = ("report", "apply")
REPLACEMENT_TERMINAL_STATES = frozenset({"completed", "failed", "superseded", "already_current"})
REPLACEMENT_STATES = frozenset({"pending", "claimed", *REPLACEMENT_TERMINAL_STATES})
_REPLACEMENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"claimed", "superseded", "already_current"}),
    "claimed": frozenset({"completed", "failed", "superseded", "already_current"}),
}


class OperationsError(HarnessError):
    """Raised when an operator reconcile cannot read or trust the deployment model."""


class OperationsNotConfiguredError(OperationsError):
    """Raised when the ModelOps reader is not configured for this harness."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint_modelops_service_token(
    *,
    key_id: str,
    signing_key: bytes,
    subject: str,
    runtime: str,
    session_id: str,
    audience: str,
    ttl_seconds: int = 60,
    now: int | None = None,
    token_id: str | None = None,
) -> str:
    """Mint a ModelOps ``v1.`` HMAC-SHA256 service token (same wire format as ModelOps)."""
    if len(signing_key) < 32:
        raise OperationsError("ModelOps signing key must be at least 32 bytes.")
    fields = (key_id, subject, runtime, session_id, audience)
    if not all(f.strip() for f in fields):
        raise OperationsError("ModelOps key id, subject, runtime, session and audience required.")
    if not _SESSION_ID_RE.match(session_id.strip()):
        raise OperationsError("ModelOps session id must match [A-Za-z0-9._:/-]{1,128}.")
    if ttl_seconds <= 0:
        raise OperationsError("ModelOps token TTL must be positive.")
    issued = int(time.time()) if now is None else int(now)
    payload = {
        "aud": audience.strip(),
        "exp": issued + ttl_seconds,
        "iat": issued,
        "jti": (token_id or str(uuid.uuid4())).strip(),
        "kid": key_id.strip(),
        "runtime": runtime.strip(),
        "session_id": session_id.strip(),
        "sub": subject.strip(),
    }
    payload_b64 = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(signing_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"v1.{payload_b64}.{_b64url(sig)}"


def _is_loopback(hostname: str | None) -> bool:
    if not hostname:
        return False
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class ModelOpsReaderConfig:
    base_url: str
    key_id: str
    audience: str
    runtime: str
    subject: str
    environment: str = "production"
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        parsed = urlparse(self.base_url)
        loopback_http = parsed.scheme == "http" and _is_loopback(parsed.hostname)
        if not ((parsed.scheme == "https" and parsed.netloc) or loopback_http):
            raise OperationsError("BEAST_HARNESS_MODELOPS_URL must be an https:// URL.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise OperationsError("BEAST_HARNESS_MODELOPS_URL must not carry credentials.")
        if self.environment not in {"production", "development"}:
            raise OperationsError("BEAST_HARNESS_MODELOPS_ENVIRONMENT is unsupported.")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ModelOpsReaderConfig | None:
        source = os.environ if env is None else env
        base_url = source.get("BEAST_HARNESS_MODELOPS_URL", "").strip().rstrip("/")
        key_id = source.get("BEAST_HARNESS_MODELOPS_KEY_ID", "").strip()
        audience = source.get("BEAST_HARNESS_MODELOPS_AUDIENCE", "").strip()
        if not (base_url and key_id and audience):
            return None
        return cls(
            base_url=base_url,
            key_id=key_id,
            audience=audience,
            runtime=source.get("BEAST_HARNESS_MODELOPS_RUNTIME", "").strip() or "beast-harness-mcp",
            subject=source.get("BEAST_HARNESS_MODELOPS_SUBJECT", "").strip()
            or "beast-harness-reconcile",
            environment=source.get("BEAST_HARNESS_MODELOPS_ENVIRONMENT", "").strip()
            or "production",
        )


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise OperationsError(f"Refusing HTTP {code} redirect from ModelOps.")


@dataclass(frozen=True)
class ActivePackage:
    package: dict[str, Any]
    statements: list[dict[str, Any]]
    namespace_bindings: list[dict[str, Any]]


class ModelOpsDeploymentReader:
    """Read the active deployment package through the ModelOps public HTTP API only."""

    def __init__(
        self,
        config: ModelOpsReaderConfig,
        *,
        signing_key: Callable[[], bytes],
        post_json: Callable[[str, bytes, Mapping[str, str], float], bytes] | None = None,
    ) -> None:
        self._config = config
        self._signing_key = signing_key
        self._post_json = post_json or self._urllib_post

    @staticmethod
    def _urllib_post(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> bytes:
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        req = Request(url, data=body, method="POST", headers=dict(headers))
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            raise OperationsError(f"ModelOps returned HTTP {exc.code}.") from None
        except (URLError, OSError) as exc:
            raise OperationsError(f"ModelOps unreachable ({type(exc).__name__}).") from None
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise OperationsError("ModelOps response exceeds the size bound.")
        return raw

    def fetch_active_package(self, *, session_id: str) -> ActivePackage:
        cfg = self._config
        token = mint_modelops_service_token(
            key_id=cfg.key_id,
            signing_key=self._signing_key(),
            subject=cfg.subject,
            runtime=cfg.runtime,
            session_id=session_id,
            audience=cfg.audience,
        )
        body = json.dumps(
            {"environment": cfg.environment, "target_graph_id": TARGET_GRAPH_ID},
            sort_keys=True,
        ).encode("utf-8")
        raw = self._post_json(
            f"{cfg.base_url}{SEMANTIC_PACKAGE_PATH}",
            body,
            {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json; charset=utf-8",
            },
            cfg.timeout_seconds,
        )
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise OperationsError("ModelOps returned a non-JSON semantic package.") from None
        if not isinstance(decoded, list) or len(decoded) != 3:
            raise OperationsError("ModelOps semantic package must be [package, statements, ns].")
        package, statements, bindings = decoded
        if not isinstance(package, dict) or not isinstance(statements, list):
            raise OperationsError("ModelOps semantic package has an unexpected shape.")
        if str(package.get("status", "")).upper() != "ACTIVE":
            raise OperationsError("Deployment package is not ACTIVE in ModelOps.")
        if str(package.get("target_graph_id", TARGET_GRAPH_ID)) != TARGET_GRAPH_ID:
            raise OperationsError("ModelOps returned a package for a different target graph.")
        if not str(package.get("package_id", "")).strip():
            raise OperationsError("ModelOps semantic package carries no package_id.")
        return ActivePackage(
            package=package,
            statements=[s for s in statements if isinstance(s, dict)],
            namespace_bindings=[b for b in bindings if isinstance(b, dict)]
            if isinstance(bindings, list)
            else [],
        )


@dataclass(frozen=True)
class DeploymentContract:
    package_id: str
    source_commit: str
    manifest_digest: str
    image_reference: str
    image_revision: str
    vault_name: str
    secret_bindings: tuple[tuple[str, str], ...]
    enabled_drivers: tuple[str, ...]
    host_fields: tuple[tuple[str, str], ...] = field(default_factory=tuple)


def _index_statements(
    statements: Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, set[tuple[str, str]]]]:
    """subject -> predicate -> {(object_kind, object)}."""
    index: dict[str, dict[str, set[tuple[str, str]]]] = {}
    for st in statements:
        if not st.get("statement_id"):
            continue
        subject = str(st.get("subject") or "")
        predicate = str(st.get("predicate") or "")
        if not subject or not predicate:
            continue
        kind = str(st.get("object_kind") or "LITERAL").upper()
        index.setdefault(subject, {}).setdefault(predicate, set()).add(
            (kind, str(st.get("object") or "").strip())
        )
    return index


def _values(
    index: Mapping[str, Mapping[str, set[tuple[str, str]]]],
    subject: str,
    local: str,
    *,
    kind: str = "LITERAL",
) -> list[str]:
    found = index.get(subject, {}).get(f"{BHZD}{local}", set())
    out: list[str] = []
    for obj_kind, value in found:
        if obj_kind != kind:
            raise OperationsError(f"bhzd:{local} on {subject} must be a {kind.lower()} value.")
        if value:
            out.append(value)
    return sorted(set(out))


def _one(index: Mapping[str, Mapping[str, set[tuple[str, str]]]], subject: str, local: str) -> str:
    vals = _values(index, subject, local)
    if len(vals) != 1:
        raise OperationsError(
            f"Active deployment contract must declare exactly one bhzd:{local} (found {len(vals)})."
        )
    return vals[0]


def extract_deployment_contract(active: ActivePackage) -> DeploymentContract:
    """Build the typed contract from the active package, failing closed like the deploy path."""
    index = _index_statements(active.statements)
    if PLAN_NODE not in index:
        raise OperationsError("Active deployment package declares no bhzd:plan.")
    plan_vault = _one(index, PLAN_NODE, "vaultName")

    bindings: list[tuple[str, str]] = []
    seen: set[str] = set()
    for node in _values(index, PLAN_NODE, "hasSecretBinding", kind="IRI"):
        env_var = _one(index, node, "envVarName")
        if not _ENV_VAR_RE.match(env_var):
            raise OperationsError(f"Invalid secret envVarName {env_var!r} in deployment model.")
        if env_var in seen:
            raise OperationsError(f"Duplicate secret envVarName {env_var!r} in deployment model.")
        seen.add(env_var)
        vault = _one(index, node, "vaultName") if _values(index, node, "vaultName") else plan_vault
        ref = _one(index, node, "secretReference")
        parts = ref.removeprefix("op://").split("/") if ref.startswith("op://") else []
        if (
            not ref.startswith(f"op://{vault}/")
            or len(parts) < 3
            or any(not p.strip() for p in parts)
        ):
            # Name the binding only: a malformed reference is not echoed.
            raise OperationsError(f"Forbidden or invalid 1Password reference for {env_var}.")
        bindings.append((env_var, ref))
    if not bindings:
        raise OperationsError("Active deployment contract declares no secret bindings.")

    enabled = tuple(_values(index, PLAN_NODE, "enabledDriver"))
    if not enabled:
        raise OperationsError("Active deployment contract declares no enabled drivers.")

    image_reference = _one(index, PLAN_NODE, "imageReference")
    image_revision = _one(index, PLAN_NODE, "imageRevision").lower()
    if not _SHA_RE.match(image_revision):
        raise OperationsError("bhzd:imageRevision must be a full 40-hex commit SHA.")

    host_fields: list[tuple[str, str]] = []
    for local in HOST_OBSERVED_FIELDS:
        vals = _values(index, PLAN_NODE, local)
        if vals:
            host_fields.append((local, ",".join(vals)))

    pkg = active.package
    return DeploymentContract(
        package_id=str(pkg.get("package_id", "")).strip(),
        source_commit=str(pkg.get("source_commit", "")).strip(),
        manifest_digest=str(pkg.get("manifest_digest", "")).strip(),
        image_reference=image_reference,
        image_revision=image_revision,
        vault_name=plan_vault,
        secret_bindings=tuple(sorted(bindings)),
        enabled_drivers=enabled,
        host_fields=tuple(host_fields),
    )


@dataclass(frozen=True)
class RuntimeObservation:
    image_revision: str | None
    image_reference: str | None
    local_driver_ids: tuple[str, ...]
    enabled_driver_allowlist: tuple[str, ...] | None


def observe_runtime(substrate: Any, env: Mapping[str, str] | None = None) -> RuntimeObservation:
    source = os.environ if env is None else env
    revision = source.get("BEAST_HARNESS_IMAGE_REVISION", "").strip().lower() or None
    reference = source.get("BEAST_HARNESS_IMAGE_REFERENCE", "").strip() or None
    allow = substrate.enabled_driver_allowlist
    return RuntimeObservation(
        image_revision=revision if revision and _SHA_RE.match(revision) else None,
        image_reference=reference,
        local_driver_ids=tuple(substrate.local_driver_ids()),
        enabled_driver_allowlist=tuple(sorted(allow)) if allow is not None else None,
    )


def _secret_name(env_var: str) -> str:
    return env_var[len(OP_REF_ENV_PREFIX) :]


def compute_drift(
    contract: DeploymentContract,
    runtime: RuntimeObservation,
    secrets: ChainedSecretProvider | None,
) -> list[dict[str, Any]]:
    """Field-by-field comparison. ``category`` says how a drift is reconciled."""
    items: list[dict[str, Any]] = []

    if runtime.image_revision is None:
        image_status = "unverifiable"
        detail = "image carries no BEAST_HARNESS_IMAGE_REVISION; the host runner inspects it"
    elif runtime.image_revision == contract.image_revision:
        image_status, detail = "match", "running image revision equals the model"
    else:
        image_status, detail = "drift", "running image revision differs from the model"
    items.append(
        {
            "field": "imageRevision",
            "category": "replace",
            "status": image_status,
            "model": contract.image_revision,
            "running": runtime.image_revision,
            "detail": detail,
        }
    )
    if runtime.image_reference is not None:
        items.append(
            {
                "field": "imageReference",
                "category": "replace",
                "status": (
                    "match" if runtime.image_reference == contract.image_reference else "drift"
                ),
                "model": contract.image_reference,
                "running": runtime.image_reference,
            }
        )
    else:
        items.append(
            {
                "field": "imageReference",
                "category": "replace",
                "status": "unverifiable",
                "model": contract.image_reference,
                "running": None,
            }
        )

    op = secrets.onepassword_provider() if secrets is not None else None
    live_names = op.reference_names() if op is not None else frozenset()
    modeled_names: set[str] = set()
    for env_var, ref in contract.secret_bindings:
        name = _secret_name(env_var)
        modeled_names.add(name)
        if op is None:
            status = "unverifiable"
        elif name not in live_names:
            status = "missing"
        elif op.reference_matches(name, ref):
            status = "match"
        else:
            status = "drift"
        # Names only: references and values are never reported.
        items.append(
            {"field": f"secretBinding:{env_var}", "category": "in_place", "status": status}
        )
    for name in sorted(live_names - modeled_names):
        items.append(
            {
                "field": f"secretBinding:{OP_REF_ENV_PREFIX}{name}",
                "category": "in_place",
                "status": "unmodeled",
                "detail": "kept: a reconcile never removes a reference the model does not declare",
            }
        )

    modeled_drivers = set(contract.enabled_drivers)
    loaded = set(runtime.local_driver_ids)
    for drv in sorted(modeled_drivers - loaded):
        items.append(
            {
                "field": f"enabledDriver:{drv}",
                "category": "replace",
                "status": "missing",
                "detail": "modeled driver is not in this image",
            }
        )
    current_allow = (
        set(runtime.enabled_driver_allowlist)
        if runtime.enabled_driver_allowlist is not None
        else loaded
    )
    target_allow = modeled_drivers & loaded
    items.append(
        {
            "field": "enabledDriverAllowlist",
            "category": "in_place",
            "status": "match" if current_allow == target_allow else "drift",
            "model": sorted(target_allow),
            "running": sorted(current_allow),
        }
    )

    for local, value in contract.host_fields:
        items.append(
            {
                "field": local,
                "category": "host_observed_only",
                "status": "host_observed_only",
                "model": value,
            }
        )
    return items


def drift_digest(items: Sequence[Mapping[str, Any]]) -> str:
    canonical = json.dumps(list(items), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def apply_in_place(
    contract: DeploymentContract,
    substrate: Any,
    secrets: ChainedSecretProvider | None,
) -> list[dict[str, Any]]:
    """Apply the in-place part of the contract. Returns what changed (names only)."""
    actions: list[dict[str, Any]] = []
    op = secrets.onepassword_provider() if secrets is not None else None
    if op is None:
        actions.append({"action": "secret_references", "outcome": "not_applicable"})
    else:
        changed = op.update_references(
            {_secret_name(env_var): ref for env_var, ref in contract.secret_bindings}
        )
        actions.append(
            {
                "action": "secret_references",
                "outcome": "rebound" if changed else "unchanged",
                "names": changed,
            }
        )
    target = sorted(set(contract.enabled_drivers) & set(substrate.local_driver_ids()))
    before = substrate.enabled_driver_allowlist
    if not target:
        actions.append(
            {"action": "enabled_driver_allowlist", "outcome": "refused_empty", "model": []}
        )
    else:
        substrate.set_enabled_driver_allowlist(target)
        actions.append(
            {
                "action": "enabled_driver_allowlist",
                "outcome": "unchanged" if before == frozenset(target) else "applied",
                "allowlist": target,
            }
        )
    return actions


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def new_receipt_id() -> str:
    return f"ops-{uuid.uuid4().hex[:20]}"


class OpsReceiptLedger:
    """Append-only JSONL receipts plus the replacement-request state machine (0600 files)."""

    def __init__(self, root: Path) -> None:
        self._root = ensure_directory(Path(root))
        os.chmod(self._root, 0o700)
        self._receipts = self._root / "receipts.jsonl"
        self._requests = ensure_directory(self._root / "replacement-requests")
        self._lock = threading.Lock()

    @property
    def root(self) -> Path:
        return self._root

    def append(self, receipt: Mapping[str, Any]) -> dict[str, Any]:
        body = {"created_at": _now_iso(), **receipt}
        if not _RECEIPT_ID_RE.match(str(body.get("receipt_id", ""))):
            raise OperationsError("Operations receipt requires a valid receipt_id.")
        line = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str) + "\n"
        with self._lock:
            fd = os.open(self._receipts, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        return body

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        if not self._receipts.exists():
            return []
        with self._lock, self._receipts.open("rb") as fh:
            # Receipts are small; the tail holds far more than 200 of them.
            size = fh.seek(0, os.SEEK_END)
            start = max(0, size - _RECENT_TAIL_BYTES)
            fh.seek(start)
            tail = fh.read()
        lines = tail.decode("utf-8", errors="replace").splitlines()
        if start > 0 and lines:
            lines = lines[1:]  # first line may be cut
        out: list[dict[str, Any]] = []
        for raw in reversed(lines):
            try:
                out.append(json.loads(raw))
            except ValueError:
                continue
            if len(out) >= limit:
                break
        return out

    def outcome_counts(self) -> dict[tuple[str, str], int]:
        counts: dict[tuple[str, str], int] = {}
        for rec in self.recent(200):
            key = (str(rec.get("tool", "unknown")), str(rec.get("outcome", "unknown")))
            counts[key] = counts.get(key, 0) + 1
        return counts

    def _request_path(self, receipt_id: str) -> Path:
        if not _RECEIPT_ID_RE.match(receipt_id):
            raise OperationsError("Unknown replacement request id.")
        return self._requests / f"{receipt_id}.json"

    def _write_request(self, record: Mapping[str, Any]) -> None:
        path = self._request_path(str(record["receipt_id"]))
        tmp = path.with_suffix(f".tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True, default=str).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    def create_replacement(self, record: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            open_requests = [
                r for r in self._load_requests() if r.get("status") in {"pending", "claimed"}
            ]
            if open_requests:
                raise OperationsError(
                    "A replacement request is already open: "
                    f"{open_requests[0]['receipt_id']} ({open_requests[0]['status']})."
                )
            body = {**record, "status": "pending", "updated_at": _now_iso(), "history": []}
            self._write_request(body)
        return body

    def _load_requests(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for path in sorted(self._requests.glob("ops-*.json")):
            try:
                out.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return out

    def replacements(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            records = self._load_requests()
        if status is not None:
            records = [r for r in records if r.get("status") == status]
        return sorted(records, key=lambda r: str(r.get("created_at", "")))

    def transition_replacement(
        self, receipt_id: str, new_status: str, *, note: str = ""
    ) -> dict[str, Any]:
        if new_status not in REPLACEMENT_STATES:
            raise OperationsError(f"Unknown replacement status {new_status!r}.")
        with self._lock:
            path = self._request_path(receipt_id)
            if not path.exists():
                raise OperationsError("Unknown replacement request id.")
            record = json.loads(path.read_text(encoding="utf-8"))
            current = str(record.get("status"))
            if new_status not in _REPLACEMENT_TRANSITIONS.get(current, frozenset()):
                raise OperationsError(
                    f"Replacement {receipt_id} cannot move from {current} to {new_status}."
                )
            history = list(record.get("history") or [])
            history.append({"from": current, "to": new_status, "at": _now_iso(), "note": note})
            record.update(status=new_status, updated_at=_now_iso(), history=history)
            self._write_request(record)
        return record


_CLEAN_NOTE_RE = re.compile(r"[^A-Za-z0-9 ._:/=,()+#@-]")


def clean_note(note: str) -> str:
    """Bound and restrict free-text notes stored on receipts (no secrets expected or allowed)."""
    return _CLEAN_NOTE_RE.sub("?", (note or "").strip())[:500]


class ReconcileService:
    """Operator reconcile of the running harness against its active deployment model."""

    def __init__(
        self,
        *,
        substrate: Any,
        ledger: OpsReceiptLedger,
        reader: ModelOpsDeploymentReader | None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._substrate = substrate
        self.ledger = ledger
        self._reader = reader
        self._env = env
        self._lock = threading.Lock()
        self._denied_lock = threading.Lock()
        self._denied_window: dict[tuple[str | None, str], tuple[float, int]] = {}

    @classmethod
    def from_substrate(
        cls, substrate: Any, *, env: Mapping[str, str] | None = None
    ) -> ReconcileService:
        source = os.environ if env is None else env
        root_raw = source.get("BEAST_HARNESS_OPS_DIR", "").strip()
        state_root = getattr(substrate, "state_root", None)
        if root_raw:
            root = Path(root_raw)
        elif state_root is not None:
            root = Path(state_root) / "ops"
        else:
            root = Path.home() / ".beast-harness" / "ops"
        ledger = OpsReceiptLedger(root)
        config = ModelOpsReaderConfig.from_env(source)
        reader: ModelOpsDeploymentReader | None = None
        secrets: ChainedSecretProvider | None = getattr(substrate, "secrets", None)
        if config is not None and secrets is not None:

            def _signing_key() -> bytes:
                raw = secrets.get_secret(SIGNING_KEY_SECRET_NAME)
                if not raw:
                    raise OperationsNotConfiguredError(
                        "ModelOps signing key is not resolvable "
                        f"({OP_REF_ENV_PREFIX}{SIGNING_KEY_SECRET_NAME})."
                    )
                return raw.encode("utf-8")

            reader = ModelOpsDeploymentReader(config, signing_key=_signing_key)
        return cls(substrate=substrate, ledger=ledger, reader=reader, env=source)

    def _base_receipt(self, tool: str, receipt_id: str, peer: str | None) -> dict[str, Any]:
        return {"receipt_id": receipt_id, "tool": tool, "caller": "operator", "peer": peer}

    def reconcile(
        self,
        *,
        mode: str = "report",
        request_replacement: bool = False,
        note: str = "",
        peer: str | None = None,
    ) -> dict[str, Any]:
        receipt_id = new_receipt_id()
        receipt = self._base_receipt("harness_reconcile", receipt_id, peer)
        receipt.update(mode=mode, request_replacement=bool(request_replacement))
        if note:
            receipt["note"] = clean_note(note)
        try:
            if mode not in RECONCILE_MODES:
                raise OperationsError(f"mode must be one of {list(RECONCILE_MODES)}.")
            if self._reader is None:
                raise OperationsNotConfiguredError(
                    "ModelOps reader not configured (BEAST_HARNESS_MODELOPS_URL, "
                    "BEAST_HARNESS_MODELOPS_KEY_ID, BEAST_HARNESS_MODELOPS_AUDIENCE and "
                    f"{OP_REF_ENV_PREFIX}{SIGNING_KEY_SECRET_NAME})."
                )
            with self._lock:
                active = self._reader.fetch_active_package(session_id=f"bh-ops-{receipt_id}")
                contract = extract_deployment_contract(active)
                secrets = getattr(self._substrate, "secrets", None)
                runtime = observe_runtime(self._substrate, self._env)
                drift = compute_drift(contract, runtime, secrets)
                actions: list[dict[str, Any]] = []
                if mode == "apply":
                    actions = apply_in_place(contract, self._substrate, secrets)
                    drift_after = compute_drift(
                        contract, observe_runtime(self._substrate, self._env), secrets
                    )
                else:
                    drift_after = drift
                image_items = [d for d in drift if d["field"] == "imageRevision"]
                image_status = image_items[0]["status"] if image_items else "unverifiable"
                needs_replace = image_status in {"drift", "unverifiable"} or any(
                    d["category"] == "replace" and d["status"] in {"drift", "missing"}
                    for d in drift
                )
                replacement: dict[str, Any] | None = None
                if request_replacement:
                    if not needs_replace:
                        replacement = {"status": "not_needed"}
                    else:
                        replacement = self.ledger.create_replacement(
                            {
                                "receipt_id": receipt_id,
                                "created_at": _now_iso(),
                                "package_id": contract.package_id,
                                "source_commit": contract.source_commit,
                                "manifest_digest": contract.manifest_digest,
                                "expected_image_reference": contract.image_reference,
                                "expected_image_revision": contract.image_revision,
                                "running_image_revision": runtime.image_revision,
                            }
                        )
            summary = {
                "package_id": contract.package_id,
                "source_commit": contract.source_commit,
                "manifest_digest": contract.manifest_digest,
                "drift_digest": drift_digest(drift),
                "drift_counts": _count_statuses(drift),
                "image_status": image_status,
                "replacement_needed": needs_replace,
                "actions": actions,
                "replacement": _replacement_summary(replacement),
            }
            receipt.update(outcome="ok", **summary)
            self.ledger.append(receipt)
            return {
                "receipt_id": receipt_id,
                **summary,
                "would_replace": (
                    {
                        "from_image_revision": runtime.image_revision,
                        "to_image_reference": contract.image_reference,
                        "to_image_revision": contract.image_revision,
                        "via": "eudorus ops/beast-harness/zane/beast-harness-zane-deploy.sh "
                        "(host runner ops/zane/beast_harness_reconcile_runner.py)",
                    }
                    if needs_replace
                    else None
                ),
                "drift": drift,
                "drift_after": drift_after,
            }
        except Exception as exc:
            outcome = "not_configured" if isinstance(exc, OperationsNotConfiguredError) else "error"
            receipt.update(outcome=outcome, error_type=type(exc).__name__, error=str(exc)[:300])
            self.ledger.append(receipt)
            raise

    def receipts(self, *, limit: int = 20, peer: str | None = None) -> dict[str, Any]:
        receipt_id = new_receipt_id()
        items = self.ledger.recent(limit)
        self.ledger.append(
            {**self._base_receipt("harness_ops_receipts", receipt_id, peer), "outcome": "ok"}
        )
        return {"receipt_id": receipt_id, "receipts": items}

    def replacements(self, *, status: str | None = None, peer: str | None = None) -> dict[str, Any]:
        receipt_id = new_receipt_id()
        if status is not None and status not in REPLACEMENT_STATES:
            self.ledger.append(
                {
                    **self._base_receipt("harness_ops_replacements", receipt_id, peer),
                    "outcome": "error",
                    "error": "unknown status",
                }
            )
            raise OperationsError(f"Unknown replacement status {status!r}.")
        items = self.ledger.replacements(status)
        self.ledger.append(
            {**self._base_receipt("harness_ops_replacements", receipt_id, peer), "outcome": "ok"}
        )
        return {"receipt_id": receipt_id, "replacements": items}

    def update_replacement(
        self,
        *,
        request_id: str,
        status: str,
        note: str = "",
        peer: str | None = None,
    ) -> dict[str, Any]:
        receipt_id = new_receipt_id()
        receipt = {
            **self._base_receipt("harness_ops_update_replacement", receipt_id, peer),
            "request_id": request_id,
            "status": status,
        }
        try:
            record = self.ledger.transition_replacement(request_id, status, note=clean_note(note))
        except Exception as exc:
            receipt.update(outcome="error", error_type=type(exc).__name__, error=str(exc)[:300])
            self.ledger.append(receipt)
            raise
        receipt["outcome"] = "ok"
        self.ledger.append(receipt)
        return {"receipt_id": receipt_id, "replacement": record}

    def record_denied(
        self, *, peer: str | None, reason: str, now: float | None = None
    ) -> dict[str, Any] | None:
        """Receipt a denied /ops call. Repeats from one peer and reason within a minute are
        counted onto the next receipt instead of each writing one, so unauthenticated
        callers cannot grow the ledger without bound."""
        current = time.monotonic() if now is None else now
        key = (peer, reason)
        with self._denied_lock:
            window_start, suppressed = self._denied_window.get(key, (None, 0))
            if window_start is not None and current - window_start < _DENIED_RECEIPT_WINDOW_SECONDS:
                self._denied_window[key] = (window_start, suppressed + 1)
                return None
            self._denied_window[key] = (current, 0)
            if len(self._denied_window) > 1024:
                cutoff = current - _DENIED_RECEIPT_WINDOW_SECONDS
                self._denied_window = {
                    k: v for k, v in self._denied_window.items() if v[0] >= cutoff
                }
        return self.ledger.append(
            {
                **self._base_receipt("ops_endpoint", new_receipt_id(), peer),
                "caller": "unauthenticated",
                "outcome": "denied",
                "reason": reason,
                "suppressed_since_last": suppressed,
            }
        )

    def prometheus_lines(self) -> list[str]:
        lines = [
            "# HELP beast_harness_ops_calls_recent Operator ops calls in the last 200 receipts.",
            "# TYPE beast_harness_ops_calls_recent gauge",
        ]
        for (tool, outcome), count in sorted(self.ledger.outcome_counts().items()):
            lines.append(
                f'beast_harness_ops_calls_recent{{tool="{tool}",outcome="{outcome}"}} {count}'
            )
        open_count = len(
            [r for r in self.ledger.replacements() if r.get("status") in {"pending", "claimed"}]
        )
        lines.extend(
            [
                "# HELP beast_harness_ops_replacements_open Open container replacement requests.",
                "# TYPE beast_harness_ops_replacements_open gauge",
                f"beast_harness_ops_replacements_open {open_count}",
            ]
        )
        return lines


def _count_statuses(items: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        key = str(item.get("status"))
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _replacement_summary(record: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    return {
        k: record.get(k)
        for k in ("receipt_id", "status", "expected_image_reference", "package_id")
        if k in record
    }
