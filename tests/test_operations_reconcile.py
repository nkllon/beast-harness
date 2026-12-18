"""Operator reconcile (#10): ModelOps reader, drift, in-place apply, receipts, /ops/mcp gating."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_streamable_http_app
from beast_harness.operations import (
    PLAN_NODE,
    TARGET_GRAPH_ID,
    ActivePackage,
    ModelOpsDeploymentReader,
    ModelOpsReaderConfig,
    OperationsError,
    OpsReceiptLedger,
    ReconcileService,
    extract_deployment_contract,
    mint_modelops_service_token,
)
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.secrets import ChainedSecretProvider, OnePasswordSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.types import BH_NS

BHZD = "urn:eudorus:beast-harness-zane-deployment:"
SIGNING_KEY = "k" * 48
REQUESTER = "requester-token-" + "r" * 32
OPERATOR = "operator-token-" + "o" * 32
MODEL_SHA = "06149b3650ee8795ec52484d2d4aa19ac1b8c008"
RUNNING_SHA = "b0c2c12" + "0" * 33
REF_A = "op://energration/aaaaaaaaaaaaaaaaaaaaaaaaaa/password"
REF_B = "op://energration/bbbbbbbbbbbbbbbbbbbbbbbbbb/password"
REF_B_OLD = "op://energration/oldoldoldoldoldoldoldoldol/password"
REF_UNMODELED = "op://energration/uuuuuuuuuuuuuuuuuuuuuuuuuu/password"
HOST_FIELD_VALUES = {
    "containerName": "eudorus-beast-harness-mcp",
    "hostName": "zane.local",
    "bindAddress": "100.67.155.96",
    "hostPort": "8127",
    "containerPort": "8127",
    "stateVolume": "state",
    "stateMountPath": "/var/lib/beast-harness",
    "secretsVolume": "secrets",
    "secretsMountPath": "/run/secrets",
    "runAsUid": "10000",
    "runAsGid": "10000",
    "readOnlyRootFilesystem": "true",
    "noNewPrivileges": "true",
    "seccompProfile": "unconfined",
    "cpuLimit": "4",
    "containerMemoryMiB": "6144",
    "pidsLimit": "512",
    "restartPolicy": "unless-stopped",
    "logDriver": "json-file",
    "logMaxSize": "20m",
    "logMaxFile": "5",
}


def _stmt(subject: str, local: str, obj: str, kind: str = "LITERAL") -> dict[str, Any]:
    digest = hashlib.sha256(f"{subject}|{local}|{obj}".encode()).hexdigest()[:16]
    return {
        "statement_id": digest,
        "source_path": "urn:eudorus:native-semantic-source:x:data",
        "subject": subject,
        "subject_kind": "IRI",
        "predicate": f"{BHZD}{local}",
        "object": obj,
        "object_kind": kind,
        "datatype": None,
        "language": None,
    }


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The runner's default log/lock directory lives under $HOME; keep tests out of it.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


def _package(
    *,
    image_revision: str = MODEL_SHA,
    image_reference: str = "eudorus-beast-harness-mcp:zane-06149b3",
    drivers: tuple[str, ...] = ("drv-a", "drv-b"),
    extra: list[dict[str, Any]] | None = None,
    status: str = "ACTIVE",
    ref_a: str = REF_A,
    omit_host: tuple[str, ...] = (),
    package_overrides: dict[str, Any] | None = None,
) -> list[Any]:
    statements = [
        _stmt(PLAN_NODE, "vaultName", "energration"),
        _stmt(PLAN_NODE, "imageReference", image_reference),
        _stmt(PLAN_NODE, "imageRevision", image_revision),
        *[
            _stmt(PLAN_NODE, local, value)
            for local, value in HOST_FIELD_VALUES.items()
            if local not in (omit_host or ())
        ],
        _stmt(PLAN_NODE, "hasSecretBinding", f"{BHZD}secretA", "IRI"),
        _stmt(PLAN_NODE, "hasSecretBinding", f"{BHZD}secretB", "IRI"),
        _stmt(f"{BHZD}secretA", "envVarName", "BEAST_HARNESS_OP_REF_A_KEY"),
        _stmt(f"{BHZD}secretA", "secretReference", ref_a),
        _stmt(f"{BHZD}secretB", "envVarName", "BEAST_HARNESS_OP_REF_B_KEY"),
        _stmt(f"{BHZD}secretB", "secretReference", REF_B),
        *[_stmt(PLAN_NODE, "enabledDriver", d) for d in drivers],
        *(extra or []),
    ]
    package = {
        "package_id": "pkg-1",
        "status": status,
        "source_commit": MODEL_SHA,
        "manifest_digest": "d1g3st",
        "target_graph_id": TARGET_GRAPH_ID,
        **(package_overrides or {}),
    }
    return [package, statements, []]


class _FakeTransport:
    def __init__(self, response: list[Any]) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    def __call__(self, url: str, body: bytes, headers, timeout: float) -> bytes:
        self.calls.append((url, json.loads(body), dict(headers)))
        return json.dumps(self.response).encode("utf-8")


def _driver(driver_id: str):
    class _Drv:
        def is_available(self) -> bool:
            return True

        def announce_capabilities_ttl(self) -> list[str]:
            return [
                f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:beast:endpoint:{driver_id}> a bh:AgentEndpoint ;
    rdfs:label "{driver_id}" ;
    bh:endpointId "{driver_id}" ;
    bh:driverId "{driver_id}" ;
    bh:costTier "low" ;
    bh:latencyClass "interactive" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly ;
    bh:hasCapability bh:LocalDetachedWorktree .
"""
            ]

    drv = _Drv()
    drv.driver_id = driver_id  # type: ignore[attr-defined]
    return drv


def _substrate(tmp_path: Path, refs: dict[str, str] | None = None) -> HarnessSubstrate:
    op = OnePasswordSecretProvider(
        refs if refs is not None else {"B_KEY": REF_B_OLD, "OTHER": REF_UNMODELED},
        service_account_token="sa-token-not-used",
    )
    return HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[_driver("drv-a"), _driver("drv-b"), _driver("drv-c")],
        secrets=ChainedSecretProvider([op]),
        state_root=tmp_path,
    )


def _config() -> ModelOpsReaderConfig:
    return ModelOpsReaderConfig(
        base_url="https://modelops.example.ts.net",
        key_id="beast-harness-reconcile",
        audience="beast-harness",
        runtime="beast-harness-mcp",
        subject="beast-harness-reconcile",
    )


def _service(
    tmp_path: Path,
    response: list[Any] | None = None,
    *,
    env: dict[str, str] | None = None,
    substrate: HarnessSubstrate | None = None,
) -> tuple[ReconcileService, _FakeTransport, HarnessSubstrate]:
    transport = _FakeTransport(response or _package())
    sub = substrate or _substrate(tmp_path)
    reader = ModelOpsDeploymentReader(
        _config(), signing_key=lambda: SIGNING_KEY.encode(), post_json=transport
    )
    svc = ReconcileService(
        substrate=sub,
        ledger=OpsReceiptLedger(tmp_path / "ops"),
        reader=reader,
        env=env if env is not None else {"BEAST_HARNESS_IMAGE_REVISION": RUNNING_SHA},
    )
    return svc, transport, sub


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


# --- ModelOps token and reader -------------------------------------------------------------


def test_modelops_token_matches_modelops_v1_wire_format():
    token = mint_modelops_service_token(
        key_id="kid-1",
        signing_key=SIGNING_KEY.encode(),
        subject="sub",
        runtime="rt",
        session_id="bh-ops-1",
        audience="aud",
        now=1_000,
        token_id="jti-1",
    )
    version, payload_b64, sig_b64 = token.split(".")
    assert version == "v1"
    expected = hmac.new(SIGNING_KEY.encode(), payload_b64.encode(), hashlib.sha256).digest()
    assert hmac.compare_digest(_b64d(sig_b64), expected)
    payload = json.loads(_b64d(payload_b64))
    assert payload == {
        "aud": "aud",
        "exp": 1_060,
        "iat": 1_000,
        "jti": "jti-1",
        "kid": "kid-1",
        "runtime": "rt",
        "session_id": "bh-ops-1",
        "sub": "sub",
    }
    with pytest.raises(OperationsError, match="at least 32 bytes"):
        mint_modelops_service_token(
            key_id="k", signing_key=b"short", subject="s", runtime="r", session_id="x", audience="a"
        )


def test_reader_posts_to_public_semantic_package_api_and_requires_active(tmp_path: Path):
    transport = _FakeTransport(_package())
    reader = ModelOpsDeploymentReader(
        _config(), signing_key=lambda: SIGNING_KEY.encode(), post_json=transport
    )
    active = reader.fetch_active_package(session_id="bh-ops-test")
    assert active.package["package_id"] == "pkg-1"
    url, body, headers = transport.calls[0]
    assert url == "https://modelops.example.ts.net/v1/modelops/semantic-package"
    assert body == {"environment": "production", "target_graph_id": TARGET_GRAPH_ID}
    assert headers["Authorization"].startswith("Bearer v1.")

    for bad, match in (
        (_package(status="STAGED"), "not ACTIVE"),
        ({"not": "a list"}, r"\[package, statements, ns\]"),
        (_package(package_overrides={"target_graph_id": None}), "different target graph"),
        (_package(package_overrides={"package_id": None}), "no valid package_id"),
        (_package(package_overrides={"manifest_digest": ""}), "no valid manifest_digest"),
    ):
        transport.response = bad
        with pytest.raises(OperationsError, match=match):
            reader.fetch_active_package(session_id="bh-ops-test")


def test_reader_config_requires_https_and_is_optional():
    assert ModelOpsReaderConfig.from_env({}) is None
    with pytest.raises(OperationsError, match="https"):
        ModelOpsReaderConfig(
            base_url="http://modelops.example.ts.net",
            key_id="k",
            audience="a",
            runtime="r",
            subject="s",
        )
    with pytest.raises(OperationsError, match="credentials"):
        ModelOpsReaderConfig(
            base_url="https://u:p@modelops.example",
            key_id="k",
            audience="a",
            runtime="r",
            subject="s",
        )
    cfg = ModelOpsReaderConfig.from_env(
        {
            "BEAST_HARNESS_MODELOPS_URL": "https://modelops.example.ts.net/",
            "BEAST_HARNESS_MODELOPS_KEY_ID": "kid",
            "BEAST_HARNESS_MODELOPS_AUDIENCE": "aud",
        }
    )
    assert cfg is not None and cfg.base_url == "https://modelops.example.ts.net"


# --- Contract extraction --------------------------------------------------------------------


def _active(raw: list[Any]) -> ActivePackage:
    return ActivePackage(package=raw[0], statements=raw[1], namespace_bindings=raw[2])


def test_contract_extraction_and_fail_closed_cases():
    contract = extract_deployment_contract(_active(_package()))
    assert contract.image_revision == MODEL_SHA
    assert contract.enabled_drivers == ("drv-a", "drv-b")
    assert dict(contract.secret_bindings) == {
        "BEAST_HARNESS_OP_REF_A_KEY": REF_A,
        "BEAST_HARNESS_OP_REF_B_KEY": REF_B,
    }
    assert ("hostPort", "8127") in contract.host_fields

    dup = _package(extra=[_stmt(PLAN_NODE, "imageReference", "other:tag")])
    with pytest.raises(OperationsError, match="exactly one bhzd:imageReference"):
        extract_deployment_contract(_active(dup))

    wrong_vault = "op://othervault/zzzz/password"
    with pytest.raises(OperationsError) as excinfo:
        extract_deployment_contract(_active(_package(ref_a=wrong_vault)))
    assert wrong_vault not in str(excinfo.value)
    with pytest.raises(OperationsError):
        extract_deployment_contract(_active(_package(ref_a="akv://vault/secret")))

    with pytest.raises(OperationsError, match="exactly one bhzd:pidsLimit"):
        extract_deployment_contract(_active(_package(omit_host=("pidsLimit",))))
    leaky = _package(
        extra=[
            _stmt(PLAN_NODE, "hasSecretBinding", f"{BHZD}secretC", "IRI"),
            _stmt(f"{BHZD}secretC", "envVarName", REF_UNMODELED),
            _stmt(f"{BHZD}secretC", "secretReference", REF_A),
        ]
    )
    with pytest.raises(OperationsError) as leak_info:
        extract_deployment_contract(_active(leaky))
    assert "op://" not in str(leak_info.value)

    with pytest.raises(OperationsError, match="40-hex"):
        extract_deployment_contract(_active(_package(image_revision="06149b3")))
    with pytest.raises(OperationsError, match="no enabled drivers"):
        extract_deployment_contract(_active(_package(drivers=())))


# --- Reconcile: report, apply, replacement, receipts ----------------------------------------


def _by_field(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {i["field"]: i for i in items}


@pytest.mark.asyncio
async def test_report_mode_reports_drift_without_changing_anything(tmp_path: Path):
    svc, _, sub = _service(tmp_path)
    before = sorted(ep.endpoint_id for ep in await sub.discover())
    result = svc.reconcile(mode="report")
    drift = _by_field(result["drift"])
    assert drift["imageRevision"]["status"] == "drift"
    assert drift["secretBinding:BEAST_HARNESS_OP_REF_A_KEY"]["status"] == "missing"
    assert drift["secretBinding:BEAST_HARNESS_OP_REF_B_KEY"]["status"] == "drift"
    assert drift["secretBinding:BEAST_HARNESS_OP_REF_OTHER"]["status"] == "unmodeled"
    assert drift["enabledDriverAllowlist"]["status"] == "drift"
    assert drift["hostPort"]["category"] == "host_observed_only"
    assert result["replacement_needed"] is True
    assert result["would_replace"]["to_image_revision"] == MODEL_SHA
    assert result["actions"] == []
    assert sorted(ep.endpoint_id for ep in await sub.discover()) == before
    assert sub.enabled_driver_allowlist is None

    serialized = json.dumps(result)
    for ref in (REF_A, REF_B, REF_B_OLD, REF_UNMODELED):
        assert ref not in serialized


@pytest.mark.asyncio
async def test_apply_mode_rebinds_references_and_restricts_drivers_in_place(tmp_path: Path):
    svc, _, sub = _service(tmp_path)
    result = svc.reconcile(mode="apply")
    actions = {a["action"]: a for a in result["actions"]}
    assert actions["secret_references"]["outcome"] == "rebound"
    assert actions["secret_references"]["names"] == ["A_KEY", "B_KEY"]
    assert actions["enabled_driver_allowlist"]["allowlist"] == ["drv-a", "drv-b"]

    op = sub.secrets.onepassword_provider()
    assert op.reference_matches("A_KEY", REF_A)
    assert op.reference_matches("B_KEY", REF_B)
    assert op.reference_matches("OTHER", REF_UNMODELED)  # unmodeled references are kept
    assert sorted(ep.endpoint_id for ep in await sub.discover()) == ["drv-a", "drv-b"]

    after = _by_field(result["drift_after"])
    assert after["secretBinding:BEAST_HARNESS_OP_REF_A_KEY"]["status"] == "match"
    assert after["enabledDriverAllowlist"]["status"] == "match"
    assert after["imageRevision"]["status"] == "drift"  # images are never changed in place

    again = svc.reconcile(mode="apply")
    assert {a["action"]: a["outcome"] for a in again["actions"]} == {
        "secret_references": "unchanged",
        "enabled_driver_allowlist": "unchanged",
    }


def test_matching_image_needs_no_replacement_and_unknown_image_is_unverifiable(tmp_path: Path):
    svc, _, _ = _service(tmp_path, env={"BEAST_HARNESS_IMAGE_REVISION": MODEL_SHA})
    result = svc.reconcile(mode="report", request_replacement=True)
    assert result["image_status"] == "match"
    assert result["replacement"] == {"status": "not_needed"}

    svc2, _, _ = _service(tmp_path / "b", env={})
    result2 = svc2.reconcile(mode="report")
    assert result2["image_status"] == "unverifiable"
    assert result2["replacement_needed"] is True


def test_replacement_request_lifecycle_and_single_open_request(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    result = svc.reconcile(mode="report", request_replacement=True)
    req_id = result["replacement"]["receipt_id"]
    assert result["replacement"]["status"] == "pending"
    assert result["replacement"]["expected_image_reference"].endswith("zane-06149b3")

    with pytest.raises(OperationsError, match="already open"):
        svc.reconcile(mode="report", request_replacement=True)
    # Refused before mutating: an apply that also asks for a replacement changes nothing.
    sub = svc._substrate
    with pytest.raises(OperationsError, match="nothing was applied"):
        svc.reconcile(mode="apply", request_replacement=True)
    assert sub.enabled_driver_allowlist is None
    assert not sub.secrets.onepassword_provider().reference_matches("B_KEY", REF_B)

    pending = svc.replacements(status="pending")["replacements"]
    assert [r["receipt_id"] for r in pending] == [req_id]
    with pytest.raises(OperationsError, match="cannot move from pending to completed"):
        svc.update_replacement(request_id=req_id, status="completed")
    svc.update_replacement(request_id=req_id, status="claimed")
    done = svc.update_replacement(request_id=req_id, status="completed", deploy_rc=0)
    assert done["replacement"]["status"] == "completed"
    assert [h["to"] for h in done["replacement"]["history"]] == ["claimed", "completed"]
    assert done["replacement"]["history"][1]["deploy_rc"] == 0
    with pytest.raises(OperationsError, match="reason must be one of"):
        svc.update_replacement(request_id=req_id, status="failed", reason="op://x/y/z")
    with pytest.raises(OperationsError):
        svc.update_replacement(request_id="../../etc/passwd", status="claimed")


def test_every_call_leaves_a_private_receipt_without_secrets(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    svc.reconcile(mode="apply")
    with pytest.raises(OperationsError):
        svc.reconcile(mode=REF_A)  # caller input never lands in a receipt
    with pytest.raises(OperationsError):
        svc.update_replacement(request_id=REF_B, status=REF_B_OLD, reason=REF_UNMODELED)
    svc.receipts(limit=5)
    svc.record_denied(peer="100.1.2.3", reason="bad_bearer")

    receipts_file = tmp_path / "ops" / "receipts.jsonl"
    mode = stat.S_IMODE(receipts_file.stat().st_mode)
    assert mode == 0o600
    raw = receipts_file.read_text()
    for secret in (REF_A, REF_B, REF_B_OLD, REF_UNMODELED, SIGNING_KEY, "sa-token-not-used"):
        assert secret not in raw
    lines = [json.loads(line) for line in raw.splitlines()]
    assert [(r["tool"], r["outcome"]) for r in lines] == [
        ("harness_reconcile", "applying"),  # write-ahead, before anything changes
        ("harness_reconcile", "ok"),
        ("harness_reconcile", "error"),
        ("harness_ops_update_replacement", "error"),
        ("harness_ops_receipts", "ok"),
    ]
    assert lines[0]["for_receipt_id"] == lines[1]["receipt_id"]
    assert lines[2]["mode"] == "invalid"
    assert lines[3]["request_id"] == "invalid" and lines[3]["status"] == "invalid"
    denied_file = tmp_path / "ops" / "denied.jsonl"
    assert stat.S_IMODE(denied_file.stat().st_mode) == 0o600
    assert json.loads(denied_file.read_text())["outcome"] == "denied"
    metrics = "\n".join(svc.prometheus_lines())
    assert 'beast_harness_ops_calls_recent{tool="harness_reconcile",outcome="ok"} 1' in metrics


def test_unconfigured_reader_reports_not_configured_and_records_it(tmp_path: Path):
    sub = _substrate(tmp_path)
    svc = ReconcileService.from_substrate(sub, env={})
    with pytest.raises(OperationsError, match="not configured"):
        svc.reconcile()
    assert svc.ledger.recent(1)[0]["outcome"] == "not_configured"


# --- /ops/mcp operator gating ---------------------------------------------------------------

_MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1.0"},
    },
}


def _rpc_body(resp) -> dict[str, Any]:
    text = resp.text
    if text.startswith("event:") or "data:" in text:
        data = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        return json.loads(data[-1])
    return resp.json()


def _session(client: TestClient, path: str, token: str) -> dict[str, str]:
    headers = {**_MCP_HEADERS, "Authorization": f"Bearer {token}"}
    init = client.post(path, json=_INIT, headers=headers)
    assert init.status_code == 200, init.text
    if "mcp-session-id" in init.headers:  # the stateless /ops/mcp issues none
        headers["mcp-session-id"] = init.headers["mcp-session-id"]
    client.post(
        path, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers
    )
    return headers


def _tool_names(client: TestClient, path: str, headers: dict[str, str]) -> set[str]:
    resp = client.post(
        path, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers
    )
    return {t["name"] for t in _rpc_body(resp)["result"]["tools"]}


def _call(client: TestClient, path: str, headers, name: str, args: dict[str, Any]):
    resp = client.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
        headers=headers,
    )
    body = _rpc_body(resp)
    if "error" in body:
        return body
    text = body["result"]["content"][0]["text"]
    try:
        return json.loads(text)
    except ValueError:
        return {"ok": False, "raw": text}


OPS_TOOLS = {
    "harness_reconcile",
    "harness_ops_receipts",
    "harness_ops_replacements",
    "harness_ops_update_replacement",
}


def test_ops_endpoint_is_operator_only_and_separate_from_requester_mcp(tmp_path: Path):
    svc, _, sub = _service(tmp_path)
    app = build_streamable_http_app(
        sub,
        auth_token=REQUESTER,
        operator_token=OPERATOR,
        ops_service=svc,
        allowed_hosts=["testserver", "127.0.0.1:*"],
    )
    with TestClient(app) as client:
        # No bearer, the requester bearer, or a wrong bearer: 401 and a denied receipt.
        for headers in (
            _MCP_HEADERS,
            {**_MCP_HEADERS, "Authorization": f"Bearer {REQUESTER}"},
            {**_MCP_HEADERS, "Authorization": "Bearer nope"},
        ):
            assert client.post("/ops/mcp", json=_INIT, headers=headers).status_code == 401
        denied = svc.ledger.recent_denied(10)
        assert not [r for r in svc.ledger.recent(50) if r["outcome"] == "denied"]
        assert sorted(r["reason"] for r in denied) == ["bad_bearer", "bad_bearer", "missing_bearer"]
        # Non-ASCII bearers are a plain mismatch, not a server error.
        weird = {**_MCP_HEADERS, "Authorization": b"Bearer \xc3\xa9\xff"}
        assert client.post("/ops/mcp", json=_INIT, headers=weird).status_code == 401
        assert client.post("/mcp", json=_INIT, headers=weird).status_code == 401

        # The operator bearer does not open the requester endpoint.
        op_on_mcp = {**_MCP_HEADERS, "Authorization": f"Bearer {OPERATOR}"}
        assert client.post("/mcp", json=_INIT, headers=op_on_mcp).status_code == 401
        assert client.get("/ops/other").status_code == 404

        req_headers = _session(client, "/mcp", REQUESTER)
        requester_tools = _tool_names(client, "/mcp", req_headers)
        assert "harness_discover" in requester_tools
        assert not (OPS_TOOLS & requester_tools)
        not_served = _call(client, "/mcp", req_headers, "harness_reconcile", {})
        assert not_served.get("ok") is not True
        assert "Unknown tool" in json.dumps(not_served)

        ops_headers = _session(client, "/ops/mcp", OPERATOR)
        assert _tool_names(client, "/ops/mcp", ops_headers) == OPS_TOOLS
        payload = _call(
            client,
            "/ops/mcp",
            ops_headers,
            "harness_reconcile",
            {"mode": "apply", "request_replacement": True},
        )
        assert payload["ok"] is True
        assert payload["image_status"] == "drift"
        assert payload["replacement"]["status"] == "pending"
        ok_receipt = [r for r in svc.ledger.recent(20) if r["tool"] == "harness_reconcile"][0]
        assert ok_receipt["receipt_id"] == payload["receipt_id"]
        assert ok_receipt["peer"] == "testclient"

        # Receipts name the peer of each request, not of whoever opened the session.
        client._transport.client = ("100.70.0.9", 4242)
        listed = _call(client, "/ops/mcp", ops_headers, "harness_ops_receipts", {"limit": 1})
        assert listed["ok"] is True
        last = [r for r in svc.ledger.recent(5) if r["tool"] == "harness_ops_receipts"][0]
        assert last["peer"] == "100.70.0.9"

        assert client.get("/metrics").status_code == 401
        metrics = client.get("/metrics", headers={"Authorization": f"Bearer {REQUESTER}"}).text
        assert "beast_harness_ops_replacements_open 1" in metrics


def test_ops_endpoint_absent_without_operator_token_and_tokens_must_differ(tmp_path: Path):
    sub = _substrate(tmp_path)
    app = build_streamable_http_app(sub, auth_token=REQUESTER, allowed_hosts=["testserver"])
    with TestClient(app) as client:
        headers = {**_MCP_HEADERS, "Authorization": f"Bearer {REQUESTER}"}
        assert client.post("/ops/mcp", json=_INIT, headers=headers).status_code == 404
    with pytest.raises(ValueError, match="must differ"):
        build_streamable_http_app(sub, auth_token=REQUESTER, operator_token=REQUESTER)
    with pytest.raises(ValueError, match="at least 32"):
        build_streamable_http_app(sub, auth_token=REQUESTER, operator_token="short")


# --- zane host runner -----------------------------------------------------------------------


def _load_runner():
    path = (
        Path(__file__).resolve().parents[1] / "ops" / "zane" / "beast_harness_reconcile_runner.py"
    )
    spec = importlib.util.spec_from_file_location("beast_harness_reconcile_runner", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _FakeOpsClient:
    def __init__(self, pending: list[dict[str, Any]], claimed: list[dict[str, Any]] = ()) -> None:
        self.by_status = {"pending": list(pending), "claimed": list(claimed)}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.connects = 0

    def connect(self) -> None:
        self.connects += 1

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((tool, arguments))
        if tool == "harness_ops_replacements":
            return {"ok": True, "replacements": self.by_status.get(arguments["status"], [])}
        if tool == "harness_ops_update_replacement":
            # The server's own allowlist: a reason or exit status it rejects fails here too.
            from beast_harness.operations import _REPLACEMENT_TRANSITIONS, replacement_detail

            assert any(arguments["status"] in to for to in _REPLACEMENT_TRANSITIONS.values())
            replacement_detail(deploy_rc=arguments.get("deploy_rc"), reason=arguments.get("reason"))
        return {"ok": True}

    def updates(self) -> list[dict[str, Any]]:
        return [a for t, a in self.calls if t == "harness_ops_update_replacement"]


def _fake_run(
    model_image: str,
    running_image_id: str,
    deploy_rc: int = 0,
    *,
    image_ids: dict[str, str] | None = None,
    model_after: str | None = None,
    image_revisions: dict[str, str] | None = None,
):
    """Fake subprocess: deploy dry-run, docker inspect by immutable id, and the real deploy."""
    log: list[list[str]] = []
    state = {"deployed": False, "running": running_image_id, "running_ref": None}
    ids = image_ids or {
        "img:new": "sha256:new",
        "img:newer": "sha256:newer",
        "img:old": "sha256:old",
    }
    revisions = image_revisions or {"img:new": REV_NEW, "img:newer": REV_NEWER}

    def run(cmd, **kwargs):
        log.append(list(cmd))
        if cmd[:3] == ["docker", "container", "inspect"]:
            # The container was created from the tag that resolved to its image id.
            ref = state["running_ref"] or next(
                (tag for tag, image_id in ids.items() if image_id == state["running"]),
                "img:unknown",
            )
            out = f"true {json.dumps(state['running'])} {json.dumps(ref)}\n"
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if cmd[:3] == ["docker", "image", "inspect"]:
            ref = cmd[-1]
            # A tag resolves to its id; an id resolves to itself. Revisions belong to tags.
            by_id = {v: k for k, v in ids.items()}
            tag = ref if ref in ids else by_id.get(ref)
            if tag is None:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no such image")
            env = [f"BEAST_HARNESS_IMAGE_REVISION={revisions[tag]}"] if tag in revisions else []
            out = f"{json.dumps(ids[tag])} {json.dumps(env)}\n"
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if "--dry-run" in cmd:
            image = model_after if (state["deployed"] and model_after) else model_image
            dry = {
                "receipt": {"package_id": "pkg-1", "source_commit": MODEL_SHA},
                "docker_run_args": ["docker", "run", "-d", "--name", "harness", image],
            }
            if kwargs.get("cwd") is not None:
                # Every test runner locks <eudorus_root>/runner.lock: the modeled host lock.
                dry["host_lock_file"] = str(Path(kwargs["cwd"]) / "runner.lock")
            out = json.dumps(dry)
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        state["deployed"] = True
        if deploy_rc == 0:
            image = model_after or model_image
            state["running"] = ids.get(image, "sha256:unknown")
            state["running_ref"] = image
        return subprocess.CompletedProcess(cmd, deploy_rc, stdout="op://x/y/z leaked?", stderr="")

    return run, log


REV_NEW = "1" * 40
REV_NEWER = "2" * 40


def _request(image: str = "img:new", revision: str = REV_NEW, **extra: Any) -> dict[str, Any]:
    return {
        "receipt_id": "ops-" + "a" * 20,
        "package_id": "pkg-1",
        "source_commit": MODEL_SHA,
        "expected_image_reference": image,
        "expected_image_revision": revision,
        "status": "pending",
        **extra,
    }


@pytest.mark.parametrize(
    ("model_image", "running", "request_image", "expected"),
    [
        ("img:new", "sha256:old", "img:new", "deploy"),
        ("img:new", "sha256:new", "img:new", "already_current"),
        ("img:newer", "sha256:old", "img:new", "superseded"),
    ],
)
def test_runner_dry_run_decides_without_changing_anything(
    tmp_path: Path, model_image: str, running: str, request_image: str, expected: str
):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request(request_image)])
    run, log = _fake_run(model_image, running)
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
    )
    result = runner.run_once()
    assert result["action"] == expected
    assert result["executed"] is False
    assert [c[0] for c in client.calls] == ["harness_ops_replacements"] * 2
    assert all("--dry-run" in c or c[0] == "docker" for c in log)


def test_runner_reused_tag_is_not_current(tmp_path: Path):
    runner_mod = _load_runner()
    # Container was started from an older build of the same tag: ids differ.
    run, _ = _fake_run("img:new", "sha256:stale-build-of-same-tag")
    runner = runner_mod.ReconcileRunner(
        client=_FakeOpsClient([_request()]),
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
    )
    assert runner.run_once()["action"] == "deploy"


def test_runner_execute_claims_deploys_through_eudorus_path_and_records_outcome(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    run, log = _fake_run("img:new", "sha256:old", deploy_rc=0)
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner._wait_healthy = lambda: True  # type: ignore[method-assign]
    result = runner.run_once()
    assert result["status"] == "completed"
    deploys = [c for c in log if c[0].endswith("beast-harness-zane-deploy.sh")]
    real = [c for c in deploys if "--dry-run" not in c]
    assert len(real) == 1
    assert real[0][:5] == [
        str(tmp_path / "ops/beast-harness/zane/beast-harness-zane-deploy.sh"),
        "--environment",
        "production",
        "--expect-package-id",
        "pkg-1",
    ]
    assert real[0][5] == "--held-lock-fd" and real[0][6].isdigit()
    updates = client.updates()
    assert [u["status"] for u in updates] == ["claimed", "completed"]
    assert updates[1] == {"request_id": "ops-" + "a" * 20, "status": "completed", "deploy_rc": 0}
    assert client.connects == 1
    log_file = Path(result["deploy_log"])
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
    assert "op://x/y/z" not in json.dumps(result)

    failing = _FakeOpsClient([_request()])
    run_fail, _ = _fake_run("img:new", "sha256:old", deploy_rc=2)
    runner_fail = runner_mod.ReconcileRunner(
        client=failing,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run_fail,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner_fail._wait_healthy = lambda: True  # type: ignore[method-assign]
    assert runner_fail.run_once()["status"] == "failed"
    assert failing.updates()[-1]["reason"] == "deploy_failed"

    # The model moved while the deploy ran: the old request is superseded, not completed.
    moved = _FakeOpsClient([_request()])
    run_moved, _ = _fake_run("img:new", "sha256:old", model_after="img:newer")
    runner_moved = runner_mod.ReconcileRunner(
        client=moved,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run_moved,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner_moved._wait_healthy = lambda: True  # type: ignore[method-assign]
    assert runner_moved.run_once()["status"] == "superseded"


def test_runner_url_guard_and_no_redirects():
    runner_mod = _load_runner()
    for ok in ("https://h.example", "http://127.0.0.1:8127", "http://100.67.155.96:8127"):
        runner_mod.require_safe_base_url(ok)
    for bad in ("http://example.com", "http://10.0.0.1:8127", "https://u:p@h.example", "ftp://h"):
        with pytest.raises(runner_mod.RunnerError):
            runner_mod.require_safe_base_url(bad)
    handler = runner_mod._NoRedirect()
    with pytest.raises(runner_mod.RunnerError, match="redirect"):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/")


def test_runner_mcp_body_parser_handles_sse_and_json():
    runner_mod = _load_runner()
    sse = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}\n\n'
    assert runner_mod._parse_mcp_body(sse, "text/event-stream")["result"] == {"ok": 1}
    assert runner_mod._parse_mcp_body(b'{"id":1,"result":{}}', "application/json")["id"] == 1


def test_every_denied_call_is_receipted_in_its_own_rotating_ledger(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    svc.ledger._max_bytes = 2_000
    for _ in range(60):
        svc.record_denied(peer="p1", reason="bad_bearer")
    files = sorted(p.name for p in (tmp_path / "ops").glob("denied*.jsonl"))
    assert "denied.jsonl" in files and "denied.1.jsonl" in files
    # Denials never touch the operator receipt ledger.
    assert not (tmp_path / "ops" / "receipts.jsonl").exists()
    assert len(svc.ledger.recent_denied(200)) >= 1
    assert svc.record_denied(peer="p1", reason=REF_A)["reason"] == "invalid"


def test_recent_reads_only_the_tail_of_a_large_ledger(tmp_path: Path):
    ledger = OpsReceiptLedger(tmp_path / "ops")
    for i in range(3000):
        ledger.append(
            {"receipt_id": f"ops-{i:020x}", "tool": "t", "outcome": "ok", "pad": "x" * 200}
        )
    recent = ledger.recent(200)
    assert len(recent) == 200
    assert recent[0]["receipt_id"] == f"ops-{2999:020x}"


def test_apply_with_no_modeled_driver_present_changes_nothing(tmp_path: Path):
    svc, _, sub = _service(tmp_path, _package(drivers=("not-installed",)))
    with pytest.raises(OperationsError, match="nothing was applied"):
        svc.reconcile(mode="apply")
    assert sub.enabled_driver_allowlist is None
    assert not sub.secrets.onepassword_provider().reference_matches("B_KEY", REF_B)


def test_rebind_wins_over_a_lookup_that_started_on_the_old_reference(tmp_path: Path, monkeypatch):
    op = OnePasswordSecretProvider({"B_KEY": REF_B_OLD}, service_account_token="t")
    monkeypatch.setattr("beast_harness.secrets.shutil.which", lambda _b: "/usr/bin/op")

    def fake_run(cmd, **kwargs):
        # The operator rebinds while `op read` for the old reference is in flight.
        op.update_references({"B_KEY": REF_B})
        return subprocess.CompletedProcess(cmd, 0, stdout="old-value", stderr="")

    monkeypatch.setattr("beast_harness.secrets.subprocess.run", fake_run)
    assert op.get_secret("B_KEY") == "old-value"
    assert "B_KEY" not in op._cache  # stale value is not published under the new binding


@pytest.mark.asyncio
async def test_disabled_drivers_reserve_endpoint_ids_and_refuse_followups(tmp_path: Path):
    from beast_harness.types import CapabilityValidationError

    sub = _substrate(tmp_path)
    sub.set_enabled_driver_allowlist(["drv-a"])
    assert [ep.endpoint_id for ep in await sub.discover()] == ["drv-a"]

    class _Peer:
        driver_id = "beast-peer"

        async def discover_live_peer_endpoints(self):
            eps = await HarnessSubstrate.discover(_substrate(tmp_path / "x"))
            return [ep for ep in eps if ep.endpoint_id == "drv-b"]

    sub._beast_peer_driver = _Peer()
    assert "drv-b" not in [ep.endpoint_id for ep in await sub._all_endpoints()]

    class _Session:
        driver_id = "drv-b"

    sub._ledger.assert_followup_allowed = lambda _sid: _Session()  # type: ignore[method-assign]
    with pytest.raises(CapabilityValidationError, match="disabled by the operator"):
        await sub.send(session_id="bh-x", prompt="hi")


def test_runner_stale_local_tag_is_neither_current_nor_deployed(tmp_path: Path):
    runner_mod = _load_runner()
    # The modeled tag still points at an old local build: same id as the running container,
    # but its baked revision is not the requested one.
    client = _FakeOpsClient([_request()])
    run, log = _fake_run("img:new", "sha256:new", image_revisions={"img:new": "9" * 40})
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    result = runner.run_once()
    assert result["action"] == "image_revision_unavailable"
    assert [u["status"] for u in client.updates()] == ["claimed", "failed"]
    assert client.updates()[1]["reason"] == "image_revision_unavailable"
    assert not [c for c in log if c[0].endswith("deploy.sh") and "--dry-run" not in c]


def test_runner_fails_stale_claims_only_after_the_timeout(tmp_path: Path):
    from datetime import datetime

    runner_mod = _load_runner()
    old = _request(status="claimed", updated_at="2026-01-01T00:00:00+00:00")
    fresh = dict(old, receipt_id="ops-" + "b" * 20, updated_at="2026-12-18T00:00:00+00:00")
    client = _FakeOpsClient([], claimed=[old, fresh])
    run, _ = _fake_run("img:new", "sha256:old")
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        now=lambda: datetime.fromisoformat("2026-12-18T00:10:00+00:00").timestamp(),
    )
    result = runner.run_once()
    assert result["stale_claims"] == ["ops-" + "a" * 20]
    assert client.updates() == [
        {"request_id": "ops-" + "a" * 20, "status": "failed", "reason": "stale_claim"}
    ]


def test_runner_deploy_log_is_a_summary_without_output(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    run, _ = _fake_run("img:new", "sha256:old")
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner._wait_healthy = lambda: True  # type: ignore[method-assign]
    result = runner.run_once()
    text = Path(result["deploy_log"]).read_text()
    assert "op://" not in text and json.loads(text)["deploy_rc"] == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"manifest_digest": REF_A},
        {"package_id": "op://vault/item/field"},
        {"source_commit": "not-a-sha"},
    ],
)
def test_model_identity_fields_are_validated_before_reaching_receipts(tmp_path: Path, overrides):
    svc, _, _ = _service(tmp_path, _package(package_overrides=overrides))
    with pytest.raises(OperationsError):
        svc.reconcile()
    assert "op://" not in (tmp_path / "ops" / "receipts.jsonl").read_text()


def test_image_reference_is_validated_at_extraction():
    with pytest.raises(OperationsError, match="imageReference"):
        extract_deployment_contract(_active(_package(image_reference="op://vault/item/field")))


def test_schema_invalid_replacement_records_count_as_open(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    (tmp_path / "ops" / "replacement-requests" / ("ops-" + "c" * 20 + ".json")).write_text("{}")
    assert svc.ledger.has_open_replacement() is True
    with pytest.raises(OperationsError, match="already open"):
        svc.reconcile(mode="report", request_replacement=True)


def test_malformed_and_unknown_ops_calls_are_receipted(tmp_path: Path):
    svc, _, sub = _service(tmp_path)
    app = build_streamable_http_app(
        sub,
        auth_token=REQUESTER,
        operator_token=OPERATOR,
        ops_service=svc,
        allowed_hosts=["testserver"],
    )
    with TestClient(app) as client:
        headers = _session(client, "/ops/mcp", OPERATOR)
        unknown = _call(client, "/ops/mcp", headers, "harness_discover", {})
        assert unknown.get("ok") is not True
        bad_types = _call(client, "/ops/mcp", headers, "harness_ops_receipts", {"limit": "x"})
        assert bad_types["ok"] is False
        missing = _call(client, "/ops/mcp", headers, "harness_ops_update_replacement", {})
        assert missing["ok"] is False
        raw = client.post("/ops/mcp", content=b"{not json", headers=headers)
        assert raw.status_code >= 400
    outcomes = [(r["tool"], r["outcome"], r.get("reason")) for r in svc.ledger.recent(20)]
    assert ("ops_endpoint", "error", "unknown_tool") in outcomes
    assert ("ops_endpoint", "error", "malformed_request") in outcomes
    assert ("harness_ops_receipts", "error", None) in outcomes
    assert ("harness_ops_update_replacement", "error", None) in outcomes


def test_unhashable_and_envelope_rejected_ops_calls_are_receipted(tmp_path: Path):
    svc, _, sub = _service(tmp_path)
    app = build_streamable_http_app(
        sub,
        auth_token=REQUESTER,
        operator_token=OPERATOR,
        ops_service=svc,
        allowed_hosts=["testserver"],
    )

    def reasons() -> list[str]:
        return [r.get("reason") for r in svc.ledger.recent(50) if r["tool"] == "ops_endpoint"]

    with TestClient(app) as client:
        headers = _session(client, "/ops/mcp", OPERATOR)
        list_name = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": [], "arguments": {}},
        }
        assert client.post("/ops/mcp", json=list_name, headers=headers).status_code < 500
        nested = b"[" * 100_000 + b"]" * 100_000
        assert client.post("/ops/mcp", content=nested, headers=headers).status_code < 500
        assert reasons().count("unknown_tool") == 1
        assert reasons().count("malformed_request") == 1

        bad_envelope = {
            "jsonrpc": "1.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "harness_ops_receipts", "arguments": {}},
        }
        client.post("/ops/mcp", json=bad_envelope, headers=headers)
        assert reasons().count("transport_rejected") == 1

        # A well-formed call and a call with null arguments each leave exactly one receipt.
        before = len(svc.ledger.recent(200))
        assert _call(client, "/ops/mcp", headers, "harness_ops_receipts", {})["ok"] is True
        null_args = {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "harness_ops_receipts", "arguments": None},
        }
        client.post("/ops/mcp", json=null_args, headers=headers)
        assert len(svc.ledger.recent(200)) == before + 2
        assert reasons().count("transport_rejected") == 1

        bad_status = _call(
            client,
            "/ops/mcp",
            headers,
            "harness_ops_update_replacement",
            {"request_id": "ops-" + "a" * 20, "status": []},
        )
        assert bad_status["ok"] is False
        listed = _call(client, "/ops/mcp", headers, "harness_ops_replacements", {"status": {}})
        assert listed["ok"] is False
    recorded = {r["tool"]: r for r in svc.ledger.recent(10)}
    assert recorded["harness_ops_update_replacement"]["status"] == "invalid"
    assert recorded["harness_ops_replacements"]["outcome"] == "error"


def test_replacement_records_with_unknown_fields_or_bad_history_are_unreadable(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    svc.reconcile(mode="report", request_replacement=True)
    (request,) = svc.ledger.replacements()
    path = tmp_path / "ops" / "replacement-requests" / f"{request['receipt_id']}.json"
    good = json.loads(path.read_text())

    leaked = {**good, "note": "op://vault/item/secret"}
    path.write_text(json.dumps(leaked))
    (listed,) = svc.ledger.replacements()
    assert listed == {"receipt_id": request["receipt_id"], "status": "unreadable"}

    bad_history = {**good, "history": [{"from": "pending", "to": "claimed", "at": "x"}]}
    path.write_text(json.dumps(bad_history))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"

    secret_history = {
        **good,
        "history": [{"from": "pending", "to": "claimed", "at": good["updated_at"], "x": "op://v"}],
    }
    path.write_text(json.dumps(secret_history))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"

    no_timestamp = {k: v for k, v in good.items() if k != "updated_at"}
    path.write_text(json.dumps(no_timestamp))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"
    assert svc.ledger.has_open_replacement() is True

    path.write_text(json.dumps(good))
    assert svc.ledger.replacements()[0]["status"] == "pending"
    svc.ledger.transition_replacement(request["receipt_id"], "claimed", detail={})
    assert svc.ledger.replacements()[0]["status"] == "claimed"


def test_replacement_for_a_model_without_source_commit_round_trips(tmp_path: Path):
    svc, _, _ = _service(tmp_path, _package(package_overrides={"source_commit": ""}))
    svc.reconcile(mode="report", request_replacement=True)
    (request,) = svc.ledger.replacements()
    assert request["status"] == "pending"
    assert request["source_commit"] == ""
    svc.ledger.transition_replacement(request["receipt_id"], "claimed", detail={})
    assert svc.ledger.replacements()[0]["status"] == "claimed"


def test_history_must_be_a_legal_path_to_the_stored_status(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    svc.reconcile(mode="report", request_replacement=True)
    (request,) = svc.ledger.replacements()
    request_id = request["receipt_id"]
    svc.ledger.transition_replacement(request_id, "claimed", detail={})
    svc.ledger.transition_replacement(request_id, "completed", detail={})
    path = tmp_path / "ops" / "replacement-requests" / f"{request_id}.json"
    done = json.loads(path.read_text())

    # A completed request edited back to pending must not become claimable again.
    path.write_text(json.dumps({**done, "status": "pending"}))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"
    assert svc.ledger.replacements(status="pending") == []
    with pytest.raises(OperationsError, match="unreadable"):
        svc.ledger.transition_replacement(request_id, "claimed", detail={})

    skipped = {**done, "history": [{**done["history"][1], "from": "pending"}]}
    path.write_text(json.dumps(skipped))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"

    missing_key = {k: v for k, v in done.items() if k != "running_image_revision"}
    path.write_text(json.dumps(missing_key))
    assert svc.ledger.replacements()[0]["status"] == "unreadable"

    path.write_text("[" * 100_000 + "]" * 100_000)
    assert svc.ledger.replacements()[0]["status"] == "unreadable"


def test_runner_holds_a_host_lock_so_a_live_claim_is_never_failed(tmp_path: Path):
    import fcntl
    import os as _os

    runner_mod = _load_runner()
    old = _request(status="claimed", updated_at="2026-01-01T00:00:00+00:00")
    client = _FakeOpsClient([], claimed=[old])
    run, _ = _fake_run("img:new", "sha256:old")
    logs = tmp_path / "logs"
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=logs,
    )
    fd = _os.open(tmp_path / "runner.lock", _os.O_RDWR | _os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(runner_mod.RunnerError, match="Another reconcile runner"):
            runner.run_once()
        assert client.updates() == []
    finally:
        _os.close(fd)
    # Once the other runner has exited, its stale claim can be recovered.
    assert runner.run_once()["stale_claims"] == ["ops-" + "a" * 20]


def test_deploy_inherits_the_host_lock_and_runtime_reference_is_validated(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    run, log = _fake_run("img:new", "sha256:old")
    seen: list[Any] = []

    def recording_run(cmd, **kwargs):
        if str(cmd[0]).endswith("deploy.sh") and "--dry-run" not in cmd:
            seen.append(kwargs.get("pass_fds"))
        return run(cmd, **kwargs)

    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=recording_run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner._wait_healthy = lambda: True  # type: ignore[method-assign]
    runner.run_once()
    assert seen and seen[0] and isinstance(seen[0][0], int)

    # The lock directory is created when missing; a path through a regular file cannot be.
    (tmp_path / "not-a-dir").write_text("")
    with pytest.raises(runner_mod.RunnerError, match="Cannot open the runner lock"):
        runner_mod.ReconcileRunner(
            client=client,
            eudorus_root=tmp_path,
            lock_file=tmp_path / "not-a-dir" / "runner.lock",
            environment="production",
            base_url="http://127.0.0.1:1",
            execute=False,
            run=run,
            log=lambda _m: None,
            log_dir=tmp_path / "logs",
        ).run_once()

    svc, _, _ = _service(
        tmp_path,
        env={
            "BEAST_HARNESS_IMAGE_REVISION": RUNNING_SHA,
            "BEAST_HARNESS_IMAGE_REFERENCE": "op://vault/item/field",
        },
    )
    report = svc.reconcile(mode="report")
    assert "op://" not in json.dumps(report)


def test_runner_rejects_a_malformed_bearer_without_echoing_it(tmp_path: Path, capsys):
    runner_mod = _load_runner()
    token_file = tmp_path / "token"
    secret = "T" * 40
    token_file.write_text(f"{secret}\nsecond-line\n")
    (tmp_path / runner_mod.DEPLOY_SCRIPT).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / runner_mod.DEPLOY_SCRIPT).write_text("#!/bin/sh\n")
    rc = runner_mod.main(
        [
            "--eudorus-root",
            str(tmp_path),
            "--operator-token-file",
            str(token_file),
            "--lock-file",
            str(tmp_path / "runner.lock"),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "malformed" in captured.err
    assert secret not in captured.err + captured.out


def test_running_build_is_checked_by_immutable_id_not_by_tag(tmp_path: Path):
    runner_mod = _load_runner()
    # The container runs sha256:old; the tag now points at the requested build. A tag lookup
    # for the revision must not certify the running container.
    run, _ = _fake_run("img:new", "sha256:old", image_revisions={"img:new": REV_NEW})
    runner = runner_mod.ReconcileRunner(
        client=_FakeOpsClient([]),
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    target = runner.model_target()
    req = _request()
    assert runner._requested_build_id(target, req) == "sha256:new"
    assert runner._runs_exactly(target, req, "sha256:new") is False


def test_reference_drift_with_the_same_revision_requests_replacement(tmp_path: Path):
    svc, _, _ = _service(
        tmp_path,
        _package(image_revision=RUNNING_SHA),
        env={
            "BEAST_HARNESS_IMAGE_REVISION": RUNNING_SHA,
            "BEAST_HARNESS_IMAGE_REFERENCE": "eudorus-beast-harness-mcp:zane-older",
        },
    )
    out = svc.reconcile(mode="report", request_replacement=True)
    assert out["replacement_needed"] is True
    assert out["replacement"]["status"] == "pending"


def test_completion_requires_the_exact_image_verified_before_the_deploy(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    # The tag moves to another image with the same revision while the deploy runs.
    ids = {"img:new": "sha256:new", "img:old": "sha256:old"}
    run, _ = _fake_run("img:new", "sha256:old", image_ids=ids, image_revisions={"img:new": REV_NEW})

    def moving_run(cmd, **kwargs):
        proc = run(cmd, **kwargs)
        if str(cmd[0]).endswith("deploy.sh") and "--dry-run" not in cmd:
            ids["img:new"] = "sha256:rebuilt"
            ids["img:rebuilt-same-rev"] = "sha256:new"
        return proc

    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=moving_run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    runner._wait_healthy = lambda: True  # type: ignore[method-assign]
    # Force the container to run the rebuilt image after the deploy.
    original = runner._running_container
    runner._running_container = lambda t: (  # type: ignore[method-assign]
        ("sha256:rebuilt", "img:new") if client.updates() else original(t)
    )
    result = runner.run_once()
    assert result["status"] == "failed"
    assert client.updates()[-1]["reason"] == "post_deploy_mismatch"


def test_reference_only_change_on_the_same_image_bytes_is_deployed_not_current(tmp_path: Path):
    runner_mod = _load_runner()
    # img:new and img:alias are the same image; the container was created from img:alias.
    ids = {"img:new": "sha256:new", "img:alias": "sha256:new"}
    run, _ = _fake_run(
        "img:new",
        "sha256:new",
        image_ids=ids,
        image_revisions={"img:new": REV_NEW, "img:alias": REV_NEW},
    )
    runner = runner_mod.ReconcileRunner(
        client=_FakeOpsClient([_request()]),
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    target = runner.model_target()
    req = _request()
    runner._running_container = lambda t: ("sha256:new", "img:alias")  # type: ignore[method-assign]
    assert runner.run_once()["action"] == "deploy"
    runner._running_container = lambda t: ("sha256:new", "img:new")  # type: ignore[method-assign]
    assert runner._runs_exactly(target, req, "sha256:new") is True


def test_stopped_container_is_never_already_current(tmp_path: Path):
    runner_mod = _load_runner()

    def run(cmd, **kwargs):
        if cmd[:3] == ["docker", "container", "inspect"]:
            out = 'false "sha256:new" "img:new"\n'
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return base(cmd, **kwargs)

    base, _ = _fake_run("img:new", "sha256:new")
    runner = runner_mod.ReconcileRunner(
        client=_FakeOpsClient([_request()]),
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    assert runner.run_once()["action"] == "deploy"


@pytest.mark.parametrize(
    "extra",
    [
        [_stmt(PLAN_NODE, "enabledDriver", "op://vault/item/password")],
        [_stmt(PLAN_NODE, "backgroundFacetDriver", "op://vault/item/password")],
        [_stmt(PLAN_NODE, "backgroundFacetDriver", "OP://Vault/Item/Field")],
    ],
)
def test_model_literals_echoed_in_drift_cannot_carry_references(tmp_path: Path, extra):
    with pytest.raises(OperationsError) as info:
        extract_deployment_contract(_active(_package(extra=extra)))
    assert "op://" not in str(info.value).lower()
    svc, _, _ = _service(tmp_path, _package(extra=extra))
    with pytest.raises(OperationsError):
        svc.reconcile(mode="report")
    assert "op://" not in json.dumps(svc.ledger.recent(10)).lower()


def test_host_value_with_a_reference_is_rejected(tmp_path: Path):
    package = _package(omit_host=("logDriver",))
    package[1].append(_stmt(PLAN_NODE, "logDriver", "op://vault/item/field"))
    with pytest.raises(OperationsError, match="logDriver"):
        extract_deployment_contract(_active(package))


async def test_driver_disabled_while_a_session_is_prepared_is_not_dispatched(tmp_path: Path):
    from beast_harness.types import CapabilityValidationError, VerifiedRepoRef

    sub = _substrate(tmp_path)
    cleaned: list[str] = []
    started: list[str] = []

    class _Verifier:
        def verify_published_ref(self, repo_url, ref, *, base_ref=None):
            # The operator disables the driver while the ref is being verified.
            sub.set_enabled_driver_allowlist(["drv-b"])
            return VerifiedRepoRef(repo_url=repo_url, requested_ref=ref, commit_sha="a" * 40)

        def materialize_worktree(self, verified, *, session_id, writable):
            return verified.model_copy(update={"local_worktree_path": str(tmp_path / "wt-1")})

        def cleanup_worktree(self, path):
            cleaned.append(path)

    async def _start_run(**_kwargs):
        started.append("drv-a")
        raise AssertionError("a disabled driver must not be dispatched")

    sub._ref_verifier = _Verifier()  # type: ignore[assignment]
    sub._resolve_driver("drv-a").start_run = _start_run  # type: ignore[attr-defined]
    with pytest.raises(CapabilityValidationError, match="disabled by the operator"):
        await sub.start(
            prompt="review",
            repo_url="https://github.com/nkllon/beast-harness",
            ref="main",
            target_endpoint_id="drv-a",
        )
    assert started == []
    assert cleaned == [str(tmp_path / "wt-1")]


async def test_driver_disabled_while_a_followup_is_prepared_is_not_dispatched(tmp_path: Path):
    from beast_harness.types import CapabilityValidationError

    sub = _substrate(tmp_path)
    sent: list[str] = []

    class _Session:
        driver_id = "drv-a"
        endpoint_id = "drv-a"
        posture = "https://nkllon.com/ontology/beast-harness#ObserveOnly"
        trace_id = None

    async def _send_followup(**_kwargs):
        sent.append("drv-a")
        raise AssertionError("a disabled driver must not take a follow-up")

    original_all = sub._all_endpoints

    async def _all_endpoints():
        eps = await original_all()
        sub.set_enabled_driver_allowlist(["drv-b"])  # disabled during discovery
        return eps

    sub._ledger.assert_followup_allowed = lambda _sid: _Session()  # type: ignore[method-assign]
    sub._all_endpoints = _all_endpoints  # type: ignore[method-assign]
    sub._resolve_driver("drv-a").send_followup = _send_followup  # type: ignore[attr-defined]
    with pytest.raises(CapabilityValidationError, match="disabled by the operator"):
        await sub.send(session_id="bh-x", prompt="again")
    assert sent == []


def test_runner_refuses_a_lock_that_is_not_the_modeled_host_lock(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    base_run, log = _fake_run("img:new", "sha256:old")

    def run(cmd, **kwargs):
        proc = base_run(cmd, **kwargs)
        if "--dry-run" in cmd:
            data = json.loads(proc.stdout)
            data["host_lock_file"] = str(tmp_path / "modeled.lock")
            proc = subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(data), stderr="")
        return proc

    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    with pytest.raises(runner_mod.RunnerError, match="not the modeled host lock"):
        runner.run_once()
    assert client.updates() == []
    assert not [c for c in log if c[0].endswith("deploy.sh") and "--dry-run" not in c]


def test_runner_records_a_refused_deploy_and_passes_the_held_lock(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    lock = tmp_path / "modeled.lock"
    base_run, log = _fake_run("img:new", "sha256:old", deploy_rc=runner_mod.DEPLOY_REFUSED_RC)
    seen_fds: list[tuple[int, ...]] = []

    def run(cmd, **kwargs):
        proc = base_run(cmd, **kwargs)
        if "--dry-run" in cmd:
            data = json.loads(proc.stdout)
            data["host_lock_file"] = str(lock)
            proc = subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(data), stderr="")
        elif str(cmd[0]).endswith("deploy.sh"):
            seen_fds.append(tuple(kwargs.get("pass_fds", ())))
            fd = int(cmd[cmd.index("--held-lock-fd") + 1])
            assert os.fstat(fd).st_ino == os.stat(lock).st_ino
        return proc

    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=lock,
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )

    def _no_wait() -> bool:
        raise AssertionError("a refused deploy changed nothing: no health wait")

    runner._wait_healthy = _no_wait  # type: ignore[method-assign]
    result = runner.run_once()
    assert result["status"] == "failed"
    assert client.updates()[-1]["reason"] == "deploy_refused"
    assert len(seen_fds) == 1
    deploy_cmd = next(c for c in log if c[0].endswith("deploy.sh") and "--dry-run" not in c)
    assert seen_fds[0] == (int(deploy_cmd[deploy_cmd.index("--held-lock-fd") + 1]),)
    # Nothing changed, so the runner did not wait for health or reconnect.
    assert client.connects == 0


def test_runner_execute_refuses_a_deploy_that_reports_no_host_lock(tmp_path: Path):
    runner_mod = _load_runner()
    stale = _request(status="claimed", updated_at="2000-01-01T00:00:00Z")
    client = _FakeOpsClient([], claimed=[stale])
    base_run, log = _fake_run("img:new", "sha256:old")

    def run(cmd, **kwargs):
        proc = base_run(cmd, **kwargs)
        if "--dry-run" in cmd:
            data = json.loads(proc.stdout)
            data.pop("host_lock_file", None)
            proc = subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(data), stderr="")
        return proc

    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )
    with pytest.raises(runner_mod.RunnerError, match="predates the modeled host lock"):
        runner.run_once()
    # Checked first: not even a stale-claim failure was written.
    assert client.updates() == []


def test_runner_refused_deploy_after_the_model_moved_is_superseded(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    run, _ = _fake_run(
        "img:new", "sha256:old", deploy_rc=runner_mod.DEPLOY_REFUSED_RC, model_after="img:newer"
    )
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        lock_file=tmp_path / "runner.lock",
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
        log_dir=tmp_path / "logs",
    )

    def _no_wait() -> bool:
        raise AssertionError("a refused deploy changed nothing: no health wait")

    runner._wait_healthy = _no_wait  # type: ignore[method-assign]
    result = runner.run_once()
    assert result["status"] == "superseded"
    assert client.updates()[-1] == {
        "request_id": "ops-" + "a" * 20,
        "status": "superseded",
        "reason": "model_moved",
        "deploy_rc": runner_mod.DEPLOY_REFUSED_RC,
    }


# --- Findings from #15 / #16 ----------------------------------------------------------------


def test_bad_modelops_url_disables_reconcile_but_not_server_start(tmp_path: Path):
    env = {
        "BEAST_HARNESS_MODELOPS_URL": "http://modelops.example.ts.net",
        "BEAST_HARNESS_MODELOPS_KEY_ID": "kid",
        "BEAST_HARNESS_MODELOPS_AUDIENCE": "aud",
    }
    svc = ReconcileService.from_substrate(_substrate(tmp_path), env=env)
    with pytest.raises(OperationsError, match="invalid configuration.*https"):
        svc.reconcile()
    for malformed in ("https://u:p@[invalid", "https://modelops.example:notaport"):
        bad = ReconcileService.from_substrate(
            _substrate(tmp_path), env={**env, "BEAST_HARNESS_MODELOPS_URL": malformed}
        )
        with pytest.raises(OperationsError, match="not a valid URL") as info:
            bad.reconcile()
        assert "u:p" not in str(info.value) and "notaport" not in str(info.value)
    assert svc.ledger.recent(1)[0]["outcome"] == "not_configured"
    # The whole app (review and peer service, /ops) still builds and serves.
    app = build_streamable_http_app(
        _substrate(tmp_path),
        auth_token=REQUESTER,
        operator_token=OPERATOR,
        ops_service=svc,
    )
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


def test_ops_metrics_labels_are_escaped(tmp_path: Path, monkeypatch):
    svc, _, _ = _service(tmp_path)
    monkeypatch.setattr(svc.ledger, "outcome_counts", lambda: {('ev"il\\', "line\nbreak"): 2})
    (line,) = [
        ln for ln in svc.prometheus_lines() if ln.startswith("beast_harness_ops_calls_recent{")
    ]
    assert line == 'beast_harness_ops_calls_recent{tool="ev\\"il\\\\",outcome="line\\nbreak"} 2'


def test_invalid_unmodeled_secret_names_are_counted_not_echoed(tmp_path: Path):
    sub = _substrate(
        tmp_path, refs={"B_KEY": REF_B_OLD, "OTHER": REF_UNMODELED, "bad name\n{x}": REF_A}
    )
    svc, _, _ = _service(tmp_path, substrate=sub)
    result = svc.reconcile(mode="report")
    drift = _by_field(result["drift"])
    assert drift["secretBinding:BEAST_HARNESS_OP_REF_OTHER"]["status"] == "unmodeled"
    invalid = drift["secretBinding:invalid-name"]
    assert invalid["status"] == "invalid_name" and invalid["count"] == 1
    assert "bad name" not in json.dumps(result)


def test_ident_validator_rejects_a_trailing_newline():
    from beast_harness.operations import _IDENT_RE, _is_ident

    assert _is_ident("pkg-1", _IDENT_RE)
    assert not _is_ident("pkg-1\n", _IDENT_RE)


def test_runner_malformed_dry_run_json_is_a_runner_error_without_echo():
    runner_mod = _load_runner()
    for bad in ('{"docker_run_args": [SECRET', "[1, 2]", ""):
        with pytest.raises(runner_mod.RunnerError) as info:
            runner_mod.parse_deploy_dry_run(bad)
        assert "SECRET" not in str(info.value)
        assert info.value.__cause__ is None


def test_metrics_needs_a_bearer_and_accepts_a_scrape_only_token(tmp_path: Path):
    scrape = "metrics-token-" + "m" * 32
    app = build_streamable_http_app(
        _substrate(tmp_path), auth_token=REQUESTER, metrics_token=scrape
    )
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401
        ok = client.get("/metrics", headers={"Authorization": f"Bearer {scrape}"})
        assert ok.status_code == 200 and "beast_harness_up 1" in ok.text
        as_requester = client.get("/metrics", headers={"Authorization": f"Bearer {REQUESTER}"})
        assert as_requester.status_code == 200
        # The scrape token opens /metrics only, never the requester MCP endpoint.
        scrape_on_mcp = {**_MCP_HEADERS, "Authorization": f"Bearer {scrape}"}
        assert client.post("/mcp", json=_INIT, headers=scrape_on_mcp).status_code == 401
        assert client.get("/healthz").status_code == 200
    public = build_streamable_http_app(
        _substrate(tmp_path), auth_token=REQUESTER, metrics_public=True
    )
    with TestClient(public) as client:
        assert client.get("/metrics").status_code == 200
    with pytest.raises(ValueError, match="metrics token"):
        build_streamable_http_app(_substrate(tmp_path), auth_token=REQUESTER, metrics_token="x")
    for same in (REQUESTER, OPERATOR):
        with pytest.raises(ValueError, match="metrics token must differ"):
            build_streamable_http_app(
                _substrate(tmp_path),
                auth_token=REQUESTER,
                operator_token=OPERATOR,
                metrics_token=same,
            )
    from beast_harness.secrets import SCRUBBED_DRIVER_ENV_KEYS

    assert {"BEAST_HARNESS_METRICS_TOKEN", "BEAST_HARNESS_METRICS_TOKEN_FILE"} <= (
        SCRUBBED_DRIVER_ENV_KEYS
    )


@pytest.mark.asyncio
async def test_ops_tools_never_occupy_the_default_thread_pool(tmp_path: Path):
    import asyncio
    import threading

    from beast_harness import mcp_server

    svc, _, _ = _service(tmp_path)
    release = threading.Event()
    seen: list[str] = []

    def slow_reconcile(**_kwargs):
        seen.append(threading.current_thread().name)
        release.wait(5)
        return {"ok": True}

    svc.reconcile = slow_reconcile  # type: ignore[method-assign]
    ops = mcp_server.build_ops_mcp_server(svc)
    calls = [
        asyncio.create_task(ops.call_tool("harness_reconcile", {}))
        for _ in range(mcp_server.OPS_MAX_WORKERS + 3)
    ]
    try:
        await asyncio.sleep(0.2)
        # The default pool stays free: a to_thread call (what peer_inbox uses) runs at once.
        name = await asyncio.wait_for(
            asyncio.to_thread(lambda: threading.current_thread().name), 1.0
        )
        assert not name.startswith("bh-ops")
        assert seen and all(n.startswith("bh-ops") for n in seen)
        assert len(seen) <= mcp_server.OPS_MAX_WORKERS
    finally:
        release.set()
        await asyncio.gather(*calls)
