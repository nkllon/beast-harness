"""Operator reconcile (#10): ModelOps reader, drift, in-place apply, receipts, /ops/mcp gating."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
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


def _package(
    *,
    image_revision: str = MODEL_SHA,
    image_reference: str = "eudorus-beast-harness-mcp:zane-06149b3",
    drivers: tuple[str, ...] = ("drv-a", "drv-b"),
    extra: list[dict[str, Any]] | None = None,
    status: str = "ACTIVE",
    ref_a: str = REF_A,
) -> list[Any]:
    statements = [
        _stmt(PLAN_NODE, "vaultName", "energration"),
        _stmt(PLAN_NODE, "imageReference", image_reference),
        _stmt(PLAN_NODE, "imageRevision", image_revision),
        _stmt(PLAN_NODE, "hostPort", "8127"),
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
        "source_commit": "c0ffee",
        "manifest_digest": "d1g3st",
        "target_graph_id": TARGET_GRAPH_ID,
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

    pending = svc.replacements(status="pending")["replacements"]
    assert [r["receipt_id"] for r in pending] == [req_id]
    with pytest.raises(OperationsError, match="cannot move from pending to completed"):
        svc.update_replacement(request_id=req_id, status="completed")
    svc.update_replacement(request_id=req_id, status="claimed", note="deploying")
    done = svc.update_replacement(request_id=req_id, status="completed", note="rc=0")
    assert done["replacement"]["status"] == "completed"
    assert [h["to"] for h in done["replacement"]["history"]] == ["claimed", "completed"]
    with pytest.raises(OperationsError):
        svc.update_replacement(request_id="../../etc/passwd", status="claimed")


def test_every_call_leaves_a_private_receipt_without_secrets(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    svc.reconcile(mode="apply", note="operator check; token=abc\n")
    with pytest.raises(OperationsError):
        svc.reconcile(mode="bogus")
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
        ("harness_reconcile", "ok"),
        ("harness_reconcile", "error"),
        ("harness_ops_receipts", "ok"),
        ("ops_endpoint", "denied"),
    ]
    assert "\n" not in lines[0]["note"]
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
        denied = [r for r in svc.ledger.recent(10) if r["outcome"] == "denied"]
        # "missing_bearer" once, "bad_bearer" once: the repeat within a minute is counted.
        assert sorted(r["reason"] for r in denied) == ["bad_bearer", "missing_bearer"]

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

        metrics = client.get("/metrics").text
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
    def __init__(self, pending: list[dict[str, Any]]) -> None:
        self.pending = pending
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.connects = 0

    def connect(self) -> None:
        self.connects += 1

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((tool, arguments))
        if tool == "harness_ops_replacements":
            return {"ok": True, "replacements": self.pending}
        return {"ok": True}


def _fake_run(model_image: str, running_image: str, deploy_rc: int = 0):
    log: list[list[str]] = []

    def run(cmd, **kwargs):
        log.append(list(cmd))
        if cmd[0] == "docker":
            return subprocess.CompletedProcess(cmd, 0, stdout=running_image + "\n", stderr="")
        if "--dry-run" in cmd:
            out = json.dumps(
                {
                    "receipt": {"package_id": "pkg-1", "source_commit": "c0ffee"},
                    "docker_run_args": ["docker", "run", "-d", "--name", "harness", model_image],
                }
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, deploy_rc, stdout="", stderr="")

    return run, log


def _request(image: str = "img:new") -> dict[str, Any]:
    return {
        "receipt_id": "ops-" + "a" * 20,
        "package_id": "pkg-1",
        "expected_image_reference": image,
        "status": "pending",
    }


@pytest.mark.parametrize(
    ("model_image", "running", "request_image", "expected"),
    [
        ("img:new", "img:old", "img:new", "deploy"),
        ("img:new", "img:new", "img:new", "already_current"),
        ("img:newer", "img:old", "img:new", "superseded"),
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
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=False,
        run=run,
        log=lambda _m: None,
    )
    result = runner.run_once()
    assert result["action"] == expected
    assert result["executed"] is False
    assert [c[0] for c in client.calls] == ["harness_ops_replacements"]
    assert all("--dry-run" in c or c[0] == "docker" for c in log)


def test_runner_execute_claims_deploys_through_eudorus_path_and_records_outcome(tmp_path: Path):
    runner_mod = _load_runner()
    client = _FakeOpsClient([_request()])
    run, log = _fake_run("img:new", "img:old", deploy_rc=0)
    runner = runner_mod.ReconcileRunner(
        client=client,
        eudorus_root=tmp_path,
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run,
        log=lambda _m: None,
    )
    runner._wait_healthy = lambda: True  # type: ignore[method-assign]
    result = runner.run_once()
    assert result["status"] == "completed"
    deploys = [c for c in log if c[0].endswith("beast-harness-zane-deploy.sh")]
    assert deploys[-1] == [
        str(tmp_path / "ops/beast-harness/zane/beast-harness-zane-deploy.sh"),
        "--environment",
        "production",
    ]
    updates = [a["status"] for t, a in client.calls if t == "harness_ops_update_replacement"]
    assert updates == ["claimed", "completed"]
    assert client.connects == 1

    failing = _FakeOpsClient([_request()])
    run_fail, _ = _fake_run("img:new", "img:old", deploy_rc=3)
    runner_fail = runner_mod.ReconcileRunner(
        client=failing,
        eudorus_root=tmp_path,
        environment="production",
        base_url="http://127.0.0.1:1",
        execute=True,
        run=run_fail,
        log=lambda _m: None,
    )
    runner_fail._wait_healthy = lambda: True  # type: ignore[method-assign]
    assert runner_fail.run_once()["status"] == "failed"


def test_runner_mcp_body_parser_handles_sse_and_json():
    runner_mod = _load_runner()
    sse = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}\n\n'
    assert runner_mod._parse_mcp_body(sse, "text/event-stream")["result"] == {"ok": 1}
    assert runner_mod._parse_mcp_body(b'{"id":1,"result":{}}', "application/json")["id"] == 1


def test_denied_receipts_are_throttled_per_peer_and_counted(tmp_path: Path):
    svc, _, _ = _service(tmp_path)
    assert svc.record_denied(peer="p1", reason="bad_bearer", now=100.0) is not None
    for i in range(5):
        assert svc.record_denied(peer="p1", reason="bad_bearer", now=101.0 + i) is None
    assert svc.record_denied(peer="p2", reason="bad_bearer", now=102.0) is not None
    later = svc.record_denied(peer="p1", reason="bad_bearer", now=161.0)
    assert later is not None and later["suppressed_since_last"] == 5


def test_recent_reads_only_the_tail_of_a_large_ledger(tmp_path: Path):
    ledger = OpsReceiptLedger(tmp_path / "ops")
    for i in range(3000):
        ledger.append(
            {"receipt_id": f"ops-{i:020x}", "tool": "t", "outcome": "ok", "pad": "x" * 200}
        )
    recent = ledger.recent(200)
    assert len(recent) == 200
    assert recent[0]["receipt_id"] == f"ops-{2999:020x}"
