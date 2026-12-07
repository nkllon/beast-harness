"""Tests for Streamable HTTP MCP bearer auth, /healthz, and GitHub token git env."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_streamable_http_app
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.secrets import OnePasswordSecretProvider
from beast_harness.substrate import HarnessSubstrate, _scrub_driver_base_env


def _make_empty_substrate(tmp_path: Path) -> HarnessSubstrate:
    return HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
    )


def test_streamable_http_fails_closed_without_auth_token(tmp_path: Path):
    substrate = _make_empty_substrate(tmp_path)
    with pytest.raises(ValueError, match="requires an auth token"):
        build_streamable_http_app(substrate, auth_token=None, allow_unauthenticated=False)


def test_streamable_http_healthz_bearer_auth_and_mcp_initialize(tmp_path: Path):
    substrate = _make_empty_substrate(tmp_path)
    token = "test-bearer-secret-token-123"
    app = build_streamable_http_app(
        substrate,
        auth_token=token,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver", "100.67.155.96:8127"],
    )

    with TestClient(app, base_url="http://100.67.155.96:8127") as client:
        # 1. /healthz is unauthenticated
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["ok"] is True
        assert health.json()["service"] == "beast-harness-mcp"

        # 2. /mcp rejects missing or wrong bearer token
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        }
        mcp_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        unauth = client.post("/mcp", json=init_payload, headers=mcp_headers)
        assert unauth.status_code == 401
        assert unauth.headers.get("www-authenticate") == "Bearer"

        wrong = client.post(
            "/mcp",
            json=init_payload,
            headers={**mcp_headers, "Authorization": "Bearer wrong-token"},
        )
        assert wrong.status_code == 401

        # 3. Valid bearer token initializes MCP session and calls harness_discover
        authed_headers = {**mcp_headers, "Authorization": f"Bearer {token}"}
        init_resp = client.post("/mcp", json=init_payload, headers=authed_headers)
        assert init_resp.status_code == 200
        session_id = init_resp.headers.get("mcp-session-id")
        assert session_id

        call_resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "harness_discover", "arguments": {}},
            },
            headers={**authed_headers, "mcp-session-id": session_id},
        )
        assert call_resp.status_code == 200
        raw_text = call_resp.text
        if raw_text.startswith("event:"):
            data_lines = [
                line[len("data:") :].strip()
                for line in raw_text.splitlines()
                if line.startswith("data:")
            ]
            rpc_body = json.loads(data_lines[-1])
        else:
            rpc_body = call_resp.json()
        tool_text = rpc_body["result"]["content"][0]["text"]
        tool_payload = json.loads(tool_text)
        assert tool_payload["ok"] is True
        assert tool_payload["endpoints"] == []


def test_ref_verifier_github_token_git_env_and_worktree_root_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    wt_root = tmp_path / "custom-wt"
    monkeypatch.setenv("BEAST_HARNESS_WORKTREE_ROOT", str(wt_root))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)

    verifier = PublishedRefVerifier()
    assert verifier.worktree_root == wt_root

    env_without = verifier._git_env()
    assert env_without["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_CONFIG_COUNT" not in env_without

    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_test_token")
    env_with = verifier._git_env()
    assert env_with["GIT_CONFIG_COUNT"] == "1"
    assert env_with["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    expected_b64 = base64.b64encode(b"x-access-token:ghp_secret_test_token").decode("ascii")
    assert env_with["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: basic {expected_b64}"


def test_onepassword_secret_provider_non_consuming_caching_and_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    call_log = tmp_path / "op_calls.log"
    fake_op = tmp_path / "fake-op"
    fake_op.write_text(
        f"""#!{sys.executable}
import os
import pathlib
import sys

pathlib.Path({str(call_log)!r}).open("a").write(" ".join(sys.argv[1:]) + "\\n")
assert os.environ.get("OP_SERVICE_ACCOUNT_TOKEN") == "ops_fake_sa_token"
ref = sys.argv[-1]
if ref == "op://energration/[AKV] casper-anthropic-api-key/password":
    sys.stdout.write("sk-ant-from-1p")
elif ref == "op://energration/[AKV] eudorus-gh-cli-token/password":
    sys.stdout.write("ghp_from_1p")
else:
    sys.exit(1)
"""
    )
    fake_op.chmod(fake_op.stat().st_mode | stat.S_IXUSR)

    token_file = tmp_path / "op_token"
    token_file.write_text("ops_fake_sa_token\n", encoding="utf-8")

    env_map = {
        "OP_SERVICE_ACCOUNT_TOKEN_FILE": str(token_file),
        "BEAST_HARNESS_OP_BINARY": str(fake_op),
        "BEAST_HARNESS_OP_REF_ANTHROPIC_API_KEY": (
            "op://energration/[AKV] casper-anthropic-api-key/password"
        ),
        "BEAST_HARNESS_OP_REF_GITHUB_TOKEN": "op://energration/[AKV] eudorus-gh-cli-token/password",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    provider = OnePasswordSecretProvider.from_env(env_map)
    assert provider is not None

    # Non-consuming has_secret must NOT invoke op
    assert provider.has_secret("ANTHROPIC_API_KEY") is True
    assert provider.has_secret("MISSING_KEY") is False
    assert not call_log.exists()

    # get_secret invokes op once and caches in memory
    assert provider.get_secret("ANTHROPIC_API_KEY") == "sk-ant-from-1p"
    assert provider.get_secret("ANTHROPIC_API_KEY") == "sk-ant-from-1p"
    assert len(call_log.read_text().splitlines()) == 1

    # PublishedRefVerifier resolves GITHUB_TOKEN via SecretProvider and strips OP token
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_should_not_leak_to_git")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    verifier = PublishedRefVerifier(tmp_path / "wt", secrets=provider)
    git_env = verifier._git_env()
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in git_env
    expected_b64 = base64.b64encode(b"x-access-token:ghp_from_1p").decode("ascii")
    assert git_env["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: basic {expected_b64}"

    # Child driver env scrubbing strips OP token, MCP token, and OP_REF mappings
    scrubbed = _scrub_driver_base_env(
        {
            **env_map,
            "OP_SERVICE_ACCOUNT_TOKEN": "ops_leak",
            "BEAST_HARNESS_MCP_AUTH_TOKEN": "mcp_leak",
            "HOME": "/var/lib/beast-harness/home",
        }
    )
    assert scrubbed is not None
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in scrubbed
    assert "OP_SERVICE_ACCOUNT_TOKEN_FILE" not in scrubbed
    assert "BEAST_HARNESS_MCP_AUTH_TOKEN" not in scrubbed
    assert "BEAST_HARNESS_OP_REF_ANTHROPIC_API_KEY" not in scrubbed
    assert scrubbed["HOME"] == "/var/lib/beast-harness/home"
