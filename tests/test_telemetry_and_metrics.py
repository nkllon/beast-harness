"""Tests for worktree hardening, driver timeouts/fencing, and OTLP/Prometheus telemetry."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from beast_harness.drivers.antigravity_driver import AntigravitySdkDriver
from beast_harness.drivers.claude_driver import ClaudeSdkDriver
from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server, build_streamable_http_app
from beast_harness.ref_verifier import PublishedRefVerifier, _sanitize_git_stderr
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import (
    METRICS,
    flush_spans,
    render_prometheus_metrics,
    sanitize_attributes,
    start_span,
)
from beast_harness.types import (
    ExecutionPosture,
    RefVerificationError,
    RunState,
)


def _init_git_repo_with_two_commits(tmp_path: Path) -> tuple[Path, str, str]:
    remote = tmp_path / "remote.git"
    work = tmp_path / "work"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(remote), str(work)], check=True, capture_output=True)
    for key, val in (("user.name", "Test"), ("user.email", "test@example.com")):
        subprocess.run(
            ["git", "-C", str(work), "config", key, val], check=True, capture_output=True
        )
    (work / "README.md").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "base"], check=True, capture_output=True
    )
    base_sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (work / "README.md").write_text("base\nhead\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "head"], check=True, capture_output=True
    )
    head_sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(
        ["git", "-C", str(work), "push", "origin", "HEAD"], check=True, capture_output=True
    )
    return remote, base_sha, head_sha


def test_ref_verifier_normalizes_urls_and_redacts_stderr(tmp_path: Path) -> None:
    token = "ghp_superSecretTokenValue123456"
    b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    raw_stderr = (
        f"fatal: Authentication failed for 'https://user:{token}@github.com/org/repo.git'\n"
        f"AUTHORIZATION: basic {b64}"
    )
    sanitized = _sanitize_git_stderr(raw_stderr, secret_values=(token, b64))
    assert token not in sanitized
    assert b64 not in sanitized
    assert "[REDACTED]" in sanitized

    verifier = PublishedRefVerifier(worktree_root=tmp_path / "wt")
    p1 = verifier._bare_cache_path("https://github.com/energration/eudorus.git")
    p2 = verifier._bare_cache_path("https://github.com/energration/eudorus")
    p3 = verifier._bare_cache_path("HTTPS://GITHUB.COM/energration/eudorus/")
    assert p1 == p2 == p3


def test_ref_verifier_concurrent_flock_and_stale_lock_recovery(tmp_path: Path) -> None:
    METRICS.reset()
    remote, base_sha, head_sha = _init_git_repo_with_two_commits(tmp_path)
    verifier = PublishedRefVerifier(worktree_root=tmp_path / "wt")
    verified = verifier.verify_published_ref(str(remote), head_sha, base_ref=base_sha)

    # Plant a stale shallow.lock to verify automatic cleanup under exclusive flock
    cache_dir = verifier._bare_cache_dir(str(remote))
    (cache_dir / "shallow.lock").write_text("stale", encoding="utf-8")

    def _materialize(idx: int) -> Path:
        ref = verifier.materialize_readonly_worktree(verified, session_id=f"bh-seat-{idx}")
        assert ref.local_worktree_path is not None
        wt = Path(ref.local_worktree_path)
        diff = subprocess.run(
            ["git", "-C", str(wt), "diff", "--stat", f"{base_sha}..{head_sha}"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "README.md" in diff.stdout
        return wt

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        paths = list(pool.map(_materialize, range(4)))
    assert len(paths) == 4
    metrics_text = render_prometheus_metrics()
    assert 'beast_harness_worktree_fetch_total{result="success",reason="ok"}' in metrics_text
    assert 'beast_harness_worktree_fetch_total{result="cache_hit",reason="ok"}' in metrics_text

    for wt in paths:
        verifier.cleanup_worktree(wt)

    # Corrupt cache recovery test: break HEAD and verify auto-recovery succeeds
    (cache_dir / "HEAD").write_text("not-a-valid-head", encoding="utf-8")
    (cache_dir / "objects").rename(cache_dir / "objects_broken")
    recovered_ref = verifier.materialize_readonly_worktree(verified, session_id="bh-recovered")
    assert recovered_ref.local_worktree_path is not None
    verifier.cleanup_worktree(recovered_ref.local_worktree_path)


def test_ref_verifier_surfaces_stderr_on_failure(tmp_path: Path) -> None:
    verifier = PublishedRefVerifier(worktree_root=tmp_path / "wt")
    with pytest.raises(RefVerificationError) as exc_info:
        verifier.verify_published_ref(str(tmp_path / "nonexistent-repo.git"), "HEAD")
    assert "stderr:" in str(exc_info.value)


def test_antigravity_repo_free_disables_filesystem_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    try:
        from google import antigravity as agy
    except ImportError:
        pytest.skip("google-antigravity not installed in local test venv")

    drv = AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "fake-gem-key"}),
        state_root=tmp_path / "agy",
    )
    cfg_free = drv.build_local_agent_config(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
        api_key="fake-gem-key",
    )
    assert list(cfg_free.capabilities.enabled_tools) == [agy.BuiltinTools.FINISH]

    cfg_wt = drv.build_local_agent_config(
        workspace_path=str(tmp_path),
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
        api_key="fake-gem-key",
    )
    assert agy.BuiltinTools.VIEW_FILE in cfg_wt.capabilities.enabled_tools
    assert agy.BuiltinTools.EDIT_FILE not in cfg_wt.capabilities.enabled_tools


@pytest.mark.asyncio
async def test_antigravity_background_timeout_enforced_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    METRICS.reset()

    class _SlowResponse:
        def __init__(self) -> None:
            self.cancelled = False

        async def text(self) -> str:
            await asyncio.sleep(5.0)
            return "too late"

        async def cancel(self) -> None:
            self.cancelled = True

    class _FakeAgent:
        conversation_id = "conv-timeout-1"

        def __init__(self, config: Any) -> None:
            self.config = config
            self.resp = _SlowResponse()

        async def __aenter__(self) -> _FakeAgent:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def chat(self, prompt: str) -> _SlowResponse:
            return self.resp

    import sys
    import types

    fake_agy = types.SimpleNamespace(Agent=_FakeAgent)
    fake_google = types.ModuleType("google")
    fake_google.antigravity = fake_agy  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.antigravity", fake_agy)

    drv = AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "fake-gem-key"}),
        state_root=tmp_path / "agy",
    )
    monkeypatch.setattr(
        drv,
        "build_local_agent_config",
        lambda **kwargs: types.SimpleNamespace(response_schema=None),
    )
    active = drv._spawn_turn(
        provisional_id="agy-bg-1",
        run_id="agy-bg-1-run-1",
        save_dir=tmp_path / "agy" / "agy-bg-1",
        resume_conv_id=None,
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"background": True, "turn_timeout_seconds": 0.15},
        prompt="slow prompt",
    )
    res = await asyncio.wait_for(active.task, timeout=2.0)
    assert res.state == RunState.ERROR
    assert res.driver_phase == "timed_out"
    assert res.error_detail is not None and "timed out" in res.error_detail.lower()
    assert 'beast_harness_driver_retries_total{endpoint="antigravity-sdk",reason="timeout"}' in (
        render_prometheus_metrics()
    )


@pytest.mark.asyncio
async def test_claude_background_timeout_and_live_429_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    METRICS.reset()
    import sys
    import types

    class _AssistantMessage:
        def __init__(self, content: list[Any]) -> None:
            self.content = content

    class _TextBlock:
        def __init__(self, text: str) -> None:
            self.text = text

    class _ToolUseBlock:
        def __init__(self, id: str, name: str) -> None:
            self.id = id
            self.name = name

    class _ResultMessage:
        session_id = "claude-s1"
        result = ""
        structured_output = None
        is_error = False

    class _FakeOptions:
        def __init__(self, **kwargs: Any) -> None:
            self.env = kwargs.get("env", {})
            self.stderr = kwargs.get("stderr")

    async def _hanging_query(*, prompt: str, options: Any) -> Any:
        if options.stderr:
            options.stderr("HTTP 429 rate_limit_error retrying with sk-ant-secret-xyz")
        await asyncio.sleep(5.0)
        yield _ResultMessage()

    fake_cas = types.SimpleNamespace(
        AssistantMessage=_AssistantMessage,
        TextBlock=_TextBlock,
        ToolUseBlock=_ToolUseBlock,
        ResultMessage=_ResultMessage,
        ClaudeAgentOptions=_FakeOptions,
        PermissionResultAllow=lambda: None,
        PermissionResultDeny=lambda **kw: kw,
        query=_hanging_query,
    )
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", fake_cas)

    drv = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-ant-secret-xyz"}),
        state_root=tmp_path / "claude",
        base_env={"PATH": "/usr/bin:/bin"},
    )
    # Bypass isolated transport check since fake _hanging_query has no transport param
    drv._base_env = None

    initial = await drv._launch_query(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"background": True, "turn_timeout_seconds": 0.25},
        prompt="review this",
    )
    assert initial.state == RunState.RUNNING
    await asyncio.sleep(0.05)

    from datetime import UTC, datetime

    from beast_harness.types import SessionRecord

    now = datetime.now(UTC)
    sess = SessionRecord(
        session_id="bh-test-claude",
        endpoint_id="claude-sdk",
        driver_id="claude-sdk",
        native_agent_id=initial.native_agent_id,
        latest_run_id=initial.run_id,
        status=RunState.RUNNING,
        created_at=now,
        updated_at=now,
    )
    mid = await drv.poll_run(session=sess)
    assert mid.state == RunState.RUNNING
    assert mid.driver_phase == "retrying_429"
    assert mid.driver_diagnostics.get("retry_count", 0) >= 1
    assert mid.driver_diagnostics.get("last_http_status") == 429
    # Verify secret redaction in live stderr tail
    assert all(
        "sk-ant-secret-xyz" not in line for line in mid.driver_diagnostics.get("stderr_tail", [])
    )

    final = await drv.wait_run(session=sess, timeout_seconds=2.0)
    assert final.state == RunState.ERROR
    assert final.driver_phase == "timed_out"
    assert final.error_detail is not None and "timed out" in final.error_detail.lower()
    assert "sk-ant-secret-xyz" not in final.error_detail
    metrics = render_prometheus_metrics()
    assert (
        'beast_harness_driver_retries_total{endpoint="claude-sdk",reason="rate_limit_429"}'
        in metrics
    )
    assert 'beast_harness_driver_retries_total{endpoint="claude-sdk",reason="timeout"}' in metrics


@pytest.mark.asyncio
async def test_metrics_endpoint_and_otlp_metadata_only_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    METRICS.reset()
    received_payloads: list[dict[str, Any]] = []

    class _OtlpHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received_payloads.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: Any) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _OtlpHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        for proxy_var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
            monkeypatch.delenv(proxy_var, raising=False)
        monkeypatch.setenv("BEAST_HARNESS_OTLP_ENDPOINT", f"http://127.0.0.1:{port}/v1/traces")
        monkeypatch.setenv("BEAST_HARNESS_OTLP_SERVICE_NAME", "beast-harness-test")

        # Verify metadata-only attribute sanitization strips prompt/secret keys
        cleaned = sanitize_attributes(
            {
                "endpoint_id": "claude-sdk",
                "prompt": "SECRET_PROMPT_DO_NOT_EXPORT",
                "api_key": "sk-secret",
                "repo_url": "https://user:pass@github.com/energration/eudorus.git",
            }
        )
        assert "prompt" not in cleaned
        assert "api_key" not in cleaned
        assert cleaned["repo_url"] == "https://github.com/energration/eudorus.git"

        with start_span(
            "harness_start",
            attributes={"endpoint_id": "claude-sdk", "prompt": "SECRET_PROMPT_DO_NOT_EXPORT"},
        ) as sp:
            trace_id = sp.trace_id
        assert flush_spans(timeout=3.0)
        assert received_payloads
        raw_blob = json.dumps(received_payloads)
        assert trace_id in raw_blob
        assert "SECRET_PROMPT_DO_NOT_EXPORT" not in raw_blob

        # Verify unauthenticated /metrics endpoint on Streamable HTTP ASGI app
        substrate = HarnessSubstrate(
            ledger=SessionLedger(tmp_path / "sessions.db"),
            ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
            drivers=[],
        )
        app = build_streamable_http_app(
            substrate,
            auth_token="secret-bearer-token",
            allowed_hosts=["127.0.0.1:*", "localhost:*"],
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8127"
        ) as client:
            resp = await client.get("/metrics")
            assert resp.status_code == 200
            assert "beast_harness_up 1" in resp.text
            assert "beast_harness_worktree_fetch_total" in resp.text
            assert "beast_harness_sessions_active" in resp.text
            assert "beast_harness_driver_turn_duration_seconds" in resp.text
            assert "beast_harness_driver_retries_total" in resp.text
            assert "secret-bearer-token" not in resp.text

        # Verify MCP error payload includes trace_id
        mcp = build_mcp_server(substrate)
        res = await mcp.call_tool("harness_status", {"session_id": "bh-does-not-exist"})
        blocks = getattr(res, "content", res)
        raw_text = (
            blocks[0].text
            if isinstance(blocks, (list, tuple)) and blocks and hasattr(blocks[0], "text")
            else str(blocks)
        )
        parsed = json.loads(raw_text)
        assert parsed["ok"] is False
        assert isinstance(parsed.get("trace_id"), str) and len(parsed["trace_id"]) == 32
    finally:
        server.shutdown()
        server.server_close()
