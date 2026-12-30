"""Tests for worktree hardening, driver timeouts/fencing, and OTLP/Prometheus telemetry."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from beast_harness.drivers.antigravity_driver import AntigravitySdkDriver, _classify_agy_error
from beast_harness.drivers.claude_driver import ClaudeSdkDriver, _classify_claude_stderr_retry
from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server, build_streamable_http_app
from beast_harness.ref_verifier import (
    PublishedRefVerifier,
    _classify_git_error,
    _sanitize_git_stderr,
)
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import (
    METRICS,
    MetricsRegistry,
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
    assert 'beast_harness_driver_retries_total{endpoint="antigravity-sdk",reason="timeout"} 1' in (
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
        'beast_harness_driver_retries_total{endpoint="claude-sdk",reason="rate_limit_429"} 1'
        in metrics
    )
    assert 'beast_harness_driver_retries_total{endpoint="claude-sdk",reason="timeout"} 1' in metrics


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

        # Verify bearer-gated /metrics endpoint on Streamable HTTP ASGI app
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
            assert (await client.get("/metrics")).status_code == 401
            resp = await client.get(
                "/metrics", headers={"Authorization": "Bearer secret-bearer-token"}
            )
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


def test_bare_cache_recovery_refuses_rmtree_with_live_worktree(tmp_path: Path) -> None:
    verifier = PublishedRefVerifier(tmp_path / "wt")
    cache_dir = tmp_path / "wt" / ".bare-cache" / "deadbeef0123456789ab.git"
    wt_dir = tmp_path / "wt" / "sessions" / "bh-live-session"
    wt_dir.mkdir(parents=True)
    # Create a corrupt bare cache (missing HEAD/objects) that still registers a live worktree
    admin_dir = cache_dir / "worktrees" / "bh-live-session"
    admin_dir.mkdir(parents=True)
    (admin_dir / "gitdir").write_text(str(wt_dir / ".git") + "\n", encoding="utf-8")

    env, _ = verifier._git_env_and_secrets()
    assert verifier._has_live_worktrees_locked(cache_dir, env) is True
    assert verifier._attempt_cache_recovery_locked(cache_dir, env) is False
    assert cache_dir.exists()
    with pytest.raises(RefVerificationError, match="live linked worktrees"):
        verifier._ensure_bare_cache_locked(cache_dir, env)

    # Also fail closed if gitdir file is missing/unreadable inside worktrees/
    (admin_dir / "gitdir").unlink()
    assert verifier._has_live_worktrees_locked(cache_dir, env) is True


def test_validate_safe_repo_url_rejects_query_string_credentials() -> None:
    from beast_harness.ref_verifier import _validate_safe_repo_url

    with pytest.raises(RefVerificationError, match="Query strings"):
        _validate_safe_repo_url(
            "https://github.com/energration/eudorus.git?token=ghp_1234567890abcd"
        )


def test_materialize_worktree_refetches_head_after_base_triggers_rebuild(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(repo)], check=True, capture_output=True)
    src = tmp_path / "src"
    subprocess.run(["git", "clone", str(repo), str(src)], check=True, capture_output=True)
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    (src / "a.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src), "add", "a.txt"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(src), "commit", "-m", "c1"], check=True, env=git_env)
    base_sha = subprocess.run(
        ["git", "-C", str(src), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (src / "a.txt").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(src), "commit", "-am", "c2"], check=True, env=git_env)
    head_sha = subprocess.run(
        ["git", "-C", str(src), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(["git", "-C", str(src), "push", "origin", "HEAD"], check=True, env=git_env)

    verifier = PublishedRefVerifier(tmp_path / "wt")
    verified = verifier.verify_published_ref(str(repo), head_sha, base_ref=base_sha)

    real_fetch = verifier._fetch_sha_locked
    triggered = {"done": False}

    def _fetch_with_base_rebuild(
        cache_dir: Path,
        cleaned_url: str,
        sha: str,
        *,
        env: dict[str, str],
        secret_values: Any,
        timeout: float = 120.0,
    ) -> bool:
        if sha == base_sha and not triggered["done"]:
            triggered["done"] = True
            # Simulate a cache rebuild while fetching base_sha (wiping head_sha)
            import shutil

            shutil.rmtree(cache_dir)
            verifier._ensure_bare_cache_locked(cache_dir, env)
            real_fetch(
                cache_dir,
                cleaned_url,
                sha,
                env=env,
                secret_values=secret_values,
                timeout=timeout,
            )
            return True
        return real_fetch(
            cache_dir,
            cleaned_url,
            sha,
            env=env,
            secret_values=secret_values,
            timeout=timeout,
        )

    monkeypatch.setattr(verifier, "_fetch_sha_locked", _fetch_with_base_rebuild)
    mat = verifier.materialize_worktree(verified, session_id="bh-rebuild-test")
    assert mat.local_worktree_path is not None
    assert (Path(mat.local_worktree_path) / "a.txt").read_text(encoding="utf-8") == "v2\n"


@pytest.mark.asyncio
async def test_codex_and_kiro_stderr_line_framing_redacts_split_secrets() -> None:
    from beast_harness.drivers.codex_driver import _CodexJsonRpcConnection
    from beast_harness.drivers.kiro_driver import _KiroStreamProcess
    from beast_harness.telemetry import redact_secrets

    secret = "sk-super-secret-split-token-123456"
    assert "[REDACTED]" in redact_secrets(f"Bearer {secret}", [secret])
    assert secret not in redact_secrets(f"Bearer {secret}", [secret])

    # Simulate a subprocess stderr stream where the secret is split across two read() chunks
    class _ChunkedStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, _n: int) -> bytes:
            if not self._chunks:
                return b""
            return self._chunks.pop(0)

        async def readline(self) -> bytes:
            await asyncio.sleep(0.05)
            return b""

    class _FakeProc:
        def __init__(self, chunks: list[bytes]) -> None:
            self.stdin = None
            self.stdout = _ChunkedStream([])
            self.stderr = _ChunkedStream(chunks)
            self.returncode = 0
            self.pid = 0

        async def wait(self) -> int:
            return 0

    half = len(secret) // 2
    chunks = [f"error auth={secret[:half]}".encode(), f"{secret[half:]} failed\n".encode()]

    codex_conn = _CodexJsonRpcConnection(
        _FakeProc(chunks),  # type: ignore[arg-type]
        posture=ExecutionPosture.OBSERVE_ONLY,
        secret_values=[secret],
    )
    await asyncio.sleep(0.1)
    assert codex_conn.stderr_tail
    assert all(secret not in line for line in codex_conn.stderr_tail)
    assert any("[REDACTED]" in line for line in codex_conn.stderr_tail)
    await codex_conn.close()

    kiro_proc = _KiroStreamProcess(
        _FakeProc(chunks),  # type: ignore[arg-type]
        provisional_session_id="kiro-test-1",
        secret_values=[secret],
    )
    await asyncio.sleep(0.1)
    assert kiro_proc.stderr_tail
    assert all(secret not in line for line in kiro_proc.stderr_tail)
    assert any("[REDACTED]" in line for line in kiro_proc.stderr_tail)
    await kiro_proc.close(terminate=False)


def test_otlp_exporter_survives_malformed_endpoint() -> None:
    from beast_harness.telemetry import _OtlpSpanExporter, resolve_otlp_endpoint

    assert resolve_otlp_endpoint({"BEAST_HARNESS_OTLP_ENDPOINT": "not-a-url"}) is None
    assert resolve_otlp_endpoint({"BEAST_HARNESS_OTLP_ENDPOINT": "ftp://host/v1/traces"}) is None
    exporter = _OtlpSpanExporter(timeout_seconds=0.5)
    exporter.enqueue("not-a-valid-endpoint", "svc", {"traceId": "1" * 32, "spanId": "2" * 16})
    assert exporter.flush(timeout=2.0)
    assert exporter._worker is not None and exporter._worker.is_alive()


@pytest.mark.asyncio
async def test_antigravity_bounded_timeout_when_cleanup_stalls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    METRICS.reset()
    import sys
    import types

    class _StubbornResponse:
        async def text(self) -> str:
            try:
                await asyncio.sleep(10.0)
                return "too late"
            finally:
                # Simulate a stubborn SDK finally block that sleeps on cancellation
                await asyncio.sleep(0.05)

        async def cancel(self) -> None:
            await asyncio.sleep(0.05)

    class _FakeAgent:
        conversation_id = "conv-stubborn"

        def __init__(self, config: Any) -> None:
            self.config = config

        async def __aenter__(self) -> _FakeAgent:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def chat(self, prompt: str) -> _StubbornResponse:
            return _StubbornResponse()

    fake_agy = types.SimpleNamespace(Agent=_FakeAgent)
    fake_google = types.ModuleType("google")
    fake_google.antigravity = fake_agy  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.antigravity", fake_agy)
    drv = AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "test-key"}),
        state_root=tmp_path / "agy",
    )
    monkeypatch.setattr(
        drv,
        "build_local_agent_config",
        lambda **kwargs: types.SimpleNamespace(response_schema=None),
    )
    active = drv._spawn_turn(
        provisional_id="agy-stubborn-1",
        run_id="agy-stubborn-1-run-1",
        save_dir=tmp_path / "agy" / "agy-stubborn-1",
        resume_conv_id=None,
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"background": True, "turn_timeout_seconds": 0.15},
        prompt="stubborn prompt",
    )
    res = await asyncio.wait_for(active.task, timeout=2.0)
    assert res.state == RunState.ERROR
    assert res.driver_phase == "timed_out"


@pytest.mark.asyncio
async def test_claude_isolated_transport_force_close_reaps_subprocess_and_timeout_calls_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import time
    import types

    import anyio

    from beast_harness.drivers.claude_driver import _build_isolated_claude_transport

    # 1. Verify force_close() terminates and reaps a real child subprocess in <3s
    drv = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-ant-force-close"}),
        state_root=tmp_path / "claude_fc",
        base_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    opts = drv.build_agent_options(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
        api_key="sk-ant-force-close",
    )
    transport = _build_isolated_claude_transport(
        "sleep test",
        opts,
        base_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    proc = await anyio.open_process(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=(os.name == "posix"),
    )
    transport._process = proc
    started = time.monotonic()
    await transport.force_close()
    elapsed = time.monotonic() - started
    assert proc.returncode is not None
    assert elapsed < 3.0
    assert transport._process is None

    # 2. Verify _execute_query invokes force_close() (not close()) on timeout when present
    calls: list[str] = []

    class _FakeTransport:
        async def force_close(self) -> None:
            calls.append("force_close")

        async def close(self) -> None:
            calls.append("close")

    class _FakeOptions:
        def __init__(self, **kwargs: Any) -> None:
            self.env = kwargs.get("env", {})
            self.stderr = kwargs.get("stderr")

    async def _slow_query(*, prompt: str, options: Any, transport: Any = None) -> Any:
        await asyncio.sleep(5.0)
        if False:
            yield None

    fake_cas = types.SimpleNamespace(
        AssistantMessage=type("AssistantMessage", (), {}),
        TextBlock=type("TextBlock", (), {}),
        ToolUseBlock=type("ToolUseBlock", (), {}),
        ResultMessage=type("ResultMessage", (), {}),
        ClaudeAgentOptions=_FakeOptions,
        PermissionResultAllow=lambda: None,
        PermissionResultDeny=lambda **kw: kw,
        query=_slow_query,
    )
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", fake_cas)
    monkeypatch.setattr(
        "beast_harness.drivers.claude_driver._build_isolated_claude_transport",
        lambda *_a, **_kw: _FakeTransport(),
    )

    res = await drv._execute_query(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"turn_timeout_seconds": 0.15},
        prompt="timeout test",
    )
    assert res.state == RunState.ERROR
    assert res.driver_phase == "timed_out"
    assert calls == ["force_close"]


@pytest.mark.asyncio
async def test_claude_force_close_kills_surviving_descendant_after_leader_exits(
    tmp_path: Path,
) -> None:
    """Verify force_close() kills surviving process-group descendants even after leader exits."""
    if os.name != "posix":
        pytest.skip("POSIX process-group killpg test")
    import sys
    import time

    import anyio

    from beast_harness.drivers.claude_driver import _build_isolated_claude_transport

    drv = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-ant-descendant"}),
        state_root=tmp_path / "claude_desc",
        base_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    opts = drv.build_agent_options(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
        api_key="sk-ant-descendant",
    )
    transport = _build_isolated_claude_transport(
        "descendant test",
        opts,
        base_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    pid_file = tmp_path / "child.pid"
    leader_script = (
        "import pathlib, subprocess, sys; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
        "sys.exit(0)"
    )
    proc = await anyio.open_process(
        [sys.executable, "-c", leader_script],
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    await proc.wait()
    assert proc.returncode == 0
    child_pid = int(pid_file.read_text().strip())
    # Confirm descendant is still alive after leader exited
    os.kill(child_pid, 0)

    transport._process = proc
    await transport.force_close()

    # Wait briefly for kernel to reap SIGKILLed descendant
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        await asyncio.sleep(0.05)
    assert alive is False, f"Descendant PID {child_pid} survived force_close()"


def test_failure_counters_start_at_zero_and_then_count() -> None:
    """The first failure after a restart must be an increase from 0, not a new series (#45)."""
    metrics = MetricsRegistry()
    metrics.register_endpoint("kiro-cli")
    text = metrics.render_prometheus_text()
    fetch = 'beast_harness_worktree_fetch_total{result="error",reason="%s"} %d\n'
    retry = 'beast_harness_driver_retries_total{endpoint="kiro-cli",reason="%s"} %d\n'
    reasons = {
        _classify_git_error(stderr)
        for stderr in ("401", "not our ref", "x.lock", "bad object", "anything else")
    }
    for reason in reasons | {"timeout", "os_error"}:
        assert fetch % (reason, 0) in text
    claude, agy = _classify_claude_stderr_retry, _classify_agy_error
    for reason in ("timeout", claude("429")[0], claude("529")[0], agy("429")[0], agy("529")[0]):
        assert retry % (reason, 0) in text
    done = RunState.FINISHED.value
    turns = f'driver_turn_duration_seconds_count{{endpoint="kiro-cli",status="{done}"}} %d\n'
    assert turns % 0 in text

    metrics.observe_driver_turn(endpoint="kiro-cli", status=done, duration_seconds=3.0)
    metrics.inc_worktree_fetch(result="error", reason="git_error")
    metrics.inc_driver_retry(endpoint="kiro-cli", reason="timeout")
    text = metrics.render_prometheus_text()
    assert fetch % ("git_error", 1) in text and fetch % ("git_error", 0) not in text
    assert retry % ("timeout", 1) in text and retry % ("timeout", 0) not in text
    assert turns % 1 in text and turns % 0 not in text
