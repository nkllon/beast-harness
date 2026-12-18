"""Tests for background runs, ref verifier locking/caching, and cancellation cleanup."""

from __future__ import annotations

import asyncio
import importlib.machinery
import json
import subprocess
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from beast_harness.capability_graph import parse_and_validate_capability_ttl
from beast_harness.drivers.claude_driver import ClaudeSdkDriver
from beast_harness.drivers.codex_driver import CodexAppServerDriver
from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.review_budget import repo_slug
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.types import (
    BH_NS,
    DriverRunResult,
    EndpointDescriptor,
    ExecutionPosture,
    HarnessError,
    RunState,
    SessionRecord,
    VerifiedRepoRef,
)


def _init_published_repo(tmp_path: Path, name: str = "repo") -> tuple[str, str, str]:
    bare = tmp_path / f"{name}.git"
    work = tmp_path / f"{name}_work"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", str(work)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Tester"], check=True)
    (work / "README.md").write_text("v1\n")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "base"],
        check=True,
        capture_output=True,
    )
    base_sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (work / "README.md").write_text("v2\n")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(work), "commit", "-m", "head"],
        check=True,
        capture_output=True,
    )
    head_sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(bare)], check=True)
    subprocess.run(
        ["git", "-C", str(work), "push", "origin", "HEAD:refs/heads/main"],
        check=True,
        capture_output=True,
    )
    return bare.as_uri(), base_sha, head_sha


def _extract_mcp_json(raw: Any) -> dict[str, Any]:
    if hasattr(raw, "content"):
        raw = raw.content
    if isinstance(raw, tuple) and raw:
        raw = raw[0]
    if isinstance(raw, list) and raw:
        first = raw[0]
        text = getattr(first, "text", None) or str(first)
        return json.loads(text)
    if isinstance(raw, str):
        return json.loads(raw)
    raise AssertionError(f"Unexpected MCP payload: {raw!r}")


def _install_fake_claude_sdk(
    monkeypatch: pytest.MonkeyPatch,
    *,
    release_event: asyncio.Event,
    session_id_out: str = "claude-real-sess-42",
    answer_text: str = "CLAUDE_ASYNC_OK",
) -> None:
    fake_mod = types.ModuleType("claude_agent_sdk")
    fake_mod.__spec__ = importlib.machinery.ModuleSpec("claude_agent_sdk", loader=None)

    class _PermissionResultAllow:
        pass

    class _PermissionResultDeny:
        def __init__(self, message: str = "", interrupt: bool = False) -> None:
            self.message = message
            self.interrupt = interrupt

    class _ClaudeAgentOptions:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    class _TextBlock:
        def __init__(self, text: str) -> None:
            self.text = text

    class _ToolUseBlock:
        def __init__(self, id: str, name: str) -> None:
            self.id = id
            self.name = name

    class _AssistantMessage:
        def __init__(self, content: list[Any]) -> None:
            self.content = content

    class _ResultMessage:
        def __init__(
            self,
            *,
            session_id: str,
            result: str,
            structured_output: dict[str, Any] | None = None,
            is_error: bool = False,
        ) -> None:
            self.session_id = session_id
            self.result = result
            self.structured_output = structured_output
            self.is_error = is_error

    async def _query(prompt: str, options: Any) -> Any:
        await release_event.wait()
        yield _AssistantMessage([_TextBlock(answer_text)])
        yield _ResultMessage(
            session_id=session_id_out,
            result=answer_text,
            structured_output={"verdict": "OK"},
            is_error=False,
        )

    fake_mod.PermissionResultAllow = _PermissionResultAllow  # type: ignore[attr-defined]
    fake_mod.PermissionResultDeny = _PermissionResultDeny  # type: ignore[attr-defined]
    fake_mod.ClaudeAgentOptions = _ClaudeAgentOptions  # type: ignore[attr-defined]
    fake_mod.TextBlock = _TextBlock  # type: ignore[attr-defined]
    fake_mod.ToolUseBlock = _ToolUseBlock  # type: ignore[attr-defined]
    fake_mod.AssistantMessage = _AssistantMessage  # type: ignore[attr-defined]
    fake_mod.ResultMessage = _ResultMessage  # type: ignore[attr-defined]
    fake_mod.query = _query  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "claude_agent_sdk", fake_mod)


@pytest.mark.asyncio
async def test_claude_sdk_driver_background_default_wait_sync_and_cancel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    release = asyncio.Event()
    _install_fake_claude_sdk(monkeypatch, release_event=release)

    drv = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-ant-test"}),
        allow_cli_login=False,
    )
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[drv],
    )

    # 1. Default start returns RUNNING immediately without waiting for release
    sess = await substrate.start(
        prompt="Async Claude test",
        target_endpoint_id="claude-sdk",
    )
    assert sess.status == RunState.RUNNING

    # 2. Short wait timeout returns RUNNING and does NOT cancel the underlying task
    still_running = await substrate.wait(sess.session_id, timeout_seconds=0.1)
    assert still_running.status == RunState.RUNNING

    # 3. Releasing the query lets wait finish and updates native_agent_id from ResultMessage
    release.set()
    done = await substrate.wait(sess.session_id, timeout_seconds=5.0)
    assert done.status == RunState.FINISHED
    assert done.native_agent_id == "claude-real-sess-42"
    assert done.answer == "CLAUDE_ASYNC_OK"
    assert done.structured_output == {"verdict": "OK"}

    # 4. Explicit background=False blocks synchronously and returns FINISHED
    sync_sess = await substrate.start(
        prompt="Sync Claude test",
        target_endpoint_id="claude-sdk",
        facets={"background": False},
    )
    assert sync_sess.status == RunState.FINISHED
    assert sync_sess.answer == "CLAUDE_ASYNC_OK"

    # 5. cancel_run cancels a blocked background query cleanly
    blocked = asyncio.Event()
    _install_fake_claude_sdk(monkeypatch, release_event=blocked)
    cancel_sess = await substrate.start(
        prompt="Cancellable Claude test",
        target_endpoint_id="claude-sdk",
    )
    assert cancel_sess.status == RunState.RUNNING
    cancelled = await substrate.cancel(cancel_sess.session_id)
    assert cancelled.status == RunState.CANCELLED


@pytest.mark.asyncio
async def test_ref_verifier_single_ls_remote_cache_hit_and_concurrent_locking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    repo_url, base_sha, head_sha = _init_published_repo(tmp_path, "lock_repo")
    verifier = PublishedRefVerifier(tmp_path / "worktrees")

    # Track git subprocess calls
    real_run = subprocess.run
    ls_remote_calls = 0
    fetch_calls = 0

    def _counting_run(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
        nonlocal ls_remote_calls, fetch_calls
        if isinstance(cmd, list) and "ls-remote" in cmd:
            ls_remote_calls += 1
        if isinstance(cmd, list) and "fetch" in cmd:
            fetch_calls += 1
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _counting_run)

    # verify_published_ref with ref + base_ref should run git ls-remote only once
    verified = verifier.verify_published_ref(repo_url, head_sha, base_ref=base_sha)
    assert verified.commit_sha == head_sha
    assert verified.base_sha == base_sha
    assert ls_remote_calls == 1

    # First materialize fetches missing commits; second materialize hits bare cache and skips fetch
    wt1 = verifier.materialize_readonly_worktree(verified, session_id="sess-cache-1")
    fetches_after_first = fetch_calls
    wt2 = verifier.materialize_readonly_worktree(verified, session_id="sess-cache-2")
    assert fetch_calls == fetches_after_first
    assert wt1.local_worktree_path and Path(wt1.local_worktree_path).exists()
    assert wt2.local_worktree_path and Path(wt2.local_worktree_path).exists()

    # Concurrent materializations against the same bare cache must not race or fail
    def _mat(idx: int) -> VerifiedRepoRef:
        return verifier.materialize_readonly_worktree(verified, session_id=f"sess-conc-{idx}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_mat, range(4)))
    assert len(results) == 4
    for r in results:
        assert r.local_worktree_path and Path(r.local_worktree_path).exists()
        verifier.cleanup_worktree(r.local_worktree_path)
    verifier.cleanup_worktree(wt1.local_worktree_path)
    verifier.cleanup_worktree(wt2.local_worktree_path)


@pytest.mark.asyncio
async def test_substrate_start_cleans_up_worktree_on_cancelled_error(tmp_path: Path):
    repo_url, _, _ = _init_published_repo(tmp_path, "cancel_wt_repo")
    wt_root = tmp_path / "wt"
    started = asyncio.Event()

    class _CancellingDriver:
        driver_id = "cancelling-driver"

        def is_available(self) -> bool:
            return True

        def announce_capabilities_ttl(self) -> list[str]:
            return [
                f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:beast:endpoint:cancelling-driver> a bh:AgentEndpoint ;
    rdfs:label "Cancelling Driver" ;
    bh:endpointId "cancelling-driver" ;
    bh:driverId "cancelling-driver" ;
    bh:costTier "low" ;
    bh:latencyClass "interactive" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly ;
    bh:hasCapability bh:LocalDetachedWorktree .
"""
            ]

        async def start_run(
            self,
            *,
            endpoint: EndpointDescriptor,
            prompt: str,
            repo_ref: VerifiedRepoRef | None,
            posture: ExecutionPosture,
            facets: dict[str, Any],
            independent_review: bool,
        ) -> DriverRunResult:
            assert repo_ref and repo_ref.local_worktree_path
            assert Path(repo_ref.local_worktree_path).exists()
            started.set()
            await asyncio.sleep(60.0)
            raise AssertionError("unreachable")

        async def send_followup(
            self, *, session: SessionRecord, prompt: str, facets: dict[str, Any]
        ) -> DriverRunResult:
            raise NotImplementedError

        async def poll_run(self, *, session: SessionRecord) -> DriverRunResult:
            raise NotImplementedError

        async def wait_run(
            self, *, session: SessionRecord, timeout_seconds: float
        ) -> DriverRunResult:
            raise NotImplementedError

        async def cancel_run(self, *, session: SessionRecord) -> DriverRunResult:
            raise NotImplementedError

    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(wt_root),
        drivers=[_CancellingDriver()],
    )

    task = asyncio.create_task(
        substrate.start(
            prompt="Will be cancelled",
            repo_url=repo_url,
            ref="HEAD",
            target_endpoint_id="cancelling-driver",
        )
    )
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    sessions_dir = wt_root / "sessions"
    remaining = list(sessions_dir.iterdir()) if sessions_dir.exists() else []
    assert remaining == []


@pytest.mark.asyncio
async def test_parallel_harness_start_claude_and_codex_return_running_concurrently(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    repo_url, _, _ = _init_published_repo(tmp_path, "parallel_repo")
    claude_release = asyncio.Event()
    _install_fake_claude_sdk(monkeypatch, release_event=claude_release, answer_text="CLAUDE_PAR_OK")

    codex_script = tmp_path / "fake_codex_parallel.py"
    codex_script.write_text(
        """\
import json
import sys
import time

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({"id": req_id, "result": {}}) + "\\n")
        sys.stdout.flush()
    elif method == "thread/start":
        thr_resp = {"id": req_id, "result": {"thread": {"id": "thr_par"}}}
        sys.stdout.write(json.dumps(thr_resp) + "\\n")
        sys.stdout.flush()
    elif method == "turn/start":
        turn_resp = {"id": req_id, "result": {"turn": {"id": "turn_par", "status": "inProgress"}}}
        sys.stdout.write(json.dumps(turn_resp) + "\\n")
        sys.stdout.flush()
        time.sleep(0.15)
        item_msg = {
            "method": "item/completed",
            "params": {
                "threadId": "thr_par",
                "item": {"type": "agentMessage", "id": "m1", "text": "CODEX_PAR_OK"},
            },
        }
        sys.stdout.write(json.dumps(item_msg) + "\\n")
        done_msg = {
            "method": "turn/completed",
            "params": {"threadId": "thr_par", "turn": {"id": "turn_par", "status": "completed"}},
        }
        sys.stdout.write(json.dumps(done_msg) + "\\n")
        sys.stdout.flush()
"""
    )

    secrets = EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-ant-par", "OPENAI_API_KEY": "sk-oai-par"})
    claude_drv = ClaudeSdkDriver(secrets=secrets, allow_cli_login=False)
    codex_drv = CodexAppServerDriver(
        secrets=secrets,
        state_root=tmp_path / "codex_state",
        app_server_cmd=[sys.executable, "-u", str(codex_script)],
    )
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[claude_drv, codex_drv],
    )
    mcp = build_mcp_server(substrate)

    raw_claude, raw_codex = await asyncio.gather(
        mcp.call_tool(
            "harness_start",
            {
                "prompt": "Parallel review Claude",
                "repo_url": repo_url,
                "ref": "HEAD",
                "target_endpoint_id": "claude-sdk",
                "independent_review": True,
                "review_pr": f"{repo_slug(repo_url)}#1",
            },
        ),
        mcp.call_tool(
            "harness_start",
            {
                "prompt": "Parallel review Codex",
                "repo_url": repo_url,
                "ref": "HEAD",
                "target_endpoint_id": "codex-app-server",
                "independent_review": True,
                "review_pr": f"{repo_slug(repo_url)}#1",
            },
        ),
    )

    s_claude = _extract_mcp_json(raw_claude)["session"]
    s_codex = _extract_mcp_json(raw_codex)["session"]
    assert s_claude["status"] == "running"
    assert s_codex["status"] == "running"

    claude_release.set()
    w_claude, w_codex = await asyncio.gather(
        mcp.call_tool(
            "harness_wait",
            {"session_id": s_claude["session_id"], "timeout_seconds": 10.0},
        ),
        mcp.call_tool(
            "harness_wait",
            {"session_id": s_codex["session_id"], "timeout_seconds": 10.0},
        ),
    )
    done_claude = _extract_mcp_json(w_claude)["session"]
    done_codex = _extract_mcp_json(w_codex)["session"]
    assert done_claude["status"] == "finished"
    assert done_claude["answer"] == "CLAUDE_PAR_OK"
    assert done_codex["status"] == "finished"
    assert done_codex["answer"] == "CODEX_PAR_OK"


def test_claude_sdk_defaults_to_announced_model_and_honors_override(
    monkeypatch: pytest.MonkeyPatch,
):
    _install_fake_claude_sdk(monkeypatch, release_event=asyncio.Event())
    driver = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-test"}),
        allow_cli_login=False,
    )

    default_opts = driver.build_agent_options(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
    )
    assert default_opts.model == "claude-sonnet-4-6"

    override_opts = driver.build_agent_options(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"model": "claude-opus-4-6"},
    )
    assert override_opts.model == "claude-opus-4-6"

    blank_override_opts = driver.build_agent_options(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"model": "   "},
    )
    assert blank_override_opts.model == "claude-sonnet-4-6"

    eps = parse_and_validate_capability_ttl(driver.announce_capabilities_ttl()[0])
    assert len(eps) == 1
    assert (
        eps[0].capability_graph_digest
        == "a538312b3ec1345724d8b975d7281e2f8257c9a1dc50270d0b75794b127c015d"
    )

    escaped_driver = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-test"}),
        allow_cli_login=False,
        default_model='claude-"bad"\\model\nline2',
    )
    escaped_eps = parse_and_validate_capability_ttl(escaped_driver.announce_capabilities_ttl()[0])
    assert len(escaped_eps) == 1
    assert escaped_eps[0].models[0].model_identifier == 'claude-"bad"\\model\nline2'


@pytest.mark.asyncio
async def test_claude_sdk_captures_and_redacts_stderr_on_query_failure(
    monkeypatch: pytest.MonkeyPatch,
):
    _install_fake_claude_sdk(monkeypatch, release_event=asyncio.Event())
    fake_cas = sys.modules["claude_agent_sdk"]

    async def _failing_query(*, prompt: str, options: Any, transport: Any = None):
        _ = (prompt, transport)
        assert callable(options.stderr)
        for i in range(45):
            options.stderr(f"line-{i}")
        options.stderr(
            "fatal: api sk-secret-xyz123, overlap sk-overlap-longer-secret, "
            "short pw-1234, auth tok-base-env-987654321"
        )
        options.stderr("x" * 700)
        raise RuntimeError(
            "Command failed with sk-secret-xyz123 and tok-base-env-987654321 (exit code 1)"
        )
        yield  # pragma: no cover

    fake_cas.query = _failing_query  # type: ignore[attr-defined]
    monkeypatch.setattr(
        "beast_harness.drivers.claude_driver._build_isolated_claude_transport",
        lambda prompt, options, *, base_env: object(),
    )

    driver = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-secret-xyz123"}),
        allow_cli_login=False,
        base_env={
            "ANTHROPIC_AUTH_TOKEN": "tok-base-env-987654321",
            "SHORT_TOKEN": "sk-overlap",
            "LONG_TOKEN": "sk-overlap-longer-secret",
            "PROXY_PASSWORD": "pw-1234",
        },
    )

    with pytest.raises(HarnessError) as exc_info:
        await driver._execute_query(
            workspace_path=None,
            posture=ExecutionPosture.OBSERVE_ONLY,
            facets={},
            prompt="Check stderr surfacing",
        )

    assert exc_info.value.__cause__ is None
    msg = str(exc_info.value)
    assert "fatal: api [REDACTED], overlap [REDACTED], short [REDACTED], auth [REDACTED]" in msg
    assert "Command failed with [REDACTED] and [REDACTED]" in msg
    assert "sk-secret-xyz123" not in msg
    assert "tok-base-env-987654321" not in msg
    assert "-longer-secret" not in msg
    assert "pw-1234" not in msg
    assert "line-6" not in msg
    assert "line-7" in msg
    assert "line-44" in msg
    assert ("x" * 509 + "...") in msg
    assert ("x" * 510) not in msg


@pytest.mark.asyncio
async def test_claude_sdk_redacts_result_message_error_and_appends_stderr(
    monkeypatch: pytest.MonkeyPatch,
):
    _install_fake_claude_sdk(monkeypatch, release_event=asyncio.Event())
    fake_cas = sys.modules["claude_agent_sdk"]

    async def _error_result_query(*, prompt: str, options: Any, transport: Any = None):
        _ = (prompt, transport)
        assert callable(options.stderr)
        options.stderr("cli stderr leak tok-extra-secret-111")
        yield fake_cas.ResultMessage(
            session_id="claude-err-1",
            result="API rejected sk-api-secret-999",
            is_error=True,
        )

    fake_cas.query = _error_result_query  # type: ignore[attr-defined]
    monkeypatch.setattr(
        "beast_harness.drivers.claude_driver._build_isolated_claude_transport",
        lambda prompt, options, *, base_env: object(),
    )

    driver = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-api-secret-999"}),
        allow_cli_login=False,
        base_env={"GITHUB_TOKEN": "tok-extra-secret-111"},
    )

    res = await driver._execute_query(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={},
        prompt="Check ResultMessage is_error",
    )

    assert res.state == RunState.ERROR
    assert res.error_detail is not None
    assert "API rejected [REDACTED]" in res.error_detail
    assert "cli stderr leak [REDACTED]" in res.error_detail
    assert "sk-api-secret-999" not in res.error_detail
    assert "tok-extra-secret-111" not in res.error_detail
    assert res.answer is not None
    assert "API rejected [REDACTED]" in res.answer
    assert "sk-api-secret-999" not in res.answer


@pytest.mark.asyncio
async def test_claude_sdk_redacts_ambient_env_and_structured_output(
    monkeypatch: pytest.MonkeyPatch,
):
    _install_fake_claude_sdk(monkeypatch, release_event=asyncio.Event())
    fake_cas = sys.modules["claude_agent_sdk"]
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "amb-tok-secret-42")

    async def _ambient_fail_query(*, prompt: str, options: Any):
        _ = prompt
        assert callable(options.stderr)
        options.stderr("ambient leak amb-tok-secret-42")
        raise RuntimeError("boom amb-tok-secret-42")
        yield  # pragma: no cover

    fake_cas.query = _ambient_fail_query  # type: ignore[attr-defined]
    driver = ClaudeSdkDriver(
        secrets=EnvSecretProvider({"ANTHROPIC_API_KEY": "sk-api-ambient-1"}),
        allow_cli_login=False,
        base_env=None,
    )
    with pytest.raises(HarnessError) as exc_info:
        await driver._execute_query(
            workspace_path=None,
            posture=ExecutionPosture.OBSERVE_ONLY,
            facets={},
            prompt="ambient check",
        )
    assert "amb-tok-secret-42" not in str(exc_info.value)
    assert "ambient leak [REDACTED]" in str(exc_info.value)

    async def _structured_fallback_query(*, prompt: str, options: Any):
        _ = prompt, options
        yield fake_cas.ResultMessage(
            session_id="claude-struct-1",
            result=json.dumps({"note": "leaked amb-tok-secret-42", "nested": ["sk-api-ambient-1"]}),
            structured_output=None,
            is_error=False,
        )

    fake_cas.query = _structured_fallback_query  # type: ignore[attr-defined]
    res1 = await driver._execute_query(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"structured_output_schema": {"type": "object"}},
        prompt="fallback structured check",
    )
    assert res1.structured_output == {"note": "leaked [REDACTED]", "nested": ["[REDACTED]"]}
    assert res1.answer is not None and "amb-tok-secret-42" not in res1.answer

    async def _structured_direct_query(*, prompt: str, options: Any):
        _ = prompt, options
        yield fake_cas.ResultMessage(
            session_id="claude-struct-2",
            result="ok",
            structured_output={"token": "amb-tok-secret-42"},
            is_error=False,
        )

    fake_cas.query = _structured_direct_query  # type: ignore[attr-defined]
    res2 = await driver._execute_query(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"structured_output_schema": {"type": "object"}},
        prompt="direct structured check",
    )
    assert res2.structured_output == {"token": "[REDACTED]"}
