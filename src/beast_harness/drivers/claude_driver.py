"""Anthropic Managed Agents (v1/sessions + SSE) and local claude-agent-sdk drivers."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import importlib.util
import inspect
import json
import os
import shutil
import signal
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from beast_harness.secrets import (
    ChainedSecretProvider,
    ensure_chained_secret_provider,
    scrub_driver_env,
)
from beast_harness.telemetry import METRICS, get_current_trace_id, start_span
from beast_harness.types import (
    BH_NS,
    DriverRunResult,
    EndpointDescriptor,
    ExecutionPosture,
    HarnessError,
    PostureViolationError,
    RunState,
    SecretProvider,
    SessionRecord,
    VerifiedRepoRef,
    ensure_directory,
)

_MANAGED_AGENTS_BETA = "managed-agents-2026-04-01"
_ANTHROPIC_VERSION = "2023-06-01"

_OBSERVE_GUARDRAIL = (
    "\n\n[OBSERVE_ONLY GUARDRAIL: Inspect the repository at the pinned commit only. "
    "Do NOT modify files, create branches, commit changes, push refs, or open pull requests.]"
)

_READ_ONLY_CLAUDE_TOOLS = frozenset(
    {
        "Read",
        "Glob",
        "Grep",
        "LS",
        "StructuredOutput",
        "TodoRead",
    }
)

_PROPOSE_DIFF_EDIT_TOOLS = frozenset(
    {
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
    }
)

_PROPOSE_DIFF_ALLOWED_TOOLS = _READ_ONLY_CLAUDE_TOOLS | _PROPOSE_DIFF_EDIT_TOOLS

_OBSERVE_ONLY_BUILTIN_TOOLS = [
    "Read",
    "Glob",
    "Grep",
]

_PROPOSE_DIFF_BUILTIN_TOOLS = [
    "Read",
    "Glob",
    "Grep",
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
]

_NON_ESSENTIAL_AND_AGENT_DISALLOWED_TOOLS = [
    "Bash",
    "Task",
    "Agent",
    "Skill",
    "ToolSearch",
    "WebFetch",
    "WebSearch",
    "EnterWorktree",
    "ExitWorktree",
    "EnterPlanMode",
    "ExitPlanMode",
    "CronCreate",
    "CronDelete",
    "CronList",
    "TaskCreate",
    "TaskGet",
    "TaskList",
    "TaskStop",
    "TaskUpdate",
    "SendMessage",
    "PushNotification",
    "DesignSync",
]

_MUTATING_CLAUDE_DISALLOWED_TOOLS = [
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
    *_NON_ESSENTIAL_AND_AGENT_DISALLOWED_TOOLS,
]

_PROPOSE_DIFF_DISALLOWED_TOOLS = list(_NON_ESSENTIAL_AND_AGENT_DISALLOWED_TOOLS)


def _extract_candidate_tool_paths(input_data: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for key in ("file_path", "notebook_path", "path"):
        raw = input_data.get(key)
        if isinstance(raw, str) and raw.strip():
            paths.append(raw.strip())
    edits = input_data.get("edits")
    if isinstance(edits, list):
        for entry in edits:
            if isinstance(entry, dict):
                for key in ("file_path", "path"):
                    raw = entry.get(key)
                    if isinstance(raw, str) and raw.strip():
                        paths.append(raw.strip())
    return paths


def _check_observe_only_tool_input(
    tool_name: str,
    input_data: dict[str, Any],
    workspace_path: str | None,
) -> str | None:
    """Return None if tool call is allowed under ObserveOnly, else a denial reason."""
    if not workspace_path or not workspace_path.strip():
        if tool_name == "StructuredOutput":
            return None
        return (
            f"Tool {tool_name!r} is denied under beast-harness ObserveOnly RepoFreePrompt posture."
        )

    if tool_name not in _READ_ONLY_CLAUDE_TOOLS:
        return f"Tool {tool_name!r} is denied under beast-harness ObserveOnly posture."

    candidate_paths = _extract_candidate_tool_paths(input_data)
    if candidate_paths:
        ws_root = Path(workspace_path).resolve()
        for raw_p in candidate_paths:
            candidate = Path(raw_p)
            resolved = (
                candidate.resolve() if candidate.is_absolute() else (ws_root / candidate).resolve()
            )
            if not resolved.is_relative_to(ws_root):
                return (
                    f"Path {raw_p!r} escapes workspace_path {str(ws_root)!r} "
                    "under ObserveOnly posture."
                )
    return None


def _check_propose_diff_tool_input(
    tool_name: str,
    input_data: dict[str, Any],
    workspace_path: str | None,
) -> str | None:
    """Return None if tool call is allowed under ProposeDiff, else a denial reason."""
    if tool_name not in _PROPOSE_DIFF_ALLOWED_TOOLS:
        return f"Tool {tool_name!r} is denied under beast-harness ProposeDiff posture."

    candidate_paths = _extract_candidate_tool_paths(input_data)
    if tool_name in _PROPOSE_DIFF_EDIT_TOOLS:
        if not workspace_path or not workspace_path.strip():
            return "ProposeDiff file modifications require a mounted workspace_path."
        if not candidate_paths:
            return f"Tool {tool_name!r} requires an explicit target path inside workspace_path."

    if workspace_path and workspace_path.strip() and candidate_paths:
        ws_root = Path(workspace_path).resolve()
        for raw_p in candidate_paths:
            candidate = Path(raw_p)
            resolved = (
                candidate.resolve() if candidate.is_absolute() else (ws_root / candidate).resolve()
            )
            if not resolved.is_relative_to(ws_root):
                return (
                    f"Path {raw_p!r} escapes workspace_path {str(ws_root)!r} "
                    "under ProposeDiff posture."
                )
    return None


_DISALLOWED_CLAUDE_ENV_KEYS = frozenset(
    {
        "CLAUDECODE",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_AUTH_TOKEN",
    }
)


def _reject_consumer_oauth_token(api_key: str) -> None:
    """Reject Anthropic consumer OAuth tokens (sk-ant-oat*) on Commercial API-key drivers."""
    if api_key.strip().startswith("sk-ant-oat"):
        raise HarnessError(
            "Consumer OAuth token (sk-ant-oat*) is prohibited for headless "
            "Anthropic API-key drivers."
        )


def _sdk_configure_can_use_tool() -> Callable[[Any], Any]:
    """Return the SDK's own ``can_use_tool`` validator, wherever this release keeps it.

    The SDK moved this private helper from ``types`` to ``_internal.permissions`` (#22). If
    neither has it, fail: skipping it would start a reviewer with no permission callback.
    """
    for module_name, attribute in (
        ("claude_agent_sdk._internal.permissions", "configure_can_use_tool"),
        ("claude_agent_sdk.types", "_configure_can_use_tool"),
    ):
        try:
            module = importlib.import_module(module_name)
        except ModuleNotFoundError as exc:
            if exc.name != module_name:
                raise
            continue
        configure = getattr(module, attribute, None)
        if configure is not None:
            return configure
    raise HarnessError(
        "This claude-agent-sdk release has no known can_use_tool validator; refusing to start "
        "a session whose tool permissions cannot be enforced."
    )


def _build_isolated_claude_transport(
    prompt: str,
    options: Any,
    *,
    base_env: Mapping[str, str],
) -> Any:
    """Build a SubprocessCLITransport that never merges ambient os.environ into child env."""
    import anyio
    from claude_agent_sdk._internal.transport import subprocess_cli

    configured_options = _sdk_configure_can_use_tool()(options)
    isolated_base = {
        k: v for k, v in base_env.items() if k.upper() not in _DISALLOWED_CLAUDE_ENV_KEYS
    }

    class _IsolatedSubprocessCLITransport(subprocess_cli.SubprocessCLITransport):
        async def connect(self) -> None:
            if self._process:
                return
            if self._cli_path is None:
                self._cli_path = await anyio.to_thread.run_sync(self._find_cli)
            self._reject_windows_batch_cli(self._cli_path)

            cmd = self._build_command()
            try:
                raw_env: dict[str, str] = {
                    **isolated_base,
                    "CLAUDE_CODE_ENTRYPOINT": "sdk-py",
                    **self._options.env,
                    "CLAUDE_AGENT_SDK_VERSION": subprocess_cli.__version__,
                }
                process_env: dict[str, str] = {
                    k: v for k, v in raw_env.items() if k.upper() not in _DISALLOWED_CLAUDE_ENV_KEYS
                }
                if not any(
                    key.upper() == subprocess_cli._SDK_READS_SESSION_STATE_ENV
                    for key in process_env
                ):
                    process_env[subprocess_cli._SDK_READS_SESSION_STATE_ENV] = "1"
                if self._options.enable_file_checkpointing:
                    process_env["CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING"] = "true"
                if self._cwd:
                    process_env["PWD"] = self._cwd

                stderr_dest = subprocess_cli.PIPE if self._options.stderr is not None else None
                self._process = await anyio.open_process(
                    cmd,
                    stdin=subprocess_cli.PIPE,
                    stdout=subprocess_cli.PIPE,
                    stderr=stderr_dest,
                    cwd=self._cwd,
                    env=process_env,
                    start_new_session=(os.name == "posix"),
                    user=self._options.user,
                )
                subprocess_cli._ACTIVE_CHILDREN.add(self._process)
                if self._process.stdout:
                    self._stdout_stream = subprocess_cli.TextReceiveStream(self._process.stdout)
                if stderr_dest is subprocess_cli.PIPE and self._process.stderr:
                    self._stderr_stream = subprocess_cli.TextReceiveStream(self._process.stderr)
                    self._stderr_task = subprocess_cli.spawn_detached(self._handle_stderr())
                if self._process.stdin:
                    self._stdin_stream = subprocess_cli.TextSendStream(self._process.stdin)
                self._ready = True
            except FileNotFoundError as exc:
                if self._cwd and not Path(self._cwd).exists():
                    err = subprocess_cli.CLIConnectionError(
                        f"Working directory does not exist: {self._cwd}"
                    )
                    self._exit_error = err
                    raise err from exc
                err = subprocess_cli.CLINotFoundError(f"Claude Code not found at: {self._cli_path}")
                self._exit_error = err
                raise err from exc
            except Exception as exc:
                err = subprocess_cli.CLIConnectionError(f"Failed to start Claude Code: {exc}")
                self._exit_error = err
                raise err from exc

        async def force_close(self) -> None:
            """Terminate and reap the isolated CLI process group without waiting on stdin EOF."""
            self._ready = False
            if self._stderr_task is not None and not self._stderr_task.done():
                self._stderr_task.cancel()
                with contextlib.suppress(Exception), anyio.move_on_after(1.0):
                    await self._stderr_task.wait()
            self._stderr_task = None

            if self._stdin_stream is not None:
                with contextlib.suppress(Exception):
                    await self._stdin_stream.aclose()
                self._stdin_stream = None
            if self._stderr_stream is not None:
                with contextlib.suppress(Exception):
                    await self._stderr_stream.aclose()
                self._stderr_stream = None

            proc = self._process
            if proc is not None:
                if os.name == "posix" and proc.pid:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError, OSError):
                        if proc.returncode is None:
                            with contextlib.suppress(ProcessLookupError, OSError):
                                proc.terminate()
                elif proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.terminate()
                if proc.returncode is None:
                    with contextlib.suppress(Exception), anyio.move_on_after(2.0):
                        await proc.wait()
                if os.name == "posix" and proc.pid:
                    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                if proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.kill()
                    with contextlib.suppress(Exception), anyio.move_on_after(2.0):
                        await proc.wait()
                if proc.returncode is not None:
                    subprocess_cli._ACTIVE_CHILDREN.discard(proc)

            self._process = None
            self._stdout_stream = None
            self._stdin_stream = None
            self._stderr_stream = None
            self._exit_error = None

    return _IsolatedSubprocessCLITransport(prompt=prompt, options=configured_options)


def _format_repo_context_suffix(repo_ref: VerifiedRepoRef | None) -> str:
    if repo_ref is None:
        return ""
    if repo_ref.base_sha:
        return (
            f"\n\n[PINNED REPO CONTEXT: repo={repo_ref.repo_url} "
            f"base_sha={repo_ref.base_sha} head_sha={repo_ref.commit_sha} "
            f"(diff range: {repo_ref.base_sha}..{repo_ref.commit_sha})]"
        )
    return f"\n\n[PINNED REPO CONTEXT: repo={repo_ref.repo_url} commit_sha={repo_ref.commit_sha}]"


def _map_managed_session_status(raw: str) -> RunState:
    norm = raw.strip().lower()
    if norm in {"rescheduling", "queued", "pending"}:
        return RunState.QUEUED
    if norm in {"running", "in_progress"}:
        return RunState.RUNNING
    if norm in {"idle", "completed", "finished"}:
        return RunState.FINISHED
    if norm in {"terminated", "cancelled", "canceled", "archived"}:
        return RunState.CANCELLED
    if norm in {"error", "failed"}:
        return RunState.ERROR
    return RunState.RUNNING


def _extract_turn_events_and_answer(
    events: list[dict[str, Any]],
) -> tuple[str | None, list[dict[str, Any]], str | None]:
    last_user_idx = -1
    for idx, ev in enumerate(events):
        if str(ev.get("type") or "") == "user.message":
            last_user_idx = idx

    turn_slice = events[last_user_idx + 1 :] if last_user_idx >= 0 else events
    text_chunks: list[str] = []
    audit_events: list[dict[str, Any]] = []
    error_detail: str | None = None

    for ev in turn_slice:
        ev_type = str(ev.get("type") or "")
        if ev_type == "agent.message":
            content = ev.get("content")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        txt = str(block.get("text") or "")
                        if txt:
                            text_chunks.append(txt)
            elif isinstance(ev.get("text"), str) and ev["text"]:
                text_chunks.append(ev["text"])
        elif ev_type in {
            "agent.tool_use",
            "agent.mcp_tool_use",
            "agent.custom_tool_use",
        }:
            audit_events.append(
                {
                    "type": ev_type,
                    "id": ev.get("id"),
                    "name": ev.get("name"),
                }
            )
        elif ev_type in {"session.error", "error"}:
            err_obj = ev.get("error")
            if isinstance(err_obj, dict):
                error_detail = str(err_obj.get("message") or err_obj)
            else:
                error_detail = str(err_obj or ev.get("message") or "Managed session error")

    answer = "\n".join(text_chunks).strip() if text_chunks else None
    return answer, audit_events, error_detail


def _claude_usage_event(msg: Any) -> dict[str, Any] | None:
    """Token usage and cost from a Claude SDK ResultMessage, as a token_usage audit event."""
    raw = getattr(msg, "usage", None)
    event: dict[str, Any] = {"type": "token_usage"}
    if isinstance(raw, dict):

        def _count(key: str) -> int | None:
            value = raw.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                return value
            return None

        fresh = _count("input_tokens")
        cache_read = _count("cache_read_input_tokens")
        cache_write = _count("cache_creation_input_tokens")
        if fresh is not None or cache_read is not None or cache_write is not None:
            # Same meaning as OpenAI's input_tokens: every input token, cached ones included.
            event["input_tokens"] = (fresh or 0) + (cache_read or 0) + (cache_write or 0)
        if cache_read is not None:
            event["cached_input_tokens"] = cache_read
        output = _count("output_tokens")
        if output is not None:
            event["output_tokens"] = output
    cost = getattr(msg, "total_cost_usd", None)
    if isinstance(cost, int | float) and not isinstance(cost, bool) and cost >= 0:
        event["cost_usd"] = float(cost)
    return event if len(event) > 1 else None


class ClaudeManagedDriver:
    """Anthropic Managed Agents cloud container driver (/v1/sessions + SSE)."""

    driver_id = "claude-managed"

    def __init__(
        self,
        *,
        secrets: SecretProvider | ChainedSecretProvider,
        base_url: str = "https://api.anthropic.com",
        http_client: httpx.AsyncClient | None = None,
        secret_key_name: str = "ANTHROPIC_API_KEY",
        github_secret_key_name: str = "GITHUB_TOKEN",
        default_agent_id: str | None = None,
        default_environment_id: str | None = None,
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        self._secrets = ensure_chained_secret_provider(secrets)
        self._base_url = base_url.rstrip("/")
        self._http_client = http_client
        self._secret_key_name = secret_key_name
        self._github_secret_key_name = github_secret_key_name
        self._default_agent_id = default_agent_id
        self._default_environment_id = default_environment_id
        self._base_env = dict(base_env) if base_env is not None else None
        self._min_user_messages_by_session: dict[str, int] = {}

    def _env_value(self, key: str) -> str | None:
        source = self._base_env if self._base_env is not None else os.environ
        return source.get(key)

    def _resolve_default_agent_id(self) -> str | None:
        val = self._default_agent_id or self._env_value("ANTHROPIC_MANAGED_AGENT_ID")
        return val.strip() if val and val.strip() else None

    def _resolve_default_environment_id(self) -> str | None:
        val = self._default_environment_id or self._env_value("ANTHROPIC_MANAGED_ENVIRONMENT_ID")
        return val.strip() if val and val.strip() else None

    def is_available(self) -> bool:
        return (
            self._secrets.has_secret(self._secret_key_name)
            and self._resolve_default_agent_id() is not None
            and self._resolve_default_environment_id() is not None
        )

    def announce_capabilities_ttl(self) -> list[str]:
        extra_repos_schema = json.dumps(
            {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "minLength": 1},
                        "ref": {"type": "string", "minLength": 1},
                        "mount_path": {"type": "string", "minLength": 1},
                    },
                    "required": ["url", "ref"],
                },
            }
        )
        str_schema = json.dumps({"type": "string", "minLength": 1})
        budget_schema = json.dumps({"type": "number", "minimum": 0.01})
        vault_schema = json.dumps({"type": "array", "items": {"type": "string", "minLength": 1}})
        ttl = f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:beast:endpoint:claude-managed> a bh:AgentEndpoint ;
    rdfs:label "Anthropic Managed Agents Cloud Session (v1/sessions + SSE)" ;
    bh:endpointId "claude-managed" ;
    bh:driverId "claude-managed" ;
    bh:costTier "high" ;
    bh:latencyClass "cloud-container" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly, bh:ProposeDiff, bh:IsolatedBranchWrite ;
    bh:hasCapability
        bh:RemoteGitShaMount,
        bh:MultiRepoMount,
        bh:IsolatedContainerExec,
        bh:DurableCloudRun,
        bh:MidRunSteering,
        bh:FollowUpRunQueue,
        bh:RepoFreePrompt,
        bh:VerifiableToolAuditStream ;
    bh:hasModelProfile [
        a bh:ModelProfile ;
        bh:modelFamily "anthropic" ;
        bh:modelIdentifier "claude-sonnet-4-6" ;
        bh:contextWindowTokens 200000
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:DurableCloudRun ;
        bh:facetKey "agent_id" ;
        bh:inputJsonSchema '{str_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:IsolatedContainerExec ;
        bh:facetKey "environment_id" ;
        bh:inputJsonSchema '{str_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:MultiRepoMount ;
        bh:facetKey "extra_repos" ;
        bh:inputJsonSchema '{extra_repos_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:DurableCloudRun ;
        bh:facetKey "max_budget_usd" ;
        bh:inputJsonSchema '{budget_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:DurableCloudRun ;
        bh:facetKey "vault_ids" ;
        bh:inputJsonSchema '{vault_schema}'
    ] .
"""
        return [ttl]

    def _auth_headers(self) -> dict[str, str]:
        api_key = self._secrets.require_secret(self._secret_key_name)
        _reject_consumer_oauth_token(api_key)
        return {
            "x-api-key": api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "anthropic-beta": _MANAGED_AGENTS_BETA,
            "Accept": "application/json",
        }

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout: float = 30.0,
    ) -> httpx.Response:
        headers = self._auth_headers()
        try:
            if self._http_client is not None:
                return await self._http_client.request(
                    method,
                    path,
                    headers=headers,
                    json=json_body,
                    timeout=timeout,
                )
            async with httpx.AsyncClient(base_url=self._base_url, timeout=timeout) as client:
                return await client.request(method, path, headers=headers, json=json_body)
        except httpx.HTTPError as exc:
            raise HarnessError(
                f"Anthropic Managed Agents HTTP error on {method} {path}: {exc}"
            ) from exc

    async def _fetch_session_events(self, managed_session_id: str) -> list[dict[str, Any]]:
        resp = await self._request(
            "GET",
            f"/v1/sessions/{managed_session_id}/events",
        )
        if resp.status_code >= 400:
            raise HarnessError(
                f"Anthropic Managed Agents GET /v1/sessions/{managed_session_id}/events "
                f"failed with HTTP {resp.status_code}: {resp.text}"
            )
        payload = resp.json()
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            return list(payload["data"])
        if isinstance(payload, list):
            return list(payload)
        return []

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
        if facets.get("vault_ids") and posture == ExecutionPosture.OBSERVE_ONLY:
            raise PostureViolationError(
                "Facet 'vault_ids' cannot be attached under ObserveOnly execution posture."
            )

        agent_id = str(facets.get("agent_id") or self._resolve_default_agent_id() or "").strip()
        env_id = str(
            facets.get("environment_id") or self._resolve_default_environment_id() or ""
        ).strip()
        if not agent_id or not env_id:
            raise HarnessError(
                "ClaudeManagedDriver requires agent_id and environment_id "
                "(set via facets or ANTHROPIC_MANAGED_AGENT_ID / ANTHROPIC_MANAGED_ENVIRONMENT_ID)."
            )

        effective_prompt = f"{prompt}{_format_repo_context_suffix(repo_ref)}"
        if posture == ExecutionPosture.OBSERVE_ONLY or independent_review:
            effective_prompt = f"{effective_prompt}{_OBSERVE_GUARDRAIL}"

        resources: list[dict[str, Any]] = []
        gh_token: str | None = None
        if (repo_ref is not None or facets.get("extra_repos")) and self._secrets.has_secret(
            self._github_secret_key_name
        ):
            gh_token = self._secrets.get_secret(self._github_secret_key_name)

        if repo_ref is not None:
            primary_res: dict[str, Any] = {
                "type": "github_repository",
                "url": repo_ref.repo_url,
                "checkout": {"type": "commit", "sha": repo_ref.commit_sha},
            }
            if gh_token:
                primary_res["authorization_token"] = gh_token
            resources.append(primary_res)

        for extra in facets.get("extra_repos", []):
            extra_res: dict[str, Any] = {
                "type": "github_repository",
                "url": str(extra["url"]),
                "checkout": {"type": "commit", "sha": str(extra["ref"])},
            }
            if extra.get("mount_path"):
                extra_res["mount_path"] = str(extra["mount_path"])
            if gh_token:
                extra_res["authorization_token"] = gh_token
            resources.append(extra_res)

        body: dict[str, Any] = {
            "agent": agent_id,
            "environment_id": env_id,
            "resources": resources,
            "initial_events": [
                {
                    "type": "user.message",
                    "content": [{"type": "text", "text": effective_prompt}],
                }
            ],
            "metadata": {
                "beast_harness_posture": posture.value,
                "independent_review": "true" if independent_review else "false",
            },
        }
        if "max_budget_usd" in facets:
            body["budget"] = {"max_usd": float(facets["max_budget_usd"])}
        if "vault_ids" in facets:
            body["vault_ids"] = [str(v) for v in facets["vault_ids"]]

        resp = await self._request("POST", "/v1/sessions", json_body=body)
        if resp.status_code >= 400:
            raise HarnessError(
                f"Anthropic Managed Agents POST /v1/sessions failed with HTTP "
                f"{resp.status_code}: {resp.text}"
            )

        data = resp.json()
        raw_sid = data.get("id")
        if not raw_sid or not str(raw_sid).strip():
            raise HarnessError("Anthropic Managed Agents response did not include session id.")
        managed_sid = str(raw_sid).strip()
        self._min_user_messages_by_session[managed_sid] = 1
        run_id = f"{managed_sid}-turn-1"
        mapped_state = _map_managed_session_status(str(data.get("status") or "running"))

        answer: str | None = None
        audit_events: list[dict[str, Any]] = []
        error_detail: str | None = None
        if mapped_state.is_terminal:
            events = await self._fetch_session_events(managed_sid)
            answer, audit_events, error_detail = _extract_turn_events_and_answer(events)
            if error_detail and mapped_state != RunState.CANCELLED:
                mapped_state = RunState.ERROR

        return DriverRunResult(
            native_agent_id=managed_sid,
            run_id=run_id,
            state=mapped_state,
            answer=answer,
            audit_events=audit_events,
            error_detail=error_detail,
        )

    async def send_followup(
        self,
        *,
        session: SessionRecord,
        prompt: str,
        facets: dict[str, Any],
    ) -> DriverRunResult:
        if facets.get("vault_ids") and session.posture == ExecutionPosture.OBSERVE_ONLY:
            raise PostureViolationError(
                "Facet 'vault_ids' cannot be attached under ObserveOnly execution posture."
            )
        effective_prompt = (
            f"{prompt}{_OBSERVE_GUARDRAIL}"
            if session.posture == ExecutionPosture.OBSERVE_ONLY
            else prompt
        )
        body = {
            "events": [
                {
                    "type": "user.message",
                    "content": [{"type": "text", "text": effective_prompt}],
                }
            ]
        }
        resp = await self._request(
            "POST",
            f"/v1/sessions/{session.native_agent_id}/events",
            json_body=body,
        )
        if resp.status_code >= 400:
            raise HarnessError(
                f"Anthropic Managed Agents POST /events failed with HTTP "
                f"{resp.status_code}: {resp.text}"
            )
        prev_turns = self._min_user_messages_by_session.get(session.native_agent_id, 1)
        self._min_user_messages_by_session[session.native_agent_id] = prev_turns + 1
        run_id = f"{session.native_agent_id}-turn-{uuid.uuid4().hex[:6]}"
        return DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=run_id,
            state=RunState.RUNNING,
        )

    async def poll_run(self, *, session: SessionRecord) -> DriverRunResult:
        resp = await self._request("GET", f"/v1/sessions/{session.native_agent_id}")
        if resp.status_code >= 400:
            raise HarnessError(
                f"Anthropic Managed Agents GET /v1/sessions/{session.native_agent_id} "
                f"failed with HTTP {resp.status_code}: {resp.text}"
            )
        data = resp.json()
        mapped_state = _map_managed_session_status(str(data.get("status") or "running"))
        events = await self._fetch_session_events(session.native_agent_id)
        answer, audit_events, error_detail = _extract_turn_events_and_answer(events)
        if error_detail and mapped_state != RunState.CANCELLED:
            mapped_state = RunState.ERROR
        return DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=session.latest_run_id,
            state=mapped_state,
            answer=answer,
            audit_events=audit_events,
            error_detail=error_detail,
        )

    async def _try_sse_stream(
        self,
        session: SessionRecord,
        timeout_seconds: float,
    ) -> DriverRunResult | None:
        headers = self._auth_headers()
        headers["Accept"] = "text/event-stream"
        path = f"/v1/sessions/{session.native_agent_id}/events/stream"
        required_user_messages = self._min_user_messages_by_session.get(session.native_agent_id, 1)

        streamed_events: list[dict[str, Any]] = []
        final_state: RunState | None = None
        seen_user_messages = 0

        async def _consume(client: httpx.AsyncClient) -> None:
            nonlocal final_state, seen_user_messages
            async with client.stream("GET", path, headers=headers, timeout=timeout_seconds) as resp:
                if resp.status_code >= 400:
                    return
                async for line in resp.aiter_lines():
                    stripped = line.strip()
                    if not stripped.startswith("data:"):
                        continue
                    raw_payload = stripped[5:].strip()
                    if not raw_payload or raw_payload == "[DONE]":
                        continue
                    ev = json.loads(raw_payload)
                    if not isinstance(ev, dict):
                        continue
                    streamed_events.append(ev)
                    ev_type = str(ev.get("type") or "")
                    if ev_type == "user.message":
                        seen_user_messages += 1
                    elif ev_type in {"session.status_idle", "turn.completed"}:
                        if 0 < seen_user_messages < required_user_messages:
                            # Historical idle event replayed from an earlier turn; keep reading.
                            continue
                        final_state = RunState.FINISHED
                        break
                    elif ev_type in {"session.status_terminated"}:
                        final_state = RunState.CANCELLED
                        break
                    elif ev_type in {"session.error", "error"}:
                        if 0 < seen_user_messages < required_user_messages:
                            continue
                        final_state = RunState.ERROR
                        break

        try:
            if self._http_client is not None:
                await asyncio.wait_for(_consume(self._http_client), timeout=timeout_seconds)
            else:
                async with httpx.AsyncClient(base_url=self._base_url) as client:
                    await asyncio.wait_for(_consume(client), timeout=timeout_seconds)
        except Exception:
            return None

        if final_state is None:
            return None

        if seen_user_messages == 0 and required_user_messages > 1:
            polled = await self.poll_run(session=session)
            if not polled.state.is_terminal:
                return None
            return polled

        answer, audit_events, error_detail = _extract_turn_events_and_answer(streamed_events)
        if answer is None and final_state == RunState.FINISHED:
            full_events = await self._fetch_session_events(session.native_agent_id)
            answer, audit_events, error_detail = _extract_turn_events_and_answer(full_events)

        return DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=session.latest_run_id,
            state=final_state,
            answer=answer,
            audit_events=audit_events,
            error_detail=error_detail,
        )

    async def wait_run(
        self,
        *,
        session: SessionRecord,
        timeout_seconds: float,
    ) -> DriverRunResult:
        deadline = time.monotonic() + max(0.1, timeout_seconds)
        streamed = await self._try_sse_stream(session, timeout_seconds=max(0.1, timeout_seconds))
        if streamed is not None and streamed.state.is_terminal:
            return streamed

        delay = 0.05
        latest: DriverRunResult | None = None
        while time.monotonic() < deadline:
            latest = await self.poll_run(session=session)
            if latest.state.is_terminal:
                return latest
            await asyncio.sleep(min(delay, max(0.01, deadline - time.monotonic())))
            delay = min(1.0, delay * 1.5)

        return latest if latest is not None else await self.poll_run(session=session)

    async def cancel_run(self, *, session: SessionRecord) -> DriverRunResult:
        await self._request(
            "POST",
            f"/v1/sessions/{session.native_agent_id}/events",
            json_body={"events": [{"type": "user.interrupt"}]},
        )
        archive_resp = await self._request(
            "POST",
            f"/v1/sessions/{session.native_agent_id}/archive",
        )
        if archive_resp.status_code >= 400 and archive_resp.status_code != 404:
            raise HarnessError(
                f"Anthropic Managed Agents archive failed with HTTP "
                f"{archive_resp.status_code}: {archive_resp.text}"
            )
        return DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=session.latest_run_id,
            state=RunState.CANCELLED,
        )


_DEFAULT_CLAUDE_SDK_MODEL = "claude-sonnet-4-6"
_DEFAULT_CLAUDE_SDK_EFFORT = "medium"
_DEFAULT_CLAUDE_TURN_TIMEOUT_SECONDS = 600.0
_MAX_STDERR_LINES = 40
_MAX_STDERR_LINE_CHARS = 512
_MAX_STDERR_CHARS = 4000
_SECRET_ENV_KEY_MARKERS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASS",
    "AUTH",
    "CREDENTIAL",
)


def _classify_claude_stderr_retry(line: str) -> tuple[str, int | None] | None:
    lowered = line.lower()
    if (
        "429" in lowered
        or "rate_limit" in lowered
        or "rate limit" in lowered
        or "too many requests" in lowered
    ):
        return ("rate_limit_429", 429)
    if "529" in lowered or "overloaded" in lowered:
        return ("overloaded_529", 529)
    if "output token limit" in lowered:
        return ("output_token_limit", None)
    return None


def _escape_ttl_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")


def _collect_secret_values(
    api_key: str | None,
    env_overrides: Mapping[str, str],
    *,
    include_ambient_env: bool = False,
) -> tuple[str, ...]:
    candidates: set[str] = set()
    if api_key and api_key.strip():
        candidates.add(api_key.strip())
    sources: list[Mapping[str, str]] = [env_overrides]
    if include_ambient_env:
        sources.append(os.environ)
    for source in sources:
        for key, raw_val in source.items():
            if not isinstance(raw_val, str):
                continue
            cleaned = raw_val.strip()
            if len(cleaned) < 4:
                continue
            upper_key = key.upper()
            if any(marker in upper_key for marker in _SECRET_ENV_KEY_MARKERS):
                candidates.add(cleaned)
    return tuple(sorted(candidates, key=len, reverse=True))


def _redact_secret_values(text: str, secret_values: Sequence[str]) -> str:
    redacted = text
    for secret in secret_values:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _redact_json_value(value: Any, secret_values: Sequence[str]) -> Any:
    if not secret_values:
        return value
    if isinstance(value, str):
        return _redact_secret_values(value, secret_values)
    if isinstance(value, list):
        return [_redact_json_value(item, secret_values) for item in value]
    if isinstance(value, dict):
        return {
            (_redact_secret_values(k, secret_values) if isinstance(k, str) else k): (
                _redact_json_value(v, secret_values)
            )
            for k, v in value.items()
        }
    return value


def _format_redacted_error(
    base_detail: str,
    stderr_lines: Sequence[str],
    secret_values: Sequence[str],
) -> str:
    detail = _redact_secret_values(base_detail, secret_values)
    if stderr_lines:
        stderr_tail = "\n".join(stderr_lines)[-_MAX_STDERR_CHARS:]
        if stderr_tail and stderr_tail not in detail:
            detail = f"{detail} | stderr: {stderr_tail}"
    return detail


@dataclass
class _ActiveClaudeRun:
    run_id: str
    provisional_session_id: str
    task: asyncio.Task[DriverRunResult]
    done: asyncio.Event = field(default_factory=asyncio.Event)
    result: DriverRunResult | None = None
    started_monotonic: float = field(default_factory=time.monotonic)
    last_event_monotonic: float = field(default_factory=time.monotonic)
    phase: str = "starting"
    model: str = _DEFAULT_CLAUDE_SDK_MODEL
    prompt_bytes: int = 0
    turn_timeout_seconds: float = _DEFAULT_CLAUDE_TURN_TIMEOUT_SECONDS
    stderr_lines: list[str] = field(default_factory=list)
    audit_events: list[dict[str, Any]] = field(default_factory=list)
    retry_count: int = 0
    last_retry_reason: str | None = None
    last_http_status: int | None = None
    trace_id: str | None = None
    transport: Any = None

    def build_diagnostics(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "phase": self.phase,
            "elapsed_seconds": round(max(0.0, now - self.started_monotonic), 2),
            "last_activity_seconds_ago": round(max(0.0, now - self.last_event_monotonic), 2),
            "prompt_bytes": self.prompt_bytes,
            "turn_timeout_seconds": self.turn_timeout_seconds,
            "model": self.model,
            "retry_count": self.retry_count,
            "last_retry_reason": self.last_retry_reason,
            "last_http_status": self.last_http_status,
            "tool_call_count": len(self.audit_events),
            "stderr_tail": [line[:256] for line in self.stderr_lines[-10:]],
        }


class ClaudeSdkDriver:
    """Local claude-agent-sdk driver over verified detached read-only worktrees."""

    driver_id = "claude-sdk"

    def __init__(
        self,
        *,
        secrets: SecretProvider | ChainedSecretProvider,
        state_root: Path | None = None,
        secret_key_name: str = "ANTHROPIC_API_KEY",
        cli_binary: str = "claude",
        allow_cli_login: bool = False,
        base_env: Mapping[str, str] | None = None,
        default_model: str = _DEFAULT_CLAUDE_SDK_MODEL,
        default_effort: str = _DEFAULT_CLAUDE_SDK_EFFORT,
    ) -> None:
        self._secrets = ensure_chained_secret_provider(secrets)
        self._state_root = (
            ensure_directory(Path(state_root))
            if state_root is not None
            else ensure_directory(Path(tempfile.gettempdir()) / "beast-harness-claude")
        )
        self._secret_key_name = secret_key_name
        self._cli_binary = cli_binary
        self._allow_cli_login = allow_cli_login
        self._base_env = dict(base_env) if base_env is not None else None
        self._default_model = default_model.strip() or _DEFAULT_CLAUDE_SDK_MODEL
        self._default_effort = default_effort.strip() or _DEFAULT_CLAUDE_SDK_EFFORT
        self._runs: dict[str, DriverRunResult] = {}
        self._active_runs: dict[str, _ActiveClaudeRun] = {}
        self._resolved_session_ids: dict[str, str] = {}

    def _which_cli(self) -> str | None:
        if self._base_env is not None and "PATH" in self._base_env:
            return shutil.which(self._cli_binary, path=self._base_env.get("PATH"))
        return shutil.which(self._cli_binary)

    def is_available(self) -> bool:
        if importlib.util.find_spec("claude_agent_sdk") is None:
            return False
        if self._secrets.has_secret(self._secret_key_name):
            return True
        return self._allow_cli_login and self._which_cli() is not None

    def announce_capabilities_ttl(self) -> list[str]:
        effort_schema = json.dumps(
            {
                "type": "string",
                "enum": ["low", "medium", "high", "max"],
            }
        )
        obj_schema = json.dumps({"type": "object"})
        str_schema = json.dumps({"type": "string", "minLength": 1})
        budget_schema = json.dumps({"type": "number", "minimum": 0.01})
        turns_schema = json.dumps({"type": "integer", "minimum": 1, "maximum": 100})
        bool_schema = json.dumps({"type": "boolean"})
        timeout_schema = json.dumps({"type": "number", "minimum": 1.0, "maximum": 3600.0})
        ttl = f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:beast:endpoint:claude-sdk> a bh:AgentEndpoint ;
    rdfs:label "Claude Agent SDK Local Agent (Policy-Hooked Detached Worktree)" ;
    bh:endpointId "claude-sdk" ;
    bh:driverId "claude-sdk" ;
    bh:costTier "medium" ;
    bh:latencyClass "interactive" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly, bh:ProposeDiff ;
    bh:hasCapability
        bh:LocalDetachedWorktree,
        bh:ReadOnlyPolicyHook,
        bh:AstRipgrepSearch,
        bh:StructuredOutputSchema,
        bh:ThinkingEffortControl,
        bh:FollowUpRunQueue,
        bh:RepoFreePrompt,
        bh:VerifiableToolAuditStream ;
    bh:hasModelProfile [
        a bh:ModelProfile ;
        bh:modelFamily "anthropic" ;
        bh:modelIdentifier "{_escape_ttl_string(self._default_model)}" ;
        bh:contextWindowTokens 200000
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:ThinkingEffortControl ;
        bh:facetKey "thinking_effort" ;
        bh:inputJsonSchema '{effort_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:StructuredOutputSchema ;
        bh:facetKey "structured_output_schema" ;
        bh:inputJsonSchema '{obj_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "model" ;
        bh:inputJsonSchema '{str_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "max_budget_usd" ;
        bh:inputJsonSchema '{budget_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "max_turns" ;
        bh:inputJsonSchema '{turns_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:FollowUpRunQueue ;
        bh:facetKey "background" ;
        bh:inputJsonSchema '{bool_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "turn_timeout_seconds" ;
        bh:inputJsonSchema '{timeout_schema}'
    ] .
"""
        return [ttl]

    def build_agent_options(
        self,
        *,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        resume_session_id: str | None = None,
        api_key: str | None = None,
        stderr_lines: list[str] | None = None,
        on_stderr_line: Any | None = None,
    ) -> Any:
        try:
            import claude_agent_sdk as cas
        except ImportError as exc:
            raise HarnessError("claude extra (claude-agent-sdk) is not installed.") from exc

        async def _observe_only_policy(
            tool_name: str,
            input_data: dict[str, Any],
            _context: Any,
        ) -> Any:
            denial = _check_observe_only_tool_input(
                tool_name,
                input_data if isinstance(input_data, dict) else {},
                workspace_path,
            )
            if denial is not None:
                return cas.PermissionResultDeny(message=denial, interrupt=False)
            return cas.PermissionResultAllow()

        async def _propose_diff_policy(
            tool_name: str,
            input_data: dict[str, Any],
            _context: Any,
        ) -> Any:
            denial = _check_propose_diff_tool_input(
                tool_name,
                input_data if isinstance(input_data, dict) else {},
                workspace_path,
            )
            if denial is not None:
                return cas.PermissionResultDeny(message=denial, interrupt=False)
            return cas.PermissionResultAllow()

        env_overrides: dict[str, str] = (
            scrub_driver_env(self._base_env) if self._base_env is not None else {}
        )
        if not self._allow_cli_login or api_key:
            env_overrides = {
                k: v
                for k, v in env_overrides.items()
                if k.upper() not in _DISALLOWED_CLAUDE_ENV_KEYS
            }
        if not self._allow_cli_login:
            for env_key, subdir in (
                ("HOME", "home"),
                ("CLAUDE_CONFIG_DIR", "claude_config"),
                ("XDG_CONFIG_HOME", "xdg_config"),
                ("XDG_DATA_HOME", "xdg_data"),
                ("XDG_CACHE_HOME", "xdg_cache"),
            ):
                target = ensure_directory(self._state_root / subdir)
                with contextlib.suppress(OSError):
                    target.chmod(0o700)
                env_overrides[env_key] = str(target)
            env_overrides["ENABLE_CLAUDEAI_MCP_SERVERS"] = "false"
            env_overrides["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
            env_overrides["DISABLE_AUTOUPDATER"] = "1"
        if api_key:
            _reject_consumer_oauth_token(api_key)
            env_overrides["ANTHROPIC_API_KEY"] = api_key

        if posture == ExecutionPosture.OBSERVE_ONLY:
            disallowed = list(_MUTATING_CLAUDE_DISALLOWED_TOOLS)
            can_use = _observe_only_policy
        else:
            disallowed = list(_PROPOSE_DIFF_DISALLOWED_TOOLS)
            can_use = _propose_diff_policy

        output_fmt: dict[str, Any] | None = None
        if isinstance(facets.get("structured_output_schema"), dict):
            output_fmt = {
                "type": "json_schema",
                "schema": facets["structured_output_schema"],
            }

        cli_resolved = self._which_cli()
        opts_kwargs: dict[str, Any] = {
            "cwd": workspace_path,
            "disallowed_tools": disallowed,
            "can_use_tool": can_use,
            "env": env_overrides,
            "setting_sources": [],
            "model": str(facets.get("model") or "").strip() or self._default_model,
        }
        has_workspace = bool(workspace_path and workspace_path.strip())
        if not has_workspace:
            builtin_tools: list[str] = []
        elif posture == ExecutionPosture.OBSERVE_ONLY:
            builtin_tools = list(_OBSERVE_ONLY_BUILTIN_TOOLS)
        else:
            builtin_tools = list(_PROPOSE_DIFF_BUILTIN_TOOLS)

        opt_params = inspect.signature(cas.ClaudeAgentOptions).parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in opt_params.values())
        if "tools" in opt_params or accepts_var_kw:
            opts_kwargs["tools"] = builtin_tools

        extra_args: dict[str, str | None] = {"disable-slash-commands": None}
        if not self._allow_cli_login:
            if "mcp_servers" in opt_params or accepts_var_kw:
                opts_kwargs["mcp_servers"] = {}
            if "strict_mcp_config" in opt_params or accepts_var_kw:
                opts_kwargs["strict_mcp_config"] = True
            elif "extra_args" in opt_params:
                extra_args["strict-mcp-config"] = None
        if "extra_args" in opt_params or accepts_var_kw:
            opts_kwargs["extra_args"] = extra_args
        if cli_resolved:
            opts_kwargs["cli_path"] = Path(cli_resolved)
        if stderr_lines is not None:
            secret_values = _collect_secret_values(
                api_key,
                {**(self._base_env or {}), **env_overrides},
                include_ambient_env=(self._base_env is None),
            )

            def _on_stderr(line: str) -> None:
                cleaned = line.strip()
                if not cleaned:
                    return
                redacted = _redact_secret_values(cleaned, secret_values)
                if len(redacted) > _MAX_STDERR_LINE_CHARS:
                    redacted = f"{redacted[: _MAX_STDERR_LINE_CHARS - 3]}..."
                stderr_lines.append(redacted)
                if len(stderr_lines) > _MAX_STDERR_LINES:
                    del stderr_lines[: len(stderr_lines) - _MAX_STDERR_LINES]
                if on_stderr_line is not None:
                    on_stderr_line(redacted)

            opts_kwargs["stderr"] = _on_stderr
        effective_effort = str(facets.get("thinking_effort") or "").strip() or self._default_effort
        if "effort" in opt_params or accepts_var_kw:
            opts_kwargs["effort"] = effective_effort
        if facets.get("max_budget_usd") is not None:
            opts_kwargs["max_budget_usd"] = float(facets["max_budget_usd"])
        if facets.get("max_turns") is not None:
            opts_kwargs["max_turns"] = int(facets["max_turns"])
        if output_fmt is not None:
            opts_kwargs["output_format"] = output_fmt
        if resume_session_id is not None:
            opts_kwargs["resume"] = resume_session_id

        return cas.ClaudeAgentOptions(**opts_kwargs)

    def _prepare_query(
        self,
        *,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        prompt: str,
        resume_session_id: str | None = None,
        stderr_lines: list[str] | None = None,
        on_stderr_line: Any | None = None,
    ) -> tuple[Any, dict[str, Any], str, list[str], tuple[str, ...]]:
        try:
            import claude_agent_sdk as cas
        except ImportError as exc:
            raise HarnessError("claude extra (claude-agent-sdk) is not installed.") from exc

        api_key: str | None = None
        if self._secrets.has_secret(self._secret_key_name):
            api_key = self._secrets.require_secret(self._secret_key_name)
            _reject_consumer_oauth_token(api_key)
        elif not (self._allow_cli_login and self._which_cli()):
            raise HarnessError(
                f"ClaudeSdkDriver requires {self._secret_key_name} "
                "(CLI login fallback is disabled by default)."
            )

        effective_stderr = stderr_lines if stderr_lines is not None else []
        opts = self.build_agent_options(
            workspace_path=workspace_path,
            posture=posture,
            facets=facets,
            resume_session_id=resume_session_id,
            api_key=api_key,
            stderr_lines=effective_stderr,
            on_stderr_line=on_stderr_line,
        )
        secret_values = _collect_secret_values(
            api_key,
            {**(self._base_env or {}), **opts.env},
            include_ambient_env=(self._base_env is None),
        )

        query_kwargs: dict[str, Any] = {"prompt": prompt, "options": opts}
        sig = inspect.signature(cas.query)
        if "transport" in sig.parameters:
            transport_base = (
                dict(opts.env)
                if self._base_env is not None
                else {**scrub_driver_env(os.environ), **opts.env}
            )
            query_kwargs["transport"] = _build_isolated_claude_transport(
                prompt,
                opts,
                base_env=transport_base,
            )
        elif self._base_env is not None:
            raise HarnessError("claude-agent-sdk does not support isolated transport.")

        provisional_session_id = resume_session_id or f"claude-{uuid.uuid4().hex[:12]}"
        return cas, query_kwargs, provisional_session_id, effective_stderr, secret_values

    async def _execute_query(
        self,
        *,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        prompt: str,
        resume_session_id: str | None = None,
        prepared: tuple[Any, dict[str, Any], str, list[str], tuple[str, ...]] | None = None,
        run_id: str | None = None,
        active_state: _ActiveClaudeRun | None = None,
    ) -> DriverRunResult:
        started = active_state.started_monotonic if active_state is not None else time.monotonic()
        timeout_s = float(
            facets.get("turn_timeout_seconds") or _DEFAULT_CLAUDE_TURN_TIMEOUT_SECONDS
        )
        model_name = str(facets.get("model") or "").strip() or self._default_model
        prompt_bytes = len(prompt.encode("utf-8"))
        trace_id = (
            active_state.trace_id if active_state is not None else None
        ) or get_current_trace_id()

        if prepared is None:
            cas, query_kwargs, resolved_session_id, stderr_lines, secret_values = (
                self._prepare_query(
                    workspace_path=workspace_path,
                    posture=posture,
                    facets=facets,
                    prompt=prompt,
                    resume_session_id=resume_session_id,
                    stderr_lines=active_state.stderr_lines if active_state is not None else None,
                )
            )
        else:
            cas, query_kwargs, resolved_session_id, stderr_lines, secret_values = prepared

        initial_session_id = resolved_session_id
        transport = query_kwargs.get("transport")
        if active_state is not None:
            active_state.transport = transport
            active_state.phase = "awaiting_model"
            active_state.last_event_monotonic = time.monotonic()

        text_parts: list[str] = []
        audit_events: list[dict[str, Any]] = (
            active_state.audit_events if active_state is not None else []
        )
        structured_output: dict[str, Any] | None = None
        final_result_text: str | None = None
        error_detail: str | None = None
        state = RunState.FINISHED
        final_phase = "completed"

        async def _consume_stream() -> None:
            nonlocal \
                resolved_session_id, \
                structured_output, \
                final_result_text, \
                error_detail, \
                state, \
                final_phase
            async for msg in cas.query(**query_kwargs):
                if active_state is not None:
                    active_state.last_event_monotonic = time.monotonic()
                if isinstance(msg, cas.AssistantMessage):
                    if active_state is not None:
                        active_state.phase = "streaming"
                    for block in msg.content:
                        if isinstance(block, cas.TextBlock) and block.text:
                            text_parts.append(block.text)
                        elif isinstance(block, cas.ToolUseBlock):
                            if active_state is not None:
                                active_state.phase = "tool_use"
                            audit_events.append(
                                {
                                    "type": "tool_use",
                                    "id": block.id,
                                    "name": block.name,
                                }
                            )
                elif isinstance(msg, cas.ResultMessage):
                    usage_ev = _claude_usage_event(msg)
                    if usage_ev is not None:
                        audit_events.append(usage_ev)
                    if msg.session_id:
                        resolved_session_id = str(msg.session_id)
                        if initial_session_id and resolved_session_id != initial_session_id:
                            self._resolved_session_ids[initial_session_id] = resolved_session_id
                    if msg.result:
                        final_result_text = str(msg.result)
                    if isinstance(msg.structured_output, dict):
                        structured_output = msg.structured_output
                    if msg.is_error:
                        state = RunState.ERROR
                        final_phase = "error"
                        errs = getattr(msg, "errors", None)
                        raw_error_detail = (
                            "; ".join(str(e) for e in errs)
                            if errs
                            else (final_result_text or "Claude SDK query reported is_error=True")
                        )
                        error_detail = _format_redacted_error(
                            raw_error_detail,
                            stderr_lines,
                            secret_values,
                        )

        with start_span(
            "driver_turn",
            trace_id=trace_id,
            attributes={
                "endpoint_id": "claude-sdk",
                "driver_id": "claude-sdk",
                "model": model_name,
                "prompt_bytes": prompt_bytes,
                "estimated_tokens": max(1, prompt_bytes // 4),
                "turn_timeout_seconds": timeout_s,
            },
        ) as span:

            async def _run_bounded_cleanup(coro: Any, *, timeout: float = 5.0) -> None:
                cleanup_task = asyncio.create_task(coro)
                c_done, _ = await asyncio.wait({cleanup_task}, timeout=timeout)
                if not c_done:
                    cleanup_task.cancel()
                    with contextlib.suppress(Exception):
                        await asyncio.wait({cleanup_task}, timeout=1.0)
                else:
                    with contextlib.suppress(Exception):
                        cleanup_task.result()

            async def _close_transport_immediately() -> None:
                if transport is None:
                    return
                if hasattr(transport, "force_close"):
                    with contextlib.suppress(Exception):
                        await _run_bounded_cleanup(transport.force_close(), timeout=6.0)
                elif hasattr(transport, "close"):
                    with contextlib.suppress(Exception):
                        await _run_bounded_cleanup(transport.close(), timeout=6.0)

            stream_task: asyncio.Task[None] | None = None
            try:
                stream_task = asyncio.create_task(_consume_stream())
                done, _ = await asyncio.wait({stream_task}, timeout=timeout_s)
                if not done:
                    stream_task.cancel()
                    await _close_transport_immediately()
                    with contextlib.suppress(Exception):
                        await asyncio.wait({stream_task}, timeout=3.0)
                    raise TimeoutError
                stream_task.result()
            except TimeoutError:
                elapsed = round(max(0.0, time.monotonic() - started), 2)
                state = RunState.ERROR
                final_phase = "timed_out"
                if active_state is not None:
                    active_state.phase = "timed_out"
                    active_state.retry_count += 1
                    active_state.last_retry_reason = "timeout"
                METRICS.inc_driver_retry(endpoint="claude-sdk", reason="timeout")
                span.add_event(
                    "driver_timeout", {"duration_seconds": elapsed, "retry_reason": "timeout"}
                )
                span.set_error("TimeoutError", "timeout")
                error_detail = _format_redacted_error(
                    f"ClaudeSdkDriver turn timed out after {timeout_s:.1f}s (elapsed={elapsed}s)",
                    stderr_lines,
                    secret_values,
                )
            except asyncio.CancelledError:
                if stream_task is not None and not stream_task.done():
                    stream_task.cancel()
                    with contextlib.suppress(Exception):
                        await asyncio.wait({stream_task}, timeout=2.0)
                await _close_transport_immediately()
                if active_state is not None:
                    active_state.phase = "cancelled"
                METRICS.observe_driver_turn(
                    endpoint="claude-sdk",
                    status=RunState.CANCELLED.value,
                    duration_seconds=time.monotonic() - started,
                )
                span.set_attribute("status", RunState.CANCELLED.value)
                raise
            except Exception as exc:
                if active_state is not None:
                    active_state.phase = "error"
                elapsed = time.monotonic() - started
                METRICS.observe_driver_turn(
                    endpoint="claude-sdk",
                    status=RunState.ERROR.value,
                    duration_seconds=elapsed,
                )
                span.set_error(type(exc).__name__, "driver_error")
                detail = _format_redacted_error(str(exc), stderr_lines, secret_values)
                if isinstance(exc, HarnessError):
                    raise HarnessError(detail, trace_id=trace_id) from None
                raise HarnessError(
                    f"ClaudeSdkDriver query failed: {detail}", trace_id=trace_id
                ) from None

            elapsed = time.monotonic() - started
            if active_state is not None:
                active_state.phase = final_phase
            span.set_attribute("status", state.value)
            span.set_attribute("phase", final_phase)
            span.set_attribute("duration_seconds", round(elapsed, 2))
            span.set_attribute("tool_call_count", len(audit_events))
            if active_state is not None:
                span.set_attribute("retry_count", active_state.retry_count)
                if active_state.last_http_status is not None:
                    span.set_attribute("http_status", active_state.last_http_status)
            METRICS.observe_driver_turn(
                endpoint="claude-sdk",
                status=state.value,
                duration_seconds=elapsed,
            )

        answer = final_result_text or ("\n".join(text_parts).strip() if text_parts else None)
        if answer is not None:
            answer = _redact_secret_values(answer, secret_values)
        if structured_output is None and isinstance(facets.get("structured_output_schema"), dict):
            candidates = [
                *([final_result_text] if final_result_text else []),
                *reversed(text_parts),
            ]
            for cand in candidates:
                try:
                    parsed = json.loads(cand.strip())
                    if isinstance(parsed, dict):
                        structured_output = parsed
                        break
                except json.JSONDecodeError:
                    continue
        if structured_output is not None:
            structured_output = _redact_json_value(structured_output, secret_values)

        diag = (
            active_state.build_diagnostics()
            if active_state is not None
            else {
                "phase": final_phase,
                "elapsed_seconds": round(max(0.0, time.monotonic() - started), 2),
                "prompt_bytes": prompt_bytes,
                "turn_timeout_seconds": timeout_s,
                "model": model_name,
                "tool_call_count": len(audit_events),
                "stderr_tail": [line[:256] for line in stderr_lines[-10:]],
            }
        )
        effective_run_id = run_id or f"{resolved_session_id}-run-{uuid.uuid4().hex[:6]}"
        result = DriverRunResult(
            native_agent_id=resolved_session_id,
            run_id=effective_run_id,
            state=state,
            answer=answer,
            structured_output=structured_output,
            audit_events=list(audit_events),
            error_detail=error_detail,
            trace_id=trace_id,
            driver_phase=final_phase,
            driver_diagnostics=diag,
        )
        self._runs[effective_run_id] = result
        return result

    async def _launch_query(
        self,
        *,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        prompt: str,
        resume_session_id: str | None = None,
    ) -> DriverRunResult:
        shared_stderr: list[str] = []
        active_holder: list[_ActiveClaudeRun] = []
        trace_id = get_current_trace_id()
        timeout_s = float(
            facets.get("turn_timeout_seconds") or _DEFAULT_CLAUDE_TURN_TIMEOUT_SECONDS
        )
        model_name = str(facets.get("model") or "").strip() or self._default_model
        prompt_bytes = len(prompt.encode("utf-8"))

        def _on_stderr_event(redacted_line: str) -> None:
            classified = _classify_claude_stderr_retry(redacted_line)
            if classified is None:
                return
            reason, http_status = classified
            METRICS.inc_driver_retry(endpoint="claude-sdk", reason=reason)
            if active_holder:
                st = active_holder[0]
                st.retry_count += 1
                st.last_retry_reason = reason
                st.last_http_status = http_status
                st.phase = f"retrying_{http_status}" if http_status else reason
                st.last_event_monotonic = time.monotonic()

        prepared = self._prepare_query(
            workspace_path=workspace_path,
            posture=posture,
            facets=facets,
            prompt=prompt,
            resume_session_id=resume_session_id,
            stderr_lines=shared_stderr,
            on_stderr_line=_on_stderr_event,
        )
        _, _, provisional_session_id, _, secret_values = prepared
        run_id = f"{provisional_session_id}-run-{uuid.uuid4().hex[:6]}"

        run_in_background = facets.get("background", True) is not False
        if not run_in_background:
            return await self._execute_query(
                workspace_path=workspace_path,
                posture=posture,
                facets=facets,
                prompt=prompt,
                resume_session_id=resume_session_id,
                prepared=prepared,
                run_id=run_id,
            )

        done = asyncio.Event()

        async def _runner() -> DriverRunResult:
            res: DriverRunResult | None = None
            try:
                res = await self._execute_query(
                    workspace_path=workspace_path,
                    posture=posture,
                    facets=facets,
                    prompt=prompt,
                    resume_session_id=resume_session_id,
                    prepared=prepared,
                    run_id=run_id,
                    active_state=active_holder[0] if active_holder else None,
                )
                return res
            except asyncio.CancelledError:
                diag = active_holder[0].build_diagnostics() if active_holder else {}
                res = DriverRunResult(
                    native_agent_id=provisional_session_id,
                    run_id=run_id,
                    state=RunState.CANCELLED,
                    audit_events=list(active_holder[0].audit_events) if active_holder else [],
                    trace_id=trace_id,
                    driver_phase="cancelled",
                    driver_diagnostics=diag,
                )
                self._runs[run_id] = res
                return res
            except Exception as exc:
                diag = active_holder[0].build_diagnostics() if active_holder else {}
                res = DriverRunResult(
                    native_agent_id=provisional_session_id,
                    run_id=run_id,
                    state=RunState.ERROR,
                    audit_events=list(active_holder[0].audit_events) if active_holder else [],
                    error_detail=_redact_secret_values(str(exc), secret_values),
                    trace_id=trace_id,
                    driver_phase="error",
                    driver_diagnostics=diag,
                )
                self._runs[run_id] = res
                return res
            finally:
                if active_holder:
                    active_holder[0].result = res
                done.set()

        task = asyncio.create_task(_runner())
        active = _ActiveClaudeRun(
            run_id=run_id,
            provisional_session_id=provisional_session_id,
            task=task,
            done=done,
            model=model_name,
            prompt_bytes=prompt_bytes,
            turn_timeout_seconds=timeout_s,
            stderr_lines=shared_stderr,
            trace_id=trace_id,
        )
        active_holder.append(active)
        self._active_runs[run_id] = active
        return DriverRunResult(
            native_agent_id=provisional_session_id,
            run_id=run_id,
            state=RunState.RUNNING,
            trace_id=trace_id,
            driver_phase=active.phase,
            driver_diagnostics=active.build_diagnostics(),
        )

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
        ws_path = repo_ref.local_worktree_path if repo_ref is not None else None
        effective_prompt = f"{prompt}{_format_repo_context_suffix(repo_ref)}"
        if posture == ExecutionPosture.OBSERVE_ONLY or independent_review:
            effective_prompt = f"{effective_prompt}{_OBSERVE_GUARDRAIL}"
        return await self._launch_query(
            workspace_path=ws_path,
            posture=posture,
            facets=facets,
            prompt=effective_prompt,
            resume_session_id=None,
        )

    async def send_followup(
        self,
        *,
        session: SessionRecord,
        prompt: str,
        facets: dict[str, Any],
    ) -> DriverRunResult:
        active = self._active_runs.get(session.latest_run_id)
        if active is not None:
            if not active.done.is_set():
                raise HarnessError(
                    "Cannot send follow-up while an active Claude run is still executing; "
                    "wait for completion or cancel the active run first."
                )
            self._active_runs.pop(session.latest_run_id, None)
            if active.result is not None and active.result.native_agent_id:
                self._resolved_session_ids[session.native_agent_id] = active.result.native_agent_id

        completed = self._runs.get(session.latest_run_id)
        if (
            completed is not None
            and completed.native_agent_id
            and completed.native_agent_id != session.native_agent_id
        ):
            self._resolved_session_ids[session.native_agent_id] = completed.native_agent_id

        resume_id = self._resolved_session_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        merged_facets = {**session.facets, **facets}
        effective_prompt = (
            f"{prompt}{_OBSERVE_GUARDRAIL}"
            if session.posture == ExecutionPosture.OBSERVE_ONLY
            else prompt
        )
        return await self._launch_query(
            workspace_path=session.worktree_path,
            posture=session.posture,
            facets=merged_facets,
            prompt=effective_prompt,
            resume_session_id=resume_id,
        )

    async def poll_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._active_runs.get(session.latest_run_id)
        if active is not None:
            if active.done.is_set():
                self._active_runs.pop(session.latest_run_id, None)
                if active.result is not None:
                    return active.result
                if session.latest_run_id in self._runs:
                    return self._runs[session.latest_run_id]
            else:
                return DriverRunResult(
                    native_agent_id=session.native_agent_id,
                    run_id=session.latest_run_id,
                    state=RunState.RUNNING,
                    audit_events=list(active.audit_events),
                    trace_id=active.trace_id or session.trace_id,
                    driver_phase=active.phase,
                    driver_diagnostics=active.build_diagnostics(),
                )
        if session.latest_run_id in self._runs:
            return self._runs[session.latest_run_id]
        if not session.status.is_terminal:
            return DriverRunResult(
                native_agent_id=session.native_agent_id,
                run_id=session.latest_run_id,
                state=RunState.ERROR,
                error_detail=(
                    "Local claude-sdk process was lost "
                    "(daemon restarted while run was in progress)."
                ),
                trace_id=session.trace_id,
                driver_phase="orphaned",
                driver_diagnostics={"phase": "orphaned"},
            )
        return DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=session.latest_run_id,
            state=session.status,
            answer=session.answer,
            structured_output=session.structured_output,
            error_detail=session.error_detail,
            trace_id=session.trace_id,
            driver_phase=session.driver_phase,
            driver_diagnostics=dict(session.driver_diagnostics),
        )

    async def wait_run(
        self,
        *,
        session: SessionRecord,
        timeout_seconds: float,
    ) -> DriverRunResult:
        active = self._active_runs.get(session.latest_run_id)
        if active is not None and not active.done.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    active.done.wait(),
                    timeout=max(0.1, float(timeout_seconds)),
                )
        return await self.poll_run(session=session)

    async def cancel_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._active_runs.pop(session.latest_run_id, None)
        if active is not None and not active.task.done():
            active.task.cancel()
            with contextlib.suppress(asyncio.CancelledError, TimeoutError):
                await asyncio.wait_for(active.done.wait(), timeout=5.0)
        cancelled = DriverRunResult(
            native_agent_id=session.native_agent_id,
            run_id=session.latest_run_id,
            state=RunState.CANCELLED,
        )
        self._runs[session.latest_run_id] = cancelled
        return cancelled
