"""Workspace-mounted, policy-hooked Google Antigravity SDK driver."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, create_model

from beast_harness.secrets import ChainedSecretProvider, ensure_chained_secret_provider
from beast_harness.telemetry import METRICS, get_current_trace_id, start_span
from beast_harness.types import (
    BH_NS,
    CapabilityValidationError,
    DriverRunResult,
    EndpointDescriptor,
    ExecutionPosture,
    HarnessError,
    RunState,
    SecretProvider,
    SessionRecord,
    VerifiedRepoRef,
    ensure_directory,
)

_OBSERVE_GUARDRAIL = (
    "\n\n[OBSERVE_ONLY GUARDRAIL: Inspect the repository at the pinned commit only. "
    "Do NOT modify files, create branches, commit changes, push refs, or open pull requests.]"
)

_DEFAULT_ANTIGRAVITY_MODEL = "gemini-3.8-flash"
_DEFAULT_ANTIGRAVITY_TURN_TIMEOUT_SECONDS = 300.0
# Default hard cap calibrated from p95 (=101) of finished antigravity-sdk sessions (#46).
_DEFAULT_ANTIGRAVITY_MAX_TOOL_CALLS = 100
_MAX_ANTIGRAVITY_TOOL_CALLS = 500
_DEFAULT_STOP_CLEANUP_TIMEOUT_SECONDS = 5.0


class _ToolCallLimitError(Exception):
    """Raised internally when a turn exceeds its configured max_tool_calls cap."""

    def __init__(self, *, tool_calls: int, limit: int) -> None:
        self.tool_calls = tool_calls
        self.limit = limit
        super().__init__(f"tool_call_limit ({tool_calls}/{limit})")


def _resolve_model_name(facets: dict[str, Any]) -> str:
    raw = facets.get("model")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return _DEFAULT_ANTIGRAVITY_MODEL


def _resolve_max_tool_calls(facets: dict[str, Any]) -> int:
    if "max_tool_calls" not in facets or facets["max_tool_calls"] is None:
        return _DEFAULT_ANTIGRAVITY_MAX_TOOL_CALLS
    raw = facets["max_tool_calls"]
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise CapabilityValidationError(
            f"max_tool_calls must be an integer between 1 and {_MAX_ANTIGRAVITY_TOOL_CALLS}."
        )
    if raw < 1 or raw > _MAX_ANTIGRAVITY_TOOL_CALLS:
        raise CapabilityValidationError(
            f"max_tool_calls must be between 1 and {_MAX_ANTIGRAVITY_TOOL_CALLS}, got {raw}."
        )
    return raw


def _format_tool_budget_suffix(max_tool_calls: int) -> str:
    warn_at = max(1, int(max_tool_calls * 0.8))
    return (
        f"\n\n[TOOL-CALL BUDGET: At most {max_tool_calls} tool calls are permitted in this turn. "
        f"Synthesize and return your final answer well before reaching {warn_at} tool calls; "
        f"exceeding {max_tool_calls} aborts the turn with no verdict.]"
    )


def _redact_api_key(text: str, api_key: str | None) -> str:
    if api_key and api_key.strip():
        return text.replace(api_key.strip(), "[REDACTED]")
    return text


def _classify_agy_error(text: str) -> tuple[str | None, int | None]:
    lowered = text.lower()
    if (
        "429" in lowered
        or "resource_exhausted" in lowered
        or "rate limit" in lowered
        or "quota" in lowered
    ):
        return ("rate_limit_429", 429)
    if "529" in lowered or "503" in lowered or "overloaded" in lowered or "unavailable" in lowered:
        return ("overloaded_529", 529)
    return (None, None)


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


def _schema_node_to_py_type(prop_spec: dict[str, Any], model_prefix: str) -> Any:
    raw_t = str(prop_spec.get("type", "string"))
    if raw_t == "string":
        return str
    if raw_t == "boolean":
        return bool
    if raw_t == "integer":
        return int
    if raw_t == "number":
        return float
    if raw_t == "array":
        item_spec = prop_spec.get("items")
        if isinstance(item_spec, dict):
            inner_t = _schema_node_to_py_type(item_spec, f"{model_prefix}Item")
            return list[inner_t]  # type: ignore[valid-type]
        return list[str]
    if raw_t == "object":
        return _json_schema_to_pydantic_model(prop_spec, default_title=model_prefix)
    raise CapabilityValidationError(f"Unsupported structured_output_schema field type: {raw_t!r}.")


def _json_schema_to_pydantic_model(
    schema: dict[str, Any],
    *,
    default_title: str = "StructuredHarnessResponse",
) -> type[BaseModel]:
    title = str(schema.get("title") or default_title)
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        raise CapabilityValidationError(
            f"structured_output_schema object {title!r} must declare non-empty 'properties'."
        )
    required_set = set(schema.get("required", []))
    field_defs: dict[str, Any] = {}
    for prop_name, prop_spec in props.items():
        if not isinstance(prop_spec, dict):
            raise CapabilityValidationError(
                f"Property {prop_name!r} in {title!r} must be a schema object."
            )
        py_t = _schema_node_to_py_type(prop_spec, f"{title}_{prop_name}")
        if prop_name in required_set:
            field_defs[prop_name] = (py_t, ...)
        else:
            field_defs[prop_name] = (py_t | None, None)
    return create_model(title, **field_defs)


@dataclass
class _ActiveAgyRun:
    provisional_id: str
    run_id: str
    save_dir: Path
    task: asyncio.Task[DriverRunResult]
    response: Any = None
    real_conv_id: str | None = None
    cancelled: bool = False
    result: DriverRunResult | None = None
    closed: bool = field(default=False)
    started_monotonic: float = field(default_factory=time.monotonic)
    last_event_monotonic: float = field(default_factory=time.monotonic)
    phase: str = "starting"
    model: str = _DEFAULT_ANTIGRAVITY_MODEL
    prompt_bytes: int = 0
    turn_timeout_seconds: float = _DEFAULT_ANTIGRAVITY_TURN_TIMEOUT_SECONDS
    max_tool_calls: int = _DEFAULT_ANTIGRAVITY_MAX_TOOL_CALLS
    step_count: int = 0
    tool_call_count: int = 0
    audit_events: list[dict[str, Any]] = field(default_factory=list)
    retry_count: int = 0
    last_retry_reason: str | None = None
    last_http_status: int | None = None
    trace_id: str | None = None

    def build_diagnostics(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "phase": self.phase,
            "elapsed_seconds": round(max(0.0, now - self.started_monotonic), 2),
            "last_activity_seconds_ago": round(max(0.0, now - self.last_event_monotonic), 2),
            "prompt_bytes": self.prompt_bytes,
            "turn_timeout_seconds": self.turn_timeout_seconds,
            "max_tool_calls": self.max_tool_calls,
            "model": self.model,
            "step_count": self.step_count,
            "tool_call_count": self.tool_call_count,
            "retry_count": self.retry_count,
            "last_retry_reason": self.last_retry_reason,
            "last_http_status": self.last_http_status,
        }


class AntigravitySdkDriver:
    driver_id = "antigravity-sdk"

    def __init__(
        self,
        *,
        secrets: SecretProvider | ChainedSecretProvider,
        state_root: Path,
        secret_key_name: str = "GEMINI_API_KEY",
        stop_cleanup_timeout_seconds: float = _DEFAULT_STOP_CLEANUP_TIMEOUT_SECONDS,
    ) -> None:
        self._secrets = ensure_chained_secret_provider(secrets)
        self._state_root = Path(state_root)
        self._secret_key_name = secret_key_name
        self._stop_cleanup_timeout_seconds = max(0.01, float(stop_cleanup_timeout_seconds))
        self._active_runs: dict[str, _ActiveAgyRun] = {}
        self._completed_runs: dict[str, DriverRunResult] = {}
        self._resolved_conv_ids: dict[str, str] = {}
        self._save_dirs: dict[str, Path] = {}

    def is_available(self) -> bool:
        try:
            spec = importlib.util.find_spec("google.antigravity")
        except ModuleNotFoundError:
            return False
        return spec is not None and self._secrets.has_secret(self._secret_key_name)

    def announce_capabilities_ttl(self) -> list[str]:
        effort_schema = json.dumps(
            {
                "type": "string",
                "enum": ["minimal", "low", "medium", "high", "extra_high"],
            }
        )
        obj_schema = json.dumps({"type": "object"})
        str_schema = json.dumps({"type": "string", "minLength": 1})
        bool_schema = json.dumps({"type": "boolean"})
        timeout_schema = json.dumps({"type": "number", "minimum": 1.0, "maximum": 3600.0})
        max_tools_schema = json.dumps(
            {"type": "integer", "minimum": 1, "maximum": _MAX_ANTIGRAVITY_TOOL_CALLS}
        )
        ttl = f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:beast:endpoint:antigravity-sdk> a bh:AgentEndpoint ;
    rdfs:label "Google Antigravity SDK Local Agent (Policy-Hooked)" ;
    bh:endpointId "antigravity-sdk" ;
    bh:driverId "antigravity-sdk" ;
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
        bh:RepoFreePrompt ;
    bh:hasModelProfile [
        a bh:ModelProfile ;
        bh:modelFamily "google" ;
        bh:modelIdentifier "{_DEFAULT_ANTIGRAVITY_MODEL}" ;
        bh:contextWindowTokens 1000000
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
        bh:forCapability bh:FollowUpRunQueue ;
        bh:facetKey "background" ;
        bh:inputJsonSchema '{bool_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "turn_timeout_seconds" ;
        bh:inputJsonSchema '{timeout_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "max_tool_calls" ;
        bh:inputJsonSchema '{max_tools_schema}'
    ] .
"""
        return [ttl]

    def build_local_agent_config(
        self,
        *,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        conversation_id: str | None = None,
        save_dir: str | None = None,
        app_data_dir: str | None = None,
        api_key: str | None = None,
    ) -> Any:
        try:
            from google import antigravity as agy
            from google.antigravity.hooks import policy as agy_policy
        except ImportError as exc:
            raise HarnessError("google-antigravity extra is not installed.") from exc

        resolved_key = (
            api_key if api_key is not None else self._secrets.get_secret(self._secret_key_name)
        )
        workspaces = [workspace_path] if workspace_path else []

        if not workspace_path:
            enabled_tools = [agy.BuiltinTools.FINISH]
            policies = [
                agy_policy.deny_all(),
                agy_policy.allow(agy.BuiltinTools.FINISH),
            ]
        elif posture == ExecutionPosture.OBSERVE_ONLY:
            enabled_tools = [
                agy.BuiltinTools.LIST_DIR,
                agy.BuiltinTools.SEARCH_DIR,
                agy.BuiltinTools.FIND_FILE,
                agy.BuiltinTools.VIEW_FILE,
                agy.BuiltinTools.FINISH,
            ]
            policies = [
                agy_policy.deny_all(),
                *(agy_policy.allow(tool) for tool in enabled_tools),
            ]
        else:
            enabled_tools = [
                agy.BuiltinTools.LIST_DIR,
                agy.BuiltinTools.SEARCH_DIR,
                agy.BuiltinTools.FIND_FILE,
                agy.BuiltinTools.VIEW_FILE,
                agy.BuiltinTools.CREATE_FILE,
                agy.BuiltinTools.EDIT_FILE,
                agy.BuiltinTools.FINISH,
            ]
            policies = [agy_policy.workspace_only(workspace_path)]

        capabilities = agy.CapabilitiesConfig(
            enable_subagents=False,
            enabled_tools=enabled_tools,
        )

        response_schema: type[BaseModel] | None = None
        if "structured_output_schema" in facets and isinstance(
            facets["structured_output_schema"], dict
        ):
            response_schema = _json_schema_to_pydantic_model(facets["structured_output_schema"])

        resolved_model = _resolve_model_name(facets)
        models_list: list[Any] | None = None
        if "thinking_effort" in facets and resolved_key:
            level = agy.ThinkingLevel(str(facets["thinking_effort"]))
            models_list = [
                agy.ModelTarget(
                    name=resolved_model,
                    types=[agy.ModelType.TEXT],
                    endpoint=agy.GeminiAPIEndpoint(
                        api_key=resolved_key,
                        options=agy.GeminiModelOptions(thinking_level=level),
                    ),
                )
            ]

        cfg_kwargs: dict[str, Any] = {
            "capabilities": capabilities,
            "policies": policies,
            "workspaces": workspaces,
            "response_schema": response_schema,
        }
        if conversation_id is not None:
            cfg_kwargs["conversation_id"] = conversation_id
        if save_dir is not None:
            cfg_kwargs["save_dir"] = str(Path(save_dir).resolve())
        if app_data_dir is not None:
            cfg_kwargs["app_data_dir"] = str(Path(app_data_dir).resolve())
        if models_list is not None:
            cfg_kwargs["models"] = models_list
        else:
            cfg_kwargs["model"] = resolved_model
        if resolved_key:
            cfg_kwargs["api_key"] = resolved_key

        return agy.LocalAgentConfig(**cfg_kwargs)

    def _lookup_active(self, native_agent_id: str) -> _ActiveAgyRun | None:
        direct = self._active_runs.get(native_agent_id)
        if direct is not None:
            return direct
        for active in self._active_runs.values():
            if active.real_conv_id == native_agent_id:
                return active
        return None

    async def _finalize_active(self, active: _ActiveAgyRun) -> DriverRunResult:
        if not active.task.done():
            return DriverRunResult(
                native_agent_id=active.real_conv_id or active.provisional_id,
                run_id=active.run_id,
                state=RunState.RUNNING,
                audit_events=list(active.audit_events),
                trace_id=active.trace_id,
                driver_phase=active.phase,
                driver_diagnostics=active.build_diagnostics(),
            )

        if active.result is not None:
            res = active.result
        else:
            try:
                res = active.task.result()
            except asyncio.CancelledError:
                res = DriverRunResult(
                    native_agent_id=active.real_conv_id or active.provisional_id,
                    run_id=active.run_id,
                    state=RunState.CANCELLED,
                    audit_events=list(active.audit_events),
                    trace_id=active.trace_id,
                    driver_phase="cancelled",
                    driver_diagnostics=active.build_diagnostics(),
                )
            except Exception as exc:
                res = DriverRunResult(
                    native_agent_id=active.real_conv_id or active.provisional_id,
                    run_id=active.run_id,
                    state=RunState.ERROR,
                    audit_events=list(active.audit_events),
                    error_detail=f"AntigravitySdkDriver execution failed: {exc}",
                    trace_id=active.trace_id,
                    driver_phase="error",
                    driver_diagnostics=active.build_diagnostics(),
                )
            active.result = res

        if not active.closed:
            active.closed = True
            self._active_runs.pop(active.provisional_id, None)
            if active.real_conv_id:
                self._resolved_conv_ids[active.provisional_id] = active.real_conv_id
                self._save_dirs[active.real_conv_id] = active.save_dir
            self._save_dirs[active.provisional_id] = active.save_dir
            self._completed_runs[active.run_id] = res
        return res

    def _spawn_turn(
        self,
        *,
        provisional_id: str,
        run_id: str,
        save_dir: Path,
        resume_conv_id: str | None,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: dict[str, Any],
        prompt: str,
    ) -> _ActiveAgyRun:
        holder: list[_ActiveAgyRun] = []
        trace_id = get_current_trace_id()
        timeout_s = float(
            facets.get("turn_timeout_seconds") or _DEFAULT_ANTIGRAVITY_TURN_TIMEOUT_SECONDS
        )
        max_tool_calls = _resolve_max_tool_calls(facets)
        model_name = _resolve_model_name(facets)
        prompt_bytes = len(prompt.encode("utf-8"))
        started = time.monotonic()
        cleanup_timeout_s = self._stop_cleanup_timeout_seconds

        async def _run_turn() -> DriverRunResult:
            try:
                from google import antigravity as agy
            except ImportError as exc:
                return DriverRunResult(
                    native_agent_id=resume_conv_id or provisional_id,
                    run_id=run_id,
                    state=RunState.ERROR,
                    error_detail=f"google-antigravity extra is not installed: {exc}",
                    trace_id=trace_id,
                    driver_phase="error",
                )

            api_key: str | None = None
            with start_span(
                "driver_turn",
                trace_id=trace_id,
                attributes={
                    "endpoint_id": "antigravity-sdk",
                    "driver_id": "antigravity-sdk",
                    "model": model_name,
                    "prompt_bytes": prompt_bytes,
                    "estimated_tokens": max(1, prompt_bytes // 4),
                    "turn_timeout_seconds": timeout_s,
                    "max_tool_calls": max_tool_calls,
                },
            ) as span:
                try:
                    # Single secret lookup per turn (preserves single-use credential brokers).
                    api_key = self._secrets.require_secret(self._secret_key_name)
                    resolved_save = ensure_directory(save_dir).resolve()
                    app_data_dir = ensure_directory(self._state_root / "app_data").resolve()
                    cfg = self.build_local_agent_config(
                        workspace_path=workspace_path,
                        posture=posture,
                        facets=facets,
                        conversation_id=resume_conv_id,
                        save_dir=str(resolved_save),
                        app_data_dir=str(app_data_dir),
                        api_key=api_key,
                    )

                    async def _run_bounded_cleanup(
                        coro: Any, *, timeout: float = cleanup_timeout_s
                    ) -> None:
                        cleanup_task = asyncio.create_task(coro)
                        c_done, _ = await asyncio.wait({cleanup_task}, timeout=timeout)
                        if not c_done:
                            cleanup_task.cancel()
                            with contextlib.suppress(Exception):
                                await asyncio.wait({cleanup_task}, timeout=min(1.0, timeout))
                        else:
                            with contextlib.suppress(Exception):
                                cleanup_task.result()

                    async def _execute_chat() -> tuple[str, dict[str, Any] | None, str]:
                        agent = agy.Agent(config=cfg)
                        entered = await agent.__aenter__()
                        try:
                            if holder:
                                holder[0].phase = "awaiting_model"
                                holder[0].last_event_monotonic = time.monotonic()
                            response = await entered.chat(prompt)
                            if holder:
                                holder[0].response = response

                            text_parts: list[str] = []
                            chunks_iter = getattr(response, "chunks", None)
                            if chunks_iter is not None and hasattr(chunks_iter, "__aiter__"):
                                async for chunk in chunks_iter:
                                    if holder:
                                        holder[0].last_event_monotonic = time.monotonic()
                                        holder[0].step_count += 1
                                    chunk_type = type(chunk).__name__
                                    if chunk_type == "ToolCall" or hasattr(chunk, "tool_name"):
                                        tname = getattr(chunk, "name", None) or getattr(
                                            chunk, "tool_name", chunk_type
                                        )
                                        if holder:
                                            holder[0].phase = "tool_use"
                                            holder[0].tool_call_count += 1
                                            holder[0].audit_events.append(
                                                {
                                                    "type": "tool_call",
                                                    "name": str(tname),
                                                }
                                            )
                                            if holder[0].tool_call_count > max_tool_calls:
                                                if hasattr(response, "cancel"):
                                                    with contextlib.suppress(Exception):
                                                        await _run_bounded_cleanup(
                                                            response.cancel(),
                                                            timeout=cleanup_timeout_s,
                                                        )
                                                raise _ToolCallLimitError(
                                                    tool_calls=holder[0].tool_call_count,
                                                    limit=max_tool_calls,
                                                )
                                    else:
                                        is_thought = bool(getattr(chunk, "is_thought", False))
                                        if holder:
                                            holder[0].phase = (
                                                "thinking" if is_thought else "streaming"
                                            )
                                        delta_text = getattr(chunk, "text", None)
                                        if (
                                            isinstance(delta_text, str)
                                            and delta_text
                                            and not is_thought
                                        ):
                                            text_parts.append(delta_text)
                                raw_text = await response.text()
                                text = (
                                    str(raw_text).strip()
                                    if raw_text is not None and str(raw_text).strip()
                                    else "".join(text_parts).strip()
                                )
                            else:
                                raw_text = await response.text()
                                text = str(raw_text).strip() if raw_text is not None else ""

                            structured: dict[str, Any] | None = None
                            if cfg.response_schema is not None and hasattr(
                                response, "structured_output"
                            ):
                                parsed = await response.structured_output()
                                if isinstance(parsed, BaseModel):
                                    structured = parsed.model_dump()
                                elif isinstance(parsed, dict):
                                    structured = parsed

                            real_cid = getattr(entered, "conversation_id", None)
                            native_id = (
                                real_cid.strip()
                                if isinstance(real_cid, str) and real_cid.strip()
                                else (resume_conv_id or provisional_id)
                            )
                            if holder and isinstance(real_cid, str) and real_cid.strip():
                                holder[0].real_conv_id = real_cid.strip()
                            return text, structured, native_id
                        finally:
                            with contextlib.suppress(Exception):
                                await _run_bounded_cleanup(
                                    agent.__aexit__(None, None, None),
                                    timeout=cleanup_timeout_s,
                                )

                    chat_task = asyncio.create_task(_execute_chat())
                    try:
                        done, _ = await asyncio.wait({chat_task}, timeout=timeout_s)
                    except asyncio.CancelledError:
                        if not chat_task.done():
                            chat_task.cancel()
                            with contextlib.suppress(Exception):
                                await asyncio.wait({chat_task}, timeout=2.0)
                        if (
                            holder
                            and holder[0].response is not None
                            and hasattr(holder[0].response, "cancel")
                        ):
                            with contextlib.suppress(Exception):
                                await _run_bounded_cleanup(holder[0].response.cancel(), timeout=5.0)
                        raise
                    if not done:
                        chat_task.cancel()
                        if (
                            holder
                            and holder[0].response is not None
                            and hasattr(holder[0].response, "cancel")
                        ):
                            with contextlib.suppress(Exception):
                                await _run_bounded_cleanup(holder[0].response.cancel(), timeout=5.0)
                        with contextlib.suppress(Exception):
                            await asyncio.wait({chat_task}, timeout=3.0)
                        raise TimeoutError
                    text, structured, native_id = chat_task.result()
                    elapsed = time.monotonic() - started
                    if holder:
                        holder[0].phase = "completed"
                    span.set_attribute("status", RunState.FINISHED.value)
                    span.set_attribute("phase", "completed")
                    span.set_attribute("duration_seconds", round(elapsed, 2))
                    if holder:
                        span.set_attribute("step_count", holder[0].step_count)
                        span.set_attribute("tool_call_count", holder[0].tool_call_count)
                    METRICS.observe_driver_turn(
                        endpoint="antigravity-sdk",
                        status=RunState.FINISHED.value,
                        duration_seconds=elapsed,
                    )
                    return DriverRunResult(
                        native_agent_id=native_id,
                        run_id=run_id,
                        state=RunState.FINISHED,
                        answer=text or None,
                        structured_output=structured,
                        audit_events=list(holder[0].audit_events) if holder else [],
                        trace_id=trace_id,
                        driver_phase="completed",
                        driver_diagnostics=holder[0].build_diagnostics() if holder else {},
                    )
                except _ToolCallLimitError as exc:
                    elapsed = round(max(0.0, time.monotonic() - started), 2)
                    if holder:
                        holder[0].phase = "tool_call_limit"
                    METRICS.inc_driver_tool_call_limit(endpoint="antigravity-sdk")
                    METRICS.observe_driver_turn(
                        endpoint="antigravity-sdk",
                        status=RunState.ERROR.value,
                        duration_seconds=elapsed,
                    )
                    span.set_attribute("tool_call_limit_hit", True)
                    span.add_event(
                        "driver_tool_call_limit",
                        {
                            "duration_seconds": elapsed,
                            "tool_call_count": exc.tool_calls,
                            "max_tool_calls": exc.limit,
                        },
                    )
                    span.set_error("ToolCallLimitError", "tool_call_limit")
                    native_id = (
                        (holder[0].real_conv_id if holder else None)
                        or resume_conv_id
                        or provisional_id
                    )
                    diag = holder[0].build_diagnostics() if holder else {}
                    return DriverRunResult(
                        native_agent_id=native_id,
                        run_id=run_id,
                        state=RunState.ERROR,
                        answer=None,
                        structured_output=None,
                        audit_events=list(holder[0].audit_events) if holder else [],
                        error_detail=(
                            f"AntigravitySdkDriver turn {run_id!r} stopped: tool_call_limit "
                            f"({exc.tool_calls}/{exc.limit} tool calls, elapsed={elapsed}s). "
                            "Review incomplete; no verdict produced."
                        ),
                        trace_id=trace_id,
                        driver_phase="tool_call_limit",
                        driver_diagnostics=diag,
                    )
                except TimeoutError:
                    elapsed = round(max(0.0, time.monotonic() - started), 2)
                    if holder:
                        holder[0].phase = "timed_out"
                        holder[0].retry_count += 1
                        holder[0].last_retry_reason = "timeout"
                    METRICS.inc_driver_retry(endpoint="antigravity-sdk", reason="timeout")
                    METRICS.observe_driver_turn(
                        endpoint="antigravity-sdk",
                        status=RunState.ERROR.value,
                        duration_seconds=elapsed,
                    )
                    span.add_event(
                        "driver_timeout",
                        {"duration_seconds": elapsed, "retry_reason": "timeout"},
                    )
                    span.set_error("TimeoutError", "timeout")
                    native_id = (
                        (holder[0].real_conv_id if holder else None)
                        or resume_conv_id
                        or provisional_id
                    )
                    diag = holder[0].build_diagnostics() if holder else {}
                    return DriverRunResult(
                        native_agent_id=native_id,
                        run_id=run_id,
                        state=RunState.ERROR,
                        audit_events=list(holder[0].audit_events) if holder else [],
                        error_detail=(
                            f"AntigravitySdkDriver turn {run_id!r} timed out after "
                            f"{timeout_s:.1f}s (elapsed={elapsed}s, "
                            f"steps={diag.get('step_count', 0)}, "
                            f"tool_calls={diag.get('tool_call_count', 0)})."
                        ),
                        trace_id=trace_id,
                        driver_phase="timed_out",
                        driver_diagnostics=diag,
                    )
                except asyncio.CancelledError:
                    elapsed = time.monotonic() - started
                    if holder:
                        holder[0].phase = "cancelled"
                    METRICS.observe_driver_turn(
                        endpoint="antigravity-sdk",
                        status=RunState.CANCELLED.value,
                        duration_seconds=elapsed,
                    )
                    span.set_attribute("status", RunState.CANCELLED.value)
                    native_id = (
                        (holder[0].real_conv_id if holder else None)
                        or resume_conv_id
                        or provisional_id
                    )
                    return DriverRunResult(
                        native_agent_id=native_id,
                        run_id=run_id,
                        state=RunState.CANCELLED,
                        audit_events=list(holder[0].audit_events) if holder else [],
                        trace_id=trace_id,
                        driver_phase="cancelled",
                        driver_diagnostics=holder[0].build_diagnostics() if holder else {},
                    )
                except Exception as exc:
                    elapsed = time.monotonic() - started
                    redacted_exc = _redact_api_key(str(exc), api_key)
                    retry_reason, http_status = _classify_agy_error(redacted_exc)
                    if retry_reason:
                        METRICS.inc_driver_retry(endpoint="antigravity-sdk", reason=retry_reason)
                        if holder:
                            holder[0].retry_count += 1
                            holder[0].last_retry_reason = retry_reason
                            holder[0].last_http_status = http_status
                        span.add_event(
                            "driver_error_classified",
                            {"retry_reason": retry_reason, "http_status": http_status},
                        )
                    if holder:
                        holder[0].phase = "error"
                    METRICS.observe_driver_turn(
                        endpoint="antigravity-sdk",
                        status=RunState.ERROR.value,
                        duration_seconds=elapsed,
                    )
                    span.set_error(type(exc).__name__, retry_reason or "driver_error")
                    native_id = (
                        (holder[0].real_conv_id if holder else None)
                        or resume_conv_id
                        or provisional_id
                    )
                    return DriverRunResult(
                        native_agent_id=native_id,
                        run_id=run_id,
                        state=RunState.ERROR,
                        audit_events=list(holder[0].audit_events) if holder else [],
                        error_detail=f"AntigravitySdkDriver execution failed: {redacted_exc}",
                        trace_id=trace_id,
                        driver_phase="error",
                        driver_diagnostics=holder[0].build_diagnostics() if holder else {},
                    )

        task = asyncio.create_task(_run_turn())
        active = _ActiveAgyRun(
            provisional_id=provisional_id,
            run_id=run_id,
            save_dir=save_dir,
            task=task,
            started_monotonic=started,
            last_event_monotonic=started,
            model=model_name,
            prompt_bytes=prompt_bytes,
            turn_timeout_seconds=timeout_s,
            max_tool_calls=max_tool_calls,
            trace_id=trace_id,
        )
        holder.append(active)
        self._active_runs[provisional_id] = active
        return active

    async def _cancel_active(self, active: _ActiveAgyRun) -> None:
        active.cancelled = True
        if not active.task.done():
            active.task.cancel()
        if active.response is not None and hasattr(active.response, "cancel"):
            cancel_task = asyncio.create_task(active.response.cancel())
            c_done, _ = await asyncio.wait({cancel_task}, timeout=5.0)
            if not c_done:
                cancel_task.cancel()
                with contextlib.suppress(Exception):
                    await asyncio.wait({cancel_task}, timeout=1.0)
            else:
                with contextlib.suppress(Exception):
                    cancel_task.result()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await asyncio.wait({active.task}, timeout=5.0)
        active.closed = True
        self._active_runs.pop(active.provisional_id, None)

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
        provisional_id = f"agy-{uuid.uuid4().hex[:12]}"
        run_id = f"{provisional_id}-run-1"
        ws_path = repo_ref.local_worktree_path if repo_ref is not None else None
        max_tool_calls = _resolve_max_tool_calls(facets)
        effective_prompt = f"{prompt}{_format_repo_context_suffix(repo_ref)}"
        if posture == ExecutionPosture.OBSERVE_ONLY or independent_review:
            effective_prompt = f"{effective_prompt}{_OBSERVE_GUARDRAIL}"
        effective_prompt = f"{effective_prompt}{_format_tool_budget_suffix(max_tool_calls)}"

        save_dir = self._state_root / provisional_id
        active = self._spawn_turn(
            provisional_id=provisional_id,
            run_id=run_id,
            save_dir=save_dir,
            resume_conv_id=None,
            workspace_path=ws_path,
            posture=posture,
            facets=facets,
            prompt=effective_prompt,
        )

        if facets.get("background", True) is not False:
            return DriverRunResult(
                native_agent_id=provisional_id,
                run_id=run_id,
                state=RunState.RUNNING,
                trace_id=active.trace_id,
                driver_phase=active.phase,
                driver_diagnostics=active.build_diagnostics(),
            )

        timeout_s = float(
            facets.get("turn_timeout_seconds") or _DEFAULT_ANTIGRAVITY_TURN_TIMEOUT_SECONDS
        )
        try:
            await asyncio.wait_for(asyncio.shield(active.task), timeout=timeout_s + 5.0)
        except TimeoutError as exc:
            await self._cancel_active(active)
            raise HarnessError(f"Antigravity run {run_id!r} timed out after {timeout_s}s.") from exc

        return await self._finalize_active(active)

    async def send_followup(
        self,
        *,
        session: SessionRecord,
        prompt: str,
        facets: dict[str, Any],
    ) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None and not active.task.done():
            raise HarnessError(
                "Cannot send follow-up while an active Antigravity run is still executing; "
                "wait for completion or cancel the active run first."
            )
        if active is not None:
            await self._finalize_active(active)

        merged_facets = {**session.facets, **facets}
        max_tool_calls = _resolve_max_tool_calls(merged_facets)
        effective_prompt = (
            f"{prompt}{_OBSERVE_GUARDRAIL}"
            if session.posture == ExecutionPosture.OBSERVE_ONLY
            else prompt
        )
        effective_prompt = f"{effective_prompt}{_format_tool_budget_suffix(max_tool_calls)}"
        resume_conv_id = self._resolved_conv_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        save_dir = (
            self._save_dirs.get(resume_conv_id)
            or self._save_dirs.get(session.native_agent_id)
            or (self._state_root / resume_conv_id)
        )
        run_id = f"{resume_conv_id}-run-{uuid.uuid4().hex[:6]}"
        new_active = self._spawn_turn(
            provisional_id=resume_conv_id,
            run_id=run_id,
            save_dir=save_dir,
            resume_conv_id=resume_conv_id,
            workspace_path=session.worktree_path,
            posture=session.posture,
            facets=merged_facets,
            prompt=effective_prompt,
        )

        if merged_facets.get("background", True) is not False:
            return DriverRunResult(
                native_agent_id=resume_conv_id,
                run_id=run_id,
                state=RunState.RUNNING,
                trace_id=new_active.trace_id,
                driver_phase=new_active.phase,
                driver_diagnostics=new_active.build_diagnostics(),
            )

        timeout_s = float(
            merged_facets.get("turn_timeout_seconds") or _DEFAULT_ANTIGRAVITY_TURN_TIMEOUT_SECONDS
        )
        try:
            await asyncio.wait_for(asyncio.shield(new_active.task), timeout=timeout_s + 5.0)
        except TimeoutError as exc:
            await self._cancel_active(new_active)
            raise HarnessError(
                f"Antigravity follow-up run {run_id!r} timed out after {timeout_s}s."
            ) from exc

        return await self._finalize_active(new_active)

    async def poll_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None:
            return await self._finalize_active(active)
        if session.latest_run_id in self._completed_runs:
            return self._completed_runs[session.latest_run_id]
        resolved_id = self._resolved_conv_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        if not session.status.is_terminal:
            return DriverRunResult(
                native_agent_id=resolved_id,
                run_id=session.latest_run_id,
                state=RunState.ERROR,
                error_detail=(
                    "Local antigravity-sdk process was lost "
                    "(daemon restarted while run was in progress)."
                ),
                trace_id=session.trace_id,
                driver_phase="orphaned",
                driver_diagnostics={"phase": "orphaned"},
            )
        return DriverRunResult(
            native_agent_id=resolved_id,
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
        active = self._lookup_active(session.native_agent_id)
        if active is not None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.shield(active.task),
                    timeout=max(0.1, timeout_seconds),
                )
            return await self._finalize_active(active)
        return await self.poll_run(session=session)

    async def cancel_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None:
            await self._cancel_active(active)
        resolved_id = self._resolved_conv_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        cancelled = DriverRunResult(
            native_agent_id=resolved_id,
            run_id=session.latest_run_id,
            state=RunState.CANCELLED,
        )
        self._completed_runs[session.latest_run_id] = cancelled
        return cancelled
