"""Workspace-mounted, policy-hooked Google Antigravity SDK driver."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, create_model

from beast_harness.secrets import ChainedSecretProvider, ensure_chained_secret_provider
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


class AntigravitySdkDriver:
    driver_id = "antigravity-sdk"

    def __init__(
        self,
        *,
        secrets: SecretProvider | ChainedSecretProvider,
        state_root: Path,
        secret_key_name: str = "GEMINI_API_KEY",
    ) -> None:
        self._secrets = ensure_chained_secret_provider(secrets)
        self._state_root = Path(state_root)
        self._secret_key_name = secret_key_name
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

        if posture == ExecutionPosture.OBSERVE_ONLY:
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
            policies = (
                [agy_policy.workspace_only(workspace_path)]
                if workspace_path
                else [agy_policy.safe_defaults()]
            )

        capabilities = agy.CapabilitiesConfig(
            enable_subagents=False,
            enabled_tools=enabled_tools,
        )

        response_schema: type[BaseModel] | None = None
        if "structured_output_schema" in facets and isinstance(
            facets["structured_output_schema"], dict
        ):
            response_schema = _json_schema_to_pydantic_model(facets["structured_output_schema"])

        explicit_model = facets.get("model")
        models_list: list[Any] | None = None
        if "thinking_effort" in facets and resolved_key:
            model_name = str(explicit_model or _DEFAULT_ANTIGRAVITY_MODEL)
            level = agy.ThinkingLevel(str(facets["thinking_effort"]))
            models_list = [
                agy.ModelTarget(
                    name=model_name,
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
            if explicit_model:
                cfg_kwargs["model"] = str(explicit_model)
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
                )
            except Exception as exc:
                res = DriverRunResult(
                    native_agent_id=active.real_conv_id or active.provisional_id,
                    run_id=active.run_id,
                    state=RunState.ERROR,
                    error_detail=f"AntigravitySdkDriver execution failed: {exc}",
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

        async def _run_turn() -> DriverRunResult:
            try:
                from google import antigravity as agy
            except ImportError as exc:
                return DriverRunResult(
                    native_agent_id=resume_conv_id or provisional_id,
                    run_id=run_id,
                    state=RunState.ERROR,
                    error_detail=f"google-antigravity extra is not installed: {exc}",
                )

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

                async with agy.Agent(config=cfg) as agent:
                    response = await agent.chat(prompt)
                    if holder:
                        holder[0].response = response
                    raw_text = await response.text()
                    text = str(raw_text).strip() if raw_text is not None else ""

                    structured: dict[str, Any] | None = None
                    if cfg.response_schema is not None and hasattr(response, "structured_output"):
                        parsed = await response.structured_output()
                        if isinstance(parsed, BaseModel):
                            structured = parsed.model_dump()
                        elif isinstance(parsed, dict):
                            structured = parsed

                    real_cid = getattr(agent, "conversation_id", None)
                    native_id = (
                        real_cid.strip()
                        if isinstance(real_cid, str) and real_cid.strip()
                        else (resume_conv_id or provisional_id)
                    )
                    if holder and isinstance(real_cid, str) and real_cid.strip():
                        holder[0].real_conv_id = real_cid.strip()

                return DriverRunResult(
                    native_agent_id=native_id,
                    run_id=run_id,
                    state=RunState.FINISHED,
                    answer=text or None,
                    structured_output=structured,
                )
            except asyncio.CancelledError:
                native_id = (
                    (holder[0].real_conv_id if holder else None) or resume_conv_id or provisional_id
                )
                return DriverRunResult(
                    native_agent_id=native_id,
                    run_id=run_id,
                    state=RunState.CANCELLED,
                )
            except Exception as exc:
                native_id = (
                    (holder[0].real_conv_id if holder else None) or resume_conv_id or provisional_id
                )
                return DriverRunResult(
                    native_agent_id=native_id,
                    run_id=run_id,
                    state=RunState.ERROR,
                    error_detail=f"AntigravitySdkDriver execution failed: {exc}",
                )

        task = asyncio.create_task(_run_turn())
        active = _ActiveAgyRun(
            provisional_id=provisional_id,
            run_id=run_id,
            save_dir=save_dir,
            task=task,
        )
        holder.append(active)
        self._active_runs[provisional_id] = active
        return active

    async def _cancel_active(self, active: _ActiveAgyRun) -> None:
        active.cancelled = True
        if active.response is not None and hasattr(active.response, "cancel"):
            with contextlib.suppress(Exception):
                await active.response.cancel()
        if not active.task.done():
            active.task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await active.task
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
        effective_prompt = f"{prompt}{_format_repo_context_suffix(repo_ref)}"
        if posture == ExecutionPosture.OBSERVE_ONLY or independent_review:
            effective_prompt = f"{effective_prompt}{_OBSERVE_GUARDRAIL}"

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
            )

        timeout_s = float(facets.get("turn_timeout_seconds") or 300.0)
        try:
            await asyncio.wait_for(asyncio.shield(active.task), timeout=timeout_s)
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
        effective_prompt = (
            f"{prompt}{_OBSERVE_GUARDRAIL}"
            if session.posture == ExecutionPosture.OBSERVE_ONLY
            else prompt
        )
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
            )

        timeout_s = float(merged_facets.get("turn_timeout_seconds") or 300.0)
        try:
            await asyncio.wait_for(asyncio.shield(new_active.task), timeout=timeout_s)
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
        return DriverRunResult(
            native_agent_id=resolved_id,
            run_id=session.latest_run_id,
            state=session.status,
            answer=session.answer,
            structured_output=session.structured_output,
            error_detail=session.error_detail,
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
