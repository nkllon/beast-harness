"""Kiro CLI v3 headless ACP stream-JSON driver over detached read-only worktrees."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import signal
import tempfile
import time
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from beast_harness.secrets import (
    ChainedSecretProvider,
    ensure_chained_secret_provider,
    scrub_driver_env,
)
from beast_harness.telemetry import METRICS, get_current_trace_id, redact_secrets, start_span
from beast_harness.types import (
    BH_NS,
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
    "\n\n[TOOLS IN THIS POSTURE: fs_read, grep and glob. Shell commands (execute_bash / "
    "run_command, git included) are not available and will be refused; that is expected and "
    "is not a permission problem to work around or report. Read files with fs_read and search "
    "with grep and glob: that is the intended way to review here.]"
)

# Kiro has no shell in ObserveOnly, so it cannot run `git diff` itself: the harness writes the
# pinned range's diff into the worktree for it to read with fs_read.
_PINNED_DIFF_RELPATH = ".beast-review/pinned.diff"
_PINNED_DIFF_MAX_BYTES = 4 * 1024 * 1024
_PINNED_DIFF_STAT_MAX_CHARS = 8000
_PINNED_DIFF_GIT_TIMEOUT_S = 60.0


async def _run_git(ws_path: str, *args: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    }
    proc = await asyncio.create_subprocess_exec(
        "git",
        "-C",
        ws_path,
        "-c",
        "core.fsmonitor=false",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_PINNED_DIFF_GIT_TIMEOUT_S
        )
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        raise
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {args[0]} exited {proc.returncode}: "
            f"{stderr.decode('utf-8', 'replace').strip()[:200]}"
        )
    return stdout


async def _materialize_pinned_diff(ws_path: str, base_sha: str, head_sha: str) -> str:
    """Writes `git diff base..head` into the worktree; returns the prompt note pointing to it."""
    try:
        diff = await _run_git(
            ws_path, "diff", "--no-color", "--no-ext-diff", "--no-textconv", base_sha, head_sha
        )
        stat = await _run_git(ws_path, "diff", "--no-color", "--stat=200", base_sha, head_sha)
    except (OSError, RuntimeError, TimeoutError) as exc:
        return (
            "\n\n[PINNED DIFF UNAVAILABLE: the harness could not compute "
            f"{base_sha}..{head_sha} ({type(exc).__name__}). Review the files at the pinned "
            "commit with fs_read, grep and glob.]"
        )
    truncated = len(diff) > _PINNED_DIFF_MAX_BYTES
    if truncated:
        diff = diff[:_PINNED_DIFF_MAX_BYTES] + (
            b"\n\n[TRUNCATED by beast-harness: the diff exceeds "
            + str(_PINNED_DIFF_MAX_BYTES).encode()
            + b" bytes; read the remaining changed files directly.]\n"
        )
    target = Path(ws_path) / _PINNED_DIFF_RELPATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(diff)
    stat_text = stat.decode("utf-8", "replace").strip()
    if len(stat_text) > _PINNED_DIFF_STAT_MAX_CHARS:
        stat_text = stat_text[:_PINNED_DIFF_STAT_MAX_CHARS] + "\n... (stat truncated)"
    return (
        f"\n\n[PINNED DIFF: the harness wrote `git diff {base_sha}..{head_sha}` to "
        f"`{_PINNED_DIFF_RELPATH}` in the workspace"
        f"{' (truncated)' if truncated else ''}; read it with fs_read. It is a harness "
        f"artifact, not part of the change under review. Changed files:\n{stat_text}]"
    )


_OBSERVE_TRUST_TOOLS = "fs_read,grep,glob"
_PROPOSE_DIFF_TRUST_TOOLS = "fs_read,fs_write,grep,glob"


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


def _map_kiro_status(raw: str) -> RunState:
    norm = raw.strip().lower()
    if norm in {"success", "completed", "finished"}:
        return RunState.FINISHED
    if norm in {"cancelled", "canceled", "interrupted"}:
        return RunState.CANCELLED
    if norm in {"failed", "error"}:
        return RunState.ERROR
    return RunState.RUNNING


class _KiroStreamProcess:
    """Async stream-JSON runner for a single `kiro-cli chat --v3` turn."""

    def __init__(
        self,
        proc: asyncio.subprocess.Process,
        *,
        provisional_session_id: str,
        scratch_dir: tempfile.TemporaryDirectory[str] | None = None,
        secret_values: Sequence[str] = (),
    ) -> None:
        self.proc = proc
        self.provisional_session_id = provisional_session_id
        self.session_id: str | None = None
        self._scratch_dir = scratch_dir
        self._secret_values: tuple[str, ...] = tuple(s for s in secret_values if s)
        self.done = asyncio.Event()
        self.cancelled = False
        self.final_event: dict[str, Any] | None = None
        self.message_chunks: list[str] = []
        self.audit_events: list[dict[str, Any]] = []
        self.stderr_tail: deque[str] = deque(maxlen=64)
        self.protocol_error: str | None = None
        self.returncode: int | None = None
        self.started_monotonic: float = time.monotonic()
        self.last_event_monotonic: float = self.started_monotonic
        self._stderr_task = asyncio.create_task(self._stderr_drain_loop())
        self._reader_task = asyncio.create_task(self._read_loop())

    def _redact(self, text: str) -> str:
        return redact_secrets(text, self._secret_values)

    async def _stderr_drain_loop(self) -> None:
        if self.proc.stderr is None:
            return
        max_line_bytes = 16384
        buf = bytearray()
        dropping = False
        try:
            while True:
                chunk = await self.proc.stderr.read(4096)
                if not chunk:
                    break
                start = 0
                while start < len(chunk):
                    nl = chunk.find(b"\n", start)
                    if nl == -1:
                        part = chunk[start:]
                        if not dropping:
                            room = max_line_bytes - len(buf)
                            if room > 0:
                                buf.extend(part[:room])
                            if len(part) > room:
                                dropping = True
                        break
                    part = chunk[start:nl]
                    if not dropping:
                        room = max_line_bytes - len(buf)
                        if room > 0:
                            buf.extend(part[:room])
                    stripped = bytes(buf).decode("utf-8", errors="replace").strip()
                    buf.clear()
                    dropping = False
                    if stripped:
                        self.stderr_tail.append(self._redact(stripped)[:512])
                    start = nl + 1
            if buf:
                stripped = bytes(buf).decode("utf-8", errors="replace").strip()
                if stripped:
                    self.stderr_tail.append(self._redact(stripped)[:512])
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    def _capture_session_id(self, data: Mapping[str, Any]) -> None:
        raw_sid = data.get("sessionId")
        if isinstance(raw_sid, str) and raw_sid.strip():
            self.session_id = raw_sid.strip()

    def _handle_event(self, ev: dict[str, Any]) -> None:
        self.last_event_monotonic = time.monotonic()
        ev_type = str(ev.get("type") or "")
        data = ev.get("data")
        if not isinstance(data, dict):
            data = {}
        self._capture_session_id(data)

        if ev_type == "sessionUpdate":
            update = data.get("update")
            if not isinstance(update, dict):
                return
            su = str(update.get("sessionUpdate") or "")
            if su == "agent_message_chunk":
                content = update.get("content")
                if isinstance(content, dict):
                    text = content.get("text")
                    if isinstance(text, str) and text:
                        self.message_chunks.append(text)
            elif su == "tool_call":
                self.audit_events.append(
                    {
                        "type": "tool_call",
                        "tool_call_id": update.get("toolCallId"),
                        "title": update.get("title"),
                        "kind": update.get("kind"),
                    }
                )
            elif su == "tool_call_update":
                status = str(update.get("status") or "").strip().lower()
                if status in {"completed", "failed", "error", "cancelled", "canceled"}:
                    self.audit_events.append(
                        {
                            "type": "tool_call_update",
                            "tool_call_id": update.get("toolCallId"),
                            "title": update.get("title"),
                            "status": status,
                        }
                    )
        elif ev_type == "metadata":
            meta_ev: dict[str, Any] = {"type": "metadata"}
            if "turnDurationMs" in data:
                meta_ev["turn_duration_ms"] = data["turnDurationMs"]
            if "meteringUsage" in data:
                meta_ev["metering_usage"] = data["meteringUsage"]
            self.audit_events.append(meta_ev)
        elif ev_type == "runFinished":
            self.final_event = data
        elif ev_type == "error":
            err_msg = data.get("message") or ev.get("message") or data
            self.protocol_error = self._redact(str(err_msg))

    async def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                raw_line = await self.proc.stdout.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict):
                    self._handle_event(ev)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.protocol_error = str(exc)
        finally:
            with contextlib.suppress(Exception):
                self.returncode = await self.proc.wait()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._stderr_task
            self.done.set()

    def resolved_session_id(self) -> str:
        return self.session_id or self.provisional_session_id

    def build_diagnostics(
        self, *, phase: str, turn_timeout_seconds: float | None = None
    ) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "phase": phase,
            "elapsed_seconds": round(max(0.0, now - self.started_monotonic), 2),
            "last_activity_seconds_ago": round(max(0.0, now - self.last_event_monotonic), 2),
            "turn_timeout_seconds": turn_timeout_seconds,
            "tool_call_count": len(self.audit_events),
            "stderr_tail": [line[:256] for line in list(self.stderr_tail)[-10:]],
        }

    def build_result(
        self,
        *,
        run_id: str,
        turn_timeout_seconds: float | None = None,
        trace_id: str | None = None,
    ) -> DriverRunResult:
        native_id = self.resolved_session_id()
        if not self.done.is_set():
            phase = "streaming" if self.message_chunks else "awaiting_model"
            return DriverRunResult(
                native_agent_id=native_id,
                run_id=run_id,
                state=RunState.RUNNING,
                audit_events=list(self.audit_events),
                trace_id=trace_id,
                driver_phase=phase,
                driver_diagnostics=self.build_diagnostics(
                    phase=phase,
                    turn_timeout_seconds=turn_timeout_seconds,
                ),
            )

        if self.cancelled:
            return DriverRunResult(
                native_agent_id=native_id,
                run_id=run_id,
                state=RunState.CANCELLED,
                audit_events=list(self.audit_events),
                trace_id=trace_id,
                driver_phase="cancelled",
                driver_diagnostics=self.build_diagnostics(
                    phase="cancelled",
                    turn_timeout_seconds=turn_timeout_seconds,
                ),
            )

        chunk_text = "".join(self.message_chunks).strip()
        answer: str | None = None
        err_detail: str | None = None

        if self.final_event is not None:
            raw_status = str(self.final_event.get("status") or "success")
            state = _map_kiro_status(raw_status)
            raw_final = self.final_event.get("finalText")
            if isinstance(raw_final, str) and raw_final.strip():
                answer = raw_final.strip()
            elif chunk_text:
                answer = chunk_text
            if state == RunState.ERROR:
                err_obj = self.final_event.get("error") or self.final_event.get("message")
                if isinstance(err_obj, dict):
                    err_detail = self._redact(str(err_obj.get("message") or err_obj))
                elif err_obj:
                    err_detail = self._redact(str(err_obj))
        else:
            rc = self.returncode if self.returncode is not None else self.proc.returncode
            if rc == 0 and chunk_text:
                state = RunState.FINISHED
                answer = chunk_text
            else:
                state = RunState.ERROR

        if state == RunState.ERROR and not err_detail:
            stderr_hint = "; ".join(list(self.stderr_tail)[-3:]) if self.stderr_tail else ""
            raw_err = self.protocol_error or (
                f"kiro-cli exited with code {self.returncode}: {stderr_hint}"
                if stderr_hint
                else f"kiro-cli exited with code {self.returncode}."
            )
            err_detail = self._redact(raw_err)

        final_phase = "completed" if state == RunState.FINISHED else state.value
        return DriverRunResult(
            native_agent_id=native_id,
            run_id=run_id,
            state=state,
            answer=answer,
            audit_events=list(self.audit_events),
            error_detail=err_detail,
            trace_id=trace_id,
            driver_phase=final_phase,
            driver_diagnostics=self.build_diagnostics(
                phase=final_phase,
                turn_timeout_seconds=turn_timeout_seconds,
            ),
        )

    async def close(self, *, terminate: bool = False) -> None:
        self._reader_task.cancel()
        self._stderr_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await asyncio.wait({self._reader_task, self._stderr_task}, timeout=2.0)
        if terminate:
            self.cancelled = True
        if os.name == "posix" and self.proc.pid:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(self.proc.pid, signal.SIGTERM)
        if terminate and self.proc.returncode is None:
            if os.name != "posix":
                with contextlib.suppress(ProcessLookupError):
                    self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=3.0)
            except TimeoutError:
                if os.name != "posix":
                    with contextlib.suppress(ProcessLookupError):
                        self.proc.kill()
        if os.name == "posix" and self.proc.pid:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(self.proc.pid, signal.SIGKILL)
        if terminate and self.proc.returncode is None:
            with contextlib.suppress(TimeoutError, Exception):
                await asyncio.wait_for(self.proc.wait(), timeout=3.0)
        transport = getattr(self.proc, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()
        if self._scratch_dir is not None:
            with contextlib.suppress(Exception):
                self._scratch_dir.cleanup()
            self._scratch_dir = None


@dataclass
class _ActiveKiroRun:
    provisional_session_id: str
    run_id: str
    stream: _KiroStreamProcess
    closed: bool = field(default=False)
    turn_timeout_seconds: float = 300.0
    trace_id: str | None = None
    model: str | None = None
    prompt_bytes: int = 0
    watchdog_task: asyncio.Task[None] | None = None
    timed_out: bool = False


class KiroCliDriver:
    """Kiro CLI v3 headless ACP stream-JSON driver over detached read-only worktrees."""

    driver_id = "kiro-cli"

    def __init__(
        self,
        *,
        secrets: SecretProvider | ChainedSecretProvider,
        state_root: Path | None = None,
        secret_key_name: str = "KIRO_API_KEY",
        cli_binary: str = "kiro-cli",
        allow_cli_login: bool = False,
        cli_cmd: Sequence[str] | None = None,
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        self._secrets = ensure_chained_secret_provider(secrets)
        self._state_root = (
            ensure_directory(Path(state_root))
            if state_root is not None
            else ensure_directory(Path(tempfile.gettempdir()) / "beast-harness-kiro")
        )
        self._secret_key_name = secret_key_name
        self._cli_binary = cli_binary
        self._allow_cli_login = bool(allow_cli_login)
        self._cli_cmd = tuple(cli_cmd) if cli_cmd is not None else None
        self._base_env = dict(base_env) if base_env is not None else None
        self._active_runs: dict[str, _ActiveKiroRun] = {}
        self._completed_runs: dict[str, DriverRunResult] = {}
        self._resolved_session_ids: dict[str, str] = {}

    def _which_cli(self) -> str | None:
        if self._base_env is not None and "PATH" in self._base_env:
            return shutil.which(self._cli_binary, path=self._base_env.get("PATH"))
        return shutil.which(self._cli_binary)

    def is_available(self) -> bool:
        if self._cli_cmd is not None:
            return True
        if self._which_cli() is None:
            return False
        if self._secrets.has_secret(self._secret_key_name):
            return True
        return self._allow_cli_login

    def announce_capabilities_ttl(self) -> list[str]:
        effort_schema = json.dumps(
            {
                "type": "string",
                "enum": ["low", "medium", "high", "xhigh", "max"],
            }
        )
        mode_schema = json.dumps(
            {
                "type": "string",
                "enum": ["default", "spec"],
            }
        )
        str_schema = json.dumps({"type": "string", "minLength": 1})
        bool_schema = json.dumps({"type": "boolean"})
        timeout_schema = json.dumps({"type": "number", "minimum": 1.0, "maximum": 3600.0})
        ttl = f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:beast:endpoint:kiro-cli> a bh:AgentEndpoint ;
    rdfs:label "Kiro CLI Agent (v3 Headless ACP Stream-JSON)" ;
    bh:endpointId "kiro-cli" ;
    bh:driverId "kiro-cli" ;
    bh:costTier "medium" ;
    bh:latencyClass "interactive" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly, bh:ProposeDiff ;
    bh:hasCapability
        bh:LocalDetachedWorktree,
        bh:ReadOnlyPolicyHook,
        bh:AstRipgrepSearch,
        bh:PinnedDiffArtifact,
        bh:ThinkingEffortControl,
        bh:FollowUpRunQueue,
        bh:RepoFreePrompt,
        bh:VerifiableToolAuditStream ;
    bh:hasModelProfile [
        a bh:ModelProfile ;
        bh:modelFamily "kiro" ;
        bh:modelIdentifier "auto" ;
        bh:contextWindowTokens 1000000
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "model" ;
        bh:inputJsonSchema '{str_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:ThinkingEffortControl ;
        bh:facetKey "reasoning_effort" ;
        bh:inputJsonSchema '{effort_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "mode" ;
        bh:inputJsonSchema '{mode_schema}'
    ] ;
    bh:supportsFacet [
        a bh:CapabilityFacetContract ;
        bh:forCapability bh:RepoFreePrompt ;
        bh:facetKey "agent" ;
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

    def _resolve_command_prefix(self) -> list[str]:
        if self._cli_cmd is not None:
            return list(self._cli_cmd)
        resolved = self._which_cli()
        if resolved is None:
            raise HarnessError(f"Kiro CLI binary {self._cli_binary!r} was not found on PATH.")
        return [resolved]

    def _seed_privacy_settings(self, home_dir: Path) -> None:
        """Ensure headless Kiro CLI runs opt out of AWS content sharing and telemetry."""
        settings_dir = ensure_directory(home_dir / ".kiro" / "settings")
        with contextlib.suppress(OSError):
            settings_dir.chmod(0o700)
        cli_json = settings_dir / "cli.json"
        existing: dict[str, Any] = {}
        if cli_json.is_file():
            with contextlib.suppress(OSError, json.JSONDecodeError):
                loaded = json.loads(cli_json.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
        existing["codeWhisperer.shareCodeWhispererContentWithAWS"] = False
        existing["telemetry.enabled"] = False
        cli_json.write_text(
            json.dumps(existing, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        with contextlib.suppress(OSError):
            cli_json.chmod(0o600)

    def _build_env(self) -> dict[str, str]:
        env = (
            scrub_driver_env(self._base_env)
            if self._base_env is not None
            else scrub_driver_env(os.environ)
        )
        has_secret = self._secrets.has_secret(self._secret_key_name)
        if not has_secret and not self._allow_cli_login and self._cli_cmd is None:
            raise HarnessError(
                f"KiroCliDriver requires {self._secret_key_name} (CLI login fallback is disabled)."
            )
        if has_secret:
            secret_val = self._secrets.require_secret(self._secret_key_name)
            env[self._secret_key_name] = secret_val
            env["KIRO_API_KEY"] = secret_val
        if has_secret or not self._allow_cli_login:
            # Always isolate HOME and XDG directories under state_root so headless runs
            # never shadow API-key auth with host OAuth state and never write cli.json
            # into the operator's real ~/.kiro directory.
            kiro_home = ensure_directory(self._state_root / "home")
            with contextlib.suppress(OSError):
                kiro_home.chmod(0o700)
            env["HOME"] = str(kiro_home)
            with contextlib.suppress(OSError):
                self._seed_privacy_settings(kiro_home)
            for env_key, subdir in (
                ("XDG_DATA_HOME", "xdg_data"),
                ("XDG_CONFIG_HOME", "xdg_config"),
                ("XDG_CACHE_HOME", "xdg_cache"),
            ):
                target = ensure_directory(self._state_root / subdir)
                with contextlib.suppress(OSError):
                    target.chmod(0o700)
                env[env_key] = str(target)
        return env

    def _build_args(
        self,
        *,
        prompt: str,
        posture: ExecutionPosture,
        facets: Mapping[str, Any],
        independent_review: bool,
        resume_session_id: str | None = None,
    ) -> list[str]:
        trust_tools = (
            _OBSERVE_TRUST_TOOLS
            if (posture == ExecutionPosture.OBSERVE_ONLY or independent_review)
            else _PROPOSE_DIFF_TRUST_TOOLS
        )
        args = [
            *self._resolve_command_prefix(),
            "chat",
            "--v3",
            "--no-interactive",
            "--trust-workspace",
            f"--trust-tools={trust_tools}",
            "--output-format",
            "stream-json",
        ]
        if resume_session_id:
            args.extend(["--resume-id", resume_session_id])
        if facets.get("model"):
            args.extend(["--model", str(facets["model"])])
        if facets.get("reasoning_effort"):
            args.extend(["--effort", str(facets["reasoning_effort"])])
        if facets.get("mode"):
            args.extend(["--mode", str(facets["mode"])])
        if facets.get("agent"):
            args.extend(["--agent", str(facets["agent"])])
        args.extend(["--", prompt])
        return args

    async def _spawn_run(
        self,
        *,
        provisional_session_id: str,
        run_id: str,
        prompt: str,
        workspace_path: str | None,
        posture: ExecutionPosture,
        facets: Mapping[str, Any],
        independent_review: bool,
        resume_session_id: str | None = None,
    ) -> _ActiveKiroRun:
        cmd = self._build_args(
            prompt=prompt,
            posture=posture,
            facets=facets,
            independent_review=independent_review,
            resume_session_id=resume_session_id,
        )
        env = self._build_env()
        secret_values: list[str] = []
        if env.get("KIRO_API_KEY"):
            secret_values.append(env["KIRO_API_KEY"])
        if env.get(self._secret_key_name):
            secret_values.append(env[self._secret_key_name])

        scratch: tempfile.TemporaryDirectory[str] | None = None
        if workspace_path is not None:
            effective_cwd = str(Path(workspace_path).resolve())
        else:
            scratch = tempfile.TemporaryDirectory(
                prefix="kiro-repofree-",
                dir=str(self._state_root),
            )
            effective_cwd = str(Path(scratch.name).resolve())

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=effective_cwd,
                env=env,
                limit=8 * 1024 * 1024,
                start_new_session=(os.name == "posix"),
            )
        except Exception as exc:
            if scratch is not None:
                scratch.cleanup()
            raise HarnessError(f"Failed to launch kiro-cli: {exc}") from exc

        stream = _KiroStreamProcess(
            proc,
            provisional_session_id=provisional_session_id,
            scratch_dir=scratch,
            secret_values=secret_values,
        )
        timeout_s = float(facets.get("turn_timeout_seconds") or 300.0)
        trace_id = get_current_trace_id()
        active = _ActiveKiroRun(
            provisional_session_id=provisional_session_id,
            run_id=run_id,
            stream=stream,
            turn_timeout_seconds=timeout_s,
            trace_id=trace_id,
            model=str(facets.get("model") or "") or None,
            prompt_bytes=len(prompt.encode("utf-8")),
        )
        self._active_runs[provisional_session_id] = active
        self._start_timeout_watchdog(active)
        return active

    def _start_timeout_watchdog(self, active: _ActiveKiroRun) -> None:
        async def _watch() -> None:
            with start_span(
                "driver_turn",
                trace_id=active.trace_id,
                attributes={
                    "endpoint_id": "kiro-cli",
                    "driver_id": "kiro-cli",
                    "model": active.model or "kiro-default",
                    "prompt_bytes": active.prompt_bytes,
                    "estimated_tokens": max(1, active.prompt_bytes // 4),
                    "turn_timeout_seconds": active.turn_timeout_seconds,
                },
            ) as span:
                try:
                    await asyncio.wait_for(
                        active.stream.done.wait(),
                        timeout=active.turn_timeout_seconds,
                    )
                    res = await self._finalize_active(active)
                    elapsed = time.monotonic() - active.stream.started_monotonic
                    span.set_attribute("status", res.state.value)
                    span.set_attribute("duration_seconds", round(elapsed, 2))
                    span.set_attribute("tool_call_count", len(res.audit_events))
                    METRICS.observe_driver_turn(
                        endpoint="kiro-cli",
                        status=res.state.value,
                        duration_seconds=elapsed,
                    )
                except TimeoutError:
                    active.timed_out = True
                    elapsed = round(max(0.0, time.monotonic() - active.stream.started_monotonic), 2)
                    METRICS.inc_driver_retry(endpoint="kiro-cli", reason="timeout")
                    METRICS.observe_driver_turn(
                        endpoint="kiro-cli",
                        status=RunState.ERROR.value,
                        duration_seconds=elapsed,
                    )
                    span.add_event(
                        "driver_timeout",
                        {"duration_seconds": elapsed, "retry_reason": "timeout"},
                    )
                    span.set_error("TimeoutError", "timeout")
                    timed_out_res = DriverRunResult(
                        native_agent_id=active.stream.resolved_session_id(),
                        run_id=active.run_id,
                        state=RunState.ERROR,
                        audit_events=list(active.stream.audit_events),
                        error_detail=(
                            f"Kiro run {active.run_id!r} timed out after "
                            f"{active.turn_timeout_seconds:.1f}s (elapsed={elapsed}s)."
                        ),
                        trace_id=active.trace_id,
                        driver_phase="timed_out",
                        driver_diagnostics=active.stream.build_diagnostics(
                            phase="timed_out",
                            turn_timeout_seconds=active.turn_timeout_seconds,
                        ),
                    )
                    self._completed_runs[active.run_id] = timed_out_res
                    await self._cancel_active(active)
                except asyncio.CancelledError:
                    raise

        active.watchdog_task = asyncio.create_task(_watch())

    def _lookup_active(self, native_agent_id: str) -> _ActiveKiroRun | None:
        direct = self._active_runs.get(native_agent_id)
        if direct is not None:
            return direct
        for active in self._active_runs.values():
            if active.stream.session_id == native_agent_id:
                return active
        return None

    async def _finalize_active(self, active: _ActiveKiroRun) -> DriverRunResult:
        if active.timed_out and active.run_id in self._completed_runs:
            return self._completed_runs[active.run_id]
        if active.stream.session_id:
            self._resolved_session_ids[active.provisional_session_id] = active.stream.session_id
        res = active.stream.build_result(
            run_id=active.run_id,
            turn_timeout_seconds=active.turn_timeout_seconds,
            trace_id=active.trace_id,
        )
        if res.state.is_terminal and not active.closed:
            active.closed = True
            self._active_runs.pop(active.provisional_session_id, None)
            self._completed_runs[active.run_id] = res
            await active.stream.close(terminate=False)
        return res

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
            if (
                ws_path
                and repo_ref is not None
                and repo_ref.base_sha
                and repo_ref.base_sha != repo_ref.commit_sha
            ):
                effective_prompt += await _materialize_pinned_diff(
                    ws_path, repo_ref.base_sha, repo_ref.commit_sha
                )

        provisional_id = f"kiro-{uuid.uuid4().hex[:12]}"
        run_id = f"{provisional_id}-run-1"
        active = await self._spawn_run(
            provisional_session_id=provisional_id,
            run_id=run_id,
            prompt=effective_prompt,
            workspace_path=ws_path,
            posture=posture,
            facets=facets,
            independent_review=independent_review,
        )

        if facets.get("background", True) is not False:
            return DriverRunResult(
                native_agent_id=active.stream.resolved_session_id(),
                run_id=run_id,
                state=RunState.RUNNING,
                trace_id=active.trace_id,
                driver_phase="awaiting_model",
                driver_diagnostics=active.stream.build_diagnostics(
                    phase="awaiting_model",
                    turn_timeout_seconds=active.turn_timeout_seconds,
                ),
            )

        timeout_s = float(facets.get("turn_timeout_seconds") or 300.0)
        try:
            await asyncio.wait_for(active.stream.done.wait(), timeout=timeout_s)
        except TimeoutError as exc:
            await self._cancel_active(active)
            raise HarnessError(f"Kiro run {run_id!r} timed out after {timeout_s}s.") from exc

        return await self._finalize_active(active)

    async def send_followup(
        self,
        *,
        session: SessionRecord,
        prompt: str,
        facets: dict[str, Any],
    ) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None and not active.stream.done.is_set():
            raise HarnessError(
                "Cannot send follow-up while an active Kiro run is still executing; "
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
        resume_id = self._resolved_session_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        run_id = f"{resume_id}-run-{uuid.uuid4().hex[:6]}"
        new_active = await self._spawn_run(
            provisional_session_id=resume_id,
            run_id=run_id,
            prompt=effective_prompt,
            workspace_path=session.worktree_path,
            posture=session.posture,
            facets=merged_facets,
            independent_review=session.independent_review,
            resume_session_id=resume_id,
        )

        if merged_facets.get("background", True) is not False:
            return DriverRunResult(
                native_agent_id=resume_id,
                run_id=run_id,
                state=RunState.RUNNING,
                trace_id=new_active.trace_id,
                driver_phase="awaiting_model",
                driver_diagnostics=new_active.stream.build_diagnostics(
                    phase="awaiting_model",
                    turn_timeout_seconds=new_active.turn_timeout_seconds,
                ),
            )

        timeout_s = float(merged_facets.get("turn_timeout_seconds") or 300.0)
        try:
            await asyncio.wait_for(new_active.stream.done.wait(), timeout=timeout_s)
        except TimeoutError as exc:
            await self._cancel_active(new_active)
            raise HarnessError(
                f"Kiro follow-up run {run_id!r} timed out after {timeout_s}s."
            ) from exc

        return await self._finalize_active(new_active)

    async def poll_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None:
            return await self._finalize_active(active)
        if session.latest_run_id in self._completed_runs:
            return self._completed_runs[session.latest_run_id]
        resolved_id = self._resolved_session_ids.get(
            session.native_agent_id,
            session.native_agent_id,
        )
        if not session.status.is_terminal:
            return DriverRunResult(
                native_agent_id=resolved_id,
                run_id=session.latest_run_id,
                state=RunState.ERROR,
                error_detail=(
                    "Local kiro-cli process was lost (daemon restarted while run was in progress)."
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
                    active.stream.done.wait(),
                    timeout=max(0.1, timeout_seconds),
                )
            return await self._finalize_active(active)
        return await self.poll_run(session=session)

    async def _cancel_active(self, active: _ActiveKiroRun) -> None:
        active.closed = True
        self._active_runs.pop(active.provisional_session_id, None)
        if active.watchdog_task is not None and not active.watchdog_task.done():
            current = asyncio.current_task()
            if active.watchdog_task is not current:
                active.watchdog_task.cancel()
        await active.stream.close(terminate=True)

    async def cancel_run(self, *, session: SessionRecord) -> DriverRunResult:
        active = self._lookup_active(session.native_agent_id)
        if active is not None:
            await self._cancel_active(active)
        resolved_id = self._resolved_session_ids.get(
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
