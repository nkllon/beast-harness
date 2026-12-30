"""Core HarnessSubstrate orchestrating discovery, ref verification, sessions, and drivers."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import uuid
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from beast_harness.capability_graph import (
    match_and_rank_endpoints,
    parse_and_validate_capability_ttl,
    validate_facets_for_endpoint,
)
from beast_harness.drivers.antigravity_driver import AntigravitySdkDriver
from beast_harness.drivers.beast_driver import BeastPeerDriver
from beast_harness.drivers.claude_driver import ClaudeManagedDriver, ClaudeSdkDriver
from beast_harness.drivers.codex_driver import CodexAppServerDriver
from beast_harness.drivers.kiro_driver import KiroCliDriver
from beast_harness.ledger import SessionLedger
from beast_harness.peers import PeerRegistry
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.review_budget import (
    ReviewBudgetError,
    ReviewBudgetGate,
    ReviewBudgetPolicy,
    ReviewReservation,
)
from beast_harness.ring1 import Ring1ReviewPoster
from beast_harness.secrets import (
    SCRUBBED_DRIVER_ENV_KEYS,
    ChainedSecretProvider,
    EnvSecretProvider,
    OnePasswordSecretProvider,
    SecretProvider,
    ensure_chained_secret_provider,
    scrub_driver_env,
)
from beast_harness.telemetry import METRICS, bind_trace_context, ensure_trace_id, start_span
from beast_harness.types import (
    BH_NS,
    CapabilityValidationError,
    CostTier,
    DiscoveryQuery,
    DriverRunResult,
    EndpointDescriptor,
    ExecutionPosture,
    HarnessDriver,
    HarnessError,
    LatencyClass,
    NoMatchingEndpointError,
    RankingProfile,
    RunState,
    SessionRecord,
    TrustTier,
    VerifiedRepoRef,
    ensure_directory,
)
from beast_harness.verdict import ReviewPoster, VerdictPublisher

logger = logging.getLogger(__name__)

_REPO_MOUNT_CAPS = {
    f"{BH_NS}RemoteGitShaMount",
    f"{BH_NS}LocalDetachedWorktree",
}


def _supports_repo_mount(ep: EndpointDescriptor) -> bool:
    return bool(_REPO_MOUNT_CAPS.intersection(ep.capabilities))


_DEFAULT_DISABLED_REASON = "disabled by operator"


def parse_disabled_endpoints(raw: str | None) -> dict[str, str]:
    """Parse BEAST_HARNESS_DISABLED_ENDPOINTS into ``{endpoint_id: reason}``.

    Syntax: comma-separated ``name`` or ``name:reason`` entries, for example
    ``antigravity-sdk:monthly spend cap reached,kiro-cli``.

    Names are matched case-insensitively and without surrounding spaces; they are stored
    lower-case. A hyphen is not an underscore: ``antigravity_sdk`` matches no endpoint and
    is reported as unknown (see ``HarnessSubstrate.unknown_disabled_endpoints``).

    Commas inside a reason: a comma-separated part continues the previous entry's reason
    when the previous entry has a reason and the part's name (the text before its first
    colon, or the whole part) contains whitespace, because an endpoint name never does.
    ``antigravity-sdk:cap reached, back in January`` is one entry. A part whose name is a
    single word always starts a new entry, so a typo such as ``kiro_cli`` after a reason is
    still reported as unknown. The cost is that a reason ending in a single word after a
    comma (``cap reached, soon``) is read as an entry named ``soon`` and reported as
    unknown; the endpoint before it is still disabled.
    """
    result: dict[str, str] = {}
    if not raw or not raw.strip():
        return result
    last: str | None = None
    last_has_reason = False
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        name, sep, reason = cleaned.partition(":")
        name = name.strip().lower()
        reason = reason.strip()
        if last is not None and last_has_reason and any(ch.isspace() for ch in name):
            result[last] = f"{result[last]}, {cleaned}"
            continue
        if not name:
            continue
        has_reason = bool(sep) and bool(reason)
        result[name] = reason if has_reason else _DEFAULT_DISABLED_REASON
        last, last_has_reason = name, has_reason
    return result


class HarnessSubstrate:
    def __init__(
        self,
        *,
        ledger: SessionLedger,
        ref_verifier: PublishedRefVerifier,
        drivers: Sequence[HarnessDriver],
        beast_peer_driver: BeastPeerDriver | None = None,
        admitted_capability_digests: Mapping[str, str | Collection[str]] | None = None,
        caller_inbox_notifier: Any | None = None,
        peer_registry: PeerRegistry | None = None,
        secrets: ChainedSecretProvider | None = None,
        state_root: Path | None = None,
        review_budget: ReviewBudgetGate | None = None,
        verdict_poster: ReviewPoster | None = None,
        disabled_endpoints: Mapping[str, str] | None = None,
    ) -> None:
        self._ledger = ledger
        # Spend/round caps for independent reviews (#14). Always present (fail closed): a
        # substrate built without one gets the default policy.
        self.review_budget = (
            review_budget if review_budget is not None else ReviewBudgetGate(ledger)
        )
        # Publishes review verdicts to GitHub (#19). Without a configured poster every
        # publish is refused as not_configured.
        self.verdict_publisher = VerdictPublisher(
            ledger,
            self.review_budget,
            verdict_poster
            if verdict_poster is not None
            else Ring1ReviewPoster.from_env({}, secrets),
        )
        self._usage_recorded: set[str] = set()
        self.secrets = secrets
        self.state_root = state_root
        # Operator-applied allowlist of local driver ids (None = every registered driver).
        # Only an operator reconcile against the active ModelOps deployment model sets it.
        self._enabled_driver_ids: frozenset[str] | None = None
        # Everything the operator named, matched or not. Enforcement uses all of it; only
        # names that match a local endpoint are reported as disabled (see disabled_endpoints).
        self._disabled_endpoints: dict[str, str] = {
            str(k).strip().lower(): (str(v).strip() or _DEFAULT_DISABLED_REASON)
            for k, v in (disabled_endpoints or {}).items()
            if str(k).strip()
        }
        self.peer_registry = peer_registry
        if peer_registry is not None:
            METRICS.register_collector("interactive_peers", peer_registry.prometheus_lines)
        self._ref_verifier = ref_verifier
        self._drivers_by_id: dict[str, HarnessDriver] = {d.driver_id: d for d in drivers}
        self._beast_peer_driver = beast_peer_driver
        if beast_peer_driver is not None:
            self._drivers_by_id[beast_peer_driver.driver_id] = beast_peer_driver
        normalized_admitted: dict[str, frozenset[str]] = {}
        for ep_id, raw_val in (admitted_capability_digests or {}).items():
            if isinstance(raw_val, str):
                cleaned = {raw_val.strip().lower()} if raw_val.strip() else set()
            else:
                cleaned = {str(v).strip().lower() for v in raw_val if str(v).strip()}
            if cleaned:
                normalized_admitted[str(ep_id)] = frozenset(cleaned)
        self._admitted_digests = normalized_admitted
        self._caller_inbox_notifier = caller_inbox_notifier
        self._active_tracked_sessions: dict[str, str] = {}
        for drv_id in self._drivers_by_id:
            METRICS.register_endpoint(drv_id)
        unknown = self.unknown_disabled_endpoints
        METRICS.register_collector(
            "unknown_disabled_endpoints",
            lambda: [
                "# HELP beast_harness_unknown_disabled_endpoints Names in "
                "BEAST_HARNESS_DISABLED_ENDPOINTS that match no local endpoint (typos).",
                "# TYPE beast_harness_unknown_disabled_endpoints gauge",
                f"beast_harness_unknown_disabled_endpoints {len(unknown)}",
            ],
        )
        if unknown:
            logger.error(
                "BEAST_HARNESS_DISABLED_ENDPOINTS names match no local endpoint and disable "
                "nothing local: %s",
                ", ".join(sorted(unknown)),
            )

    async def _all_endpoints(self) -> list[EndpointDescriptor]:
        endpoints_by_id: dict[str, EndpointDescriptor] = {}
        local_endpoint_ids: set[str] = set()

        for drv in self._drivers_by_id.values():
            if drv is self._beast_peer_driver:
                continue
            # Disabled drivers still reserve their endpoint ids, so a remote peer can never
            # shadow an endpoint the operator turned off.
            enabled = self._driver_enabled(drv.driver_id)
            drv_alive = drv.is_available()
            for raw_ttl in drv.announce_capabilities_ttl():
                for ep in parse_and_validate_capability_ttl(raw_ttl, alive=drv_alive):
                    local_endpoint_ids.add(ep.endpoint_id)
                    if not enabled:
                        continue
                    disabled_reason = self._disabled_reason_for(ep.endpoint_id, drv.driver_id)
                    if disabled_reason is not None:
                        ep = ep.model_copy(
                            update={"alive": False, "disabled_reason": disabled_reason}
                        )
                    normalized = self._normalize_trust_tier(ep)
                    endpoints_by_id[normalized.endpoint_id] = normalized

        if self._beast_peer_driver is not None:
            peer_eps = await self._beast_peer_driver.discover_live_peer_endpoints()
            for ep in peer_eps:
                if ep.endpoint_id in local_endpoint_ids:
                    logger.warning(
                        "Ignoring remote Beast peer attempting to shadow registered endpoint %r",
                        ep.endpoint_id,
                    )
                    continue
                disabled_reason = self._disabled_reason_for(ep.endpoint_id)
                if disabled_reason is not None:
                    ep = ep.model_copy(update={"alive": False, "disabled_reason": disabled_reason})
                normalized = self._normalize_trust_tier(ep)
                endpoints_by_id[normalized.endpoint_id] = normalized

        return sorted(endpoints_by_id.values(), key=lambda e: e.endpoint_id)

    def _driver_enabled(self, driver_id: str) -> bool:
        return self._enabled_driver_ids is None or driver_id in self._enabled_driver_ids

    def _disabled_reason_for(self, endpoint_id: str, driver_id: str | None = None) -> str | None:
        endpoint_key = endpoint_id.strip().lower()
        if endpoint_key in self._disabled_endpoints:
            return self._disabled_endpoints[endpoint_key]
        driver_key = driver_id.strip().lower() if driver_id is not None else None
        if driver_key is not None and driver_key in self._disabled_endpoints:
            return self._disabled_endpoints[driver_key]
        return None

    def _local_endpoint_names(self) -> set[str]:
        """Lower-case ids of every local driver and the endpoints it announces."""
        names: set[str] = set()
        for drv in self._drivers_by_id.values():
            if drv is self._beast_peer_driver:
                continue
            names.add(drv.driver_id.strip().lower())
            for raw_ttl in drv.announce_capabilities_ttl():
                for ep in parse_and_validate_capability_ttl(raw_ttl, alive=False):
                    names.add(ep.endpoint_id.strip().lower())
        return names

    @property
    def disabled_endpoints(self) -> dict[str, str]:
        """Switched-off local endpoints only: names that match one and really are off."""
        known = self._local_endpoint_names()
        return {k: v for k, v in self._disabled_endpoints.items() if k in known}

    @property
    def unknown_disabled_endpoints(self) -> dict[str, str]:
        """Configured names that match no local endpoint (typos, or remote peers).

        Remote peer endpoints are still held back when named, but cannot be checked here.
        """
        known = self._local_endpoint_names()
        return {k: v for k, v in self._disabled_endpoints.items() if k not in known}

    def _require_followup_driver_enabled(self, session: SessionRecord) -> None:
        endpoint_id = getattr(session, "endpoint_id", None) or session.driver_id
        disabled_reason = self._disabled_reason_for(endpoint_id, session.driver_id)
        if disabled_reason is not None:
            raise CapabilityValidationError(
                f"Endpoint {endpoint_id!r} is disabled: {disabled_reason}"
            )
        if session.driver_id != getattr(self._beast_peer_driver, "driver_id", None) and not (
            self._driver_enabled(session.driver_id)
        ):
            raise CapabilityValidationError(
                f"Driver {session.driver_id!r} is disabled by the operator; "
                "this session takes no follow-ups."
            )

    def local_driver_ids(self) -> list[str]:
        """Ids of the locally registered drivers (Beast peer federation excluded)."""
        return sorted(
            drv_id
            for drv_id, drv in self._drivers_by_id.items()
            if drv is not self._beast_peer_driver
        )

    @property
    def enabled_driver_allowlist(self) -> frozenset[str] | None:
        return self._enabled_driver_ids

    def set_enabled_driver_allowlist(self, driver_ids: Collection[str] | None) -> None:
        """Restrict new sessions to ``driver_ids`` (None restores every registered driver).

        Discovery and new starts change at once. Existing sessions on a disabled driver can
        still be polled, waited on and cancelled, but take no follow-ups.
        """
        if driver_ids is None:
            self._enabled_driver_ids = None
            return
        cleaned = frozenset(str(d).strip() for d in driver_ids if str(d).strip())
        if not cleaned:
            raise CapabilityValidationError("An enabled-driver allowlist must not be empty.")
        self._enabled_driver_ids = cleaned

    def _normalize_trust_tier(self, ep: EndpointDescriptor) -> EndpointDescriptor:
        allowed_digests = self._admitted_digests.get(ep.endpoint_id)
        tier = (
            TrustTier.NEO4J_ADMITTED
            if (allowed_digests and ep.capability_graph_digest.lower() in allowed_digests)
            else TrustTier.RUNTIME_SELF_ANNOUNCED
        )
        return ep.model_copy(update={"trust_tier": tier})

    def _resolve_driver(self, driver_id: str) -> HarnessDriver:
        drv = self._drivers_by_id.get(driver_id)
        if drv is None:
            raise HarnessError(f"No driver registered for driver_id={driver_id!r}.")
        return drv

    async def discover(self, query: DiscoveryQuery | None = None) -> list[EndpointDescriptor]:
        all_eps = await self._all_endpoints()
        effective_query = query if query is not None else DiscoveryQuery()
        return match_and_rank_endpoints(all_eps, effective_query)

    async def start(
        self,
        *,
        prompt: str,
        repo_url: str | None = None,
        ref: str = "HEAD",
        base_ref: str | None = None,
        target_endpoint_id: str | None = None,
        selection: DiscoveryQuery | None = None,
        posture: ExecutionPosture | str = ExecutionPosture.OBSERVE_ONLY,
        facets: dict[str, Any] | None = None,
        independent_review: bool = False,
        review_pr: str | None = None,
    ) -> SessionRecord:
        if not prompt or not prompt.strip():
            raise CapabilityValidationError("prompt must be non-empty.")

        resolved_posture = (
            posture
            if isinstance(posture, ExecutionPosture)
            else ExecutionPosture.from_shorthand(posture)
        )
        if independent_review and resolved_posture != ExecutionPosture.OBSERVE_ONLY:
            raise CapabilityValidationError(
                "independent_review=True requires ObserveOnly execution posture."
            )

        facets_dict = dict(facets or {})
        effective_query = selection or DiscoveryQuery(required_posture=resolved_posture)
        if effective_query.required_posture != resolved_posture:
            effective_query = effective_query.model_copy(
                update={"required_posture": resolved_posture}
            )

        all_eps = await self._all_endpoints()
        candidate_pool = (
            [ep for ep in all_eps if _supports_repo_mount(ep)] if repo_url is not None else all_eps
        )
        # A disabled endpoint is never chosen automatically, whatever only_alive says.
        candidate_pool = [ep for ep in candidate_pool if ep.disabled_reason is None]

        if target_endpoint_id is not None:
            disabled_reason = self._disabled_reason_for(target_endpoint_id)
            if disabled_reason is not None:
                raise CapabilityValidationError(
                    f"Endpoint {target_endpoint_id!r} is disabled: {disabled_reason}"
                )
            matched = [ep for ep in all_eps if ep.endpoint_id == target_endpoint_id]
            if not matched:
                raise NoMatchingEndpointError(
                    f"Endpoint {target_endpoint_id!r} was not found among "
                    "live/registered endpoints."
                )
            endpoint = matched[0]
            if endpoint.disabled_reason is not None:
                raise CapabilityValidationError(
                    f"Endpoint {endpoint.endpoint_id!r} is disabled: {endpoint.disabled_reason}"
                )
            if repo_url is not None and not _supports_repo_mount(endpoint):
                raise CapabilityValidationError(
                    f"Endpoint {endpoint.endpoint_id!r} does not support repository mounting "
                    "(RemoteGitShaMount or LocalDetachedWorktree)."
                )
            if not match_and_rank_endpoints([endpoint], effective_query):
                raise NoMatchingEndpointError(
                    f"Target endpoint {target_endpoint_id!r} violates selection constraints: "
                    f"{effective_query.model_dump()}"
                )
        else:
            ranked = match_and_rank_endpoints(candidate_pool, effective_query)
            if not ranked:
                raise NoMatchingEndpointError(
                    f"No endpoint satisfied discovery constraints: {effective_query.model_dump()}"
                )
            endpoint = ranked[0]

        validate_facets_for_endpoint(endpoint, facets_dict, resolved_posture)

        if "extra_repos" in facets_dict and isinstance(facets_dict["extra_repos"], list):
            verified_extras: list[dict[str, Any]] = []
            for extra in facets_dict["extra_repos"]:
                v_extra = await asyncio.to_thread(
                    self._ref_verifier.verify_published_ref,
                    str(extra["url"]),
                    str(extra["ref"]),
                )
                verified_extras.append(
                    {**extra, "url": v_extra.repo_url, "ref": v_extra.commit_sha}
                )
            facets_dict["extra_repos"] = verified_extras

        session_id = f"bh-{uuid.uuid4().hex[:12]}"
        trace_id = ensure_trace_id()
        worktree_mode = (
            "local_detached_worktree"
            if (
                repo_url is not None
                and f"{BH_NS}LocalDetachedWorktree" in endpoint.capabilities
                and f"{BH_NS}RemoteGitShaMount" not in endpoint.capabilities
            )
            else ("remote_git_sha_mount" if repo_url is not None else "repo_free_prompt")
        )
        prompt_bytes = len(prompt.encode("utf-8"))
        with start_span(
            "harness_start",
            trace_id=trace_id,
            attributes={
                "session_id": session_id,
                "endpoint_id": endpoint.endpoint_id,
                "driver_id": endpoint.driver_id,
                "repo_url": repo_url,
                "prompt_bytes": prompt_bytes,
                "estimated_tokens": max(1, prompt_bytes // 4),
                "worktree_mode": worktree_mode,
            },
        ) as span:
            verified_ref: VerifiedRepoRef | None = None
            reserved = False
            dispatched = False
            try:
                if independent_review and (repo_url is None or not repo_url.strip()):
                    # The caps count rounds per PR head; a review without a repo has neither.
                    METRICS.inc_review_refusal("no_repo")
                    raise ReviewBudgetError(
                        "An independent review needs a published repo_url and review_pr; "
                        "repo-free independent reviews are refused (#14).",
                        reason="no_repo",
                    )
                if repo_url is not None:
                    verified_ref = await asyncio.to_thread(
                        self._ref_verifier.verify_published_ref,
                        repo_url,
                        ref,
                        base_ref=base_ref,
                    )
                    span.set_attribute("commit_sha", verified_ref.commit_sha)
                    if verified_ref.base_sha:
                        span.set_attribute("base_sha", verified_ref.base_sha)
                    if independent_review:
                        # Before any worktree or model call: refused reviews cost nothing.
                        reservation = await self._reserve_cancel_safe(
                            session_id=session_id,
                            review_pr=review_pr,
                            repo_url=verified_ref.repo_url,
                            head_sha=verified_ref.commit_sha,
                            base_sha=verified_ref.base_sha,
                            endpoint_id=endpoint.endpoint_id,
                        )
                        reserved = True
                        span.set_attribute("review_pr", reservation.review_pr)
                        span.set_attribute("review_round", reservation.round_number)
                    needs_local_wt = (
                        f"{BH_NS}LocalDetachedWorktree" in endpoint.capabilities
                        and f"{BH_NS}RemoteGitShaMount" not in endpoint.capabilities
                    )
                    if needs_local_wt:
                        writable_wt = (
                            resolved_posture == ExecutionPosture.PROPOSE_DIFF
                            and not independent_review
                        )
                        verified_ref = await asyncio.to_thread(
                            self._ref_verifier.materialize_worktree,
                            verified_ref,
                            session_id=session_id,
                            writable=writable_wt,
                        )
                else:
                    supports_repo_free = f"{BH_NS}RepoFreePrompt" in endpoint.capabilities or bool(
                        endpoint.legacy_capability_tags
                    )
                    if not supports_repo_free:
                        raise CapabilityValidationError(
                            f"Endpoint {endpoint.endpoint_id!r} requires a published repo_url/ref.",
                            trace_id=trace_id,
                        )

                driver = self._resolve_driver(endpoint.driver_id)
                try:
                    # Re-checked after the awaits above (ref verification, worktree): an
                    # operator may have disabled this driver meanwhile. The allowlist applies
                    # to every session whose dispatch begins after the change.
                    if endpoint.driver_id != getattr(
                        self._beast_peer_driver, "driver_id", None
                    ) and not self._driver_enabled(endpoint.driver_id):
                        raise CapabilityValidationError(
                            f"Driver {endpoint.driver_id!r} was disabled by the operator "
                            "while this session was being prepared.",
                            trace_id=trace_id,
                        )
                    if reserved:
                        # Fails closed if the reservation's lease was lost meanwhile.
                        await asyncio.to_thread(self.review_budget.mark_dispatched, session_id)
                    dispatched = True
                    initial = await driver.start_run(
                        endpoint=endpoint,
                        prompt=prompt,
                        repo_ref=verified_ref,
                        posture=resolved_posture,
                        facets=facets_dict,
                        independent_review=independent_review,
                    )
                except BaseException:
                    if verified_ref and verified_ref.local_worktree_path:
                        await asyncio.to_thread(
                            self._ref_verifier.cleanup_worktree,
                            verified_ref.local_worktree_path,
                        )
                    raise
            except BaseException as exc:
                if reserved and not dispatched:
                    # The driver was never called: no model ran, so give the slot back.
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(self.review_budget.release, session_id)
                elif reserved:
                    # The provider may already have billed this run: keep the slot and record
                    # an ERROR session, which counts against the budget at its estimate.
                    with contextlib.suppress(Exception):
                        self._record_failed_dispatch(
                            session_id=session_id,
                            endpoint=endpoint,
                            verified_ref=verified_ref,
                            facets=facets_dict,
                            trace_id=trace_id,
                            exc=exc,
                        )
                if isinstance(exc, HarnessError):
                    if not exc.trace_id:
                        exc.trace_id = trace_id
                    span.set_error(type(exc).__name__, exc.error_reason or type(exc).__name__)
                raise

            record = self._ledger.create_session(
                session_id=session_id,
                endpoint_id=endpoint.endpoint_id,
                driver_id=endpoint.driver_id,
                repo_ref=verified_ref,
                posture=resolved_posture,
                independent_review=independent_review,
                facets=facets_dict,
                initial_run=initial,
                trace_id=trace_id,
            )
            METRICS.register_endpoint(endpoint.endpoint_id)
            if not initial.state.is_terminal:
                self._active_tracked_sessions[session_id] = endpoint.endpoint_id
                METRICS.inc_sessions_active(endpoint.endpoint_id)
            span.set_attribute("status", record.status.value)
            if record.status.is_terminal:
                should_release_wt = (
                    independent_review or f"{BH_NS}FollowUpRunQueue" not in endpoint.capabilities
                )
                record = await self._finalize_terminal_session(
                    record,
                    initial,
                    release_worktree=should_release_wt,
                )
            return record

    async def _reserve_cancel_safe(self, **kwargs: Any) -> ReviewReservation:
        """Reserve in a worker thread; if the caller is cancelled meanwhile, the thread may
        still commit, so wait for it and give back whatever it reserved."""
        call = asyncio.ensure_future(asyncio.to_thread(self.review_budget.reserve, **kwargs))
        try:
            return await asyncio.shield(call)
        except asyncio.CancelledError:
            with contextlib.suppress(BaseException):
                await call
                await asyncio.to_thread(self.review_budget.release, kwargs["session_id"])
            raise

    def _record_failed_dispatch(
        self,
        *,
        session_id: str,
        endpoint: EndpointDescriptor,
        verified_ref: VerifiedRepoRef | None,
        facets: dict[str, Any],
        trace_id: str,
        exc: BaseException,
    ) -> None:
        record = self._ledger.create_session(
            session_id=session_id,
            endpoint_id=endpoint.endpoint_id,
            driver_id=endpoint.driver_id,
            repo_ref=(
                verified_ref.model_copy(update={"local_worktree_path": None})
                if verified_ref is not None
                else None
            ),
            posture=ExecutionPosture.OBSERVE_ONLY,
            independent_review=True,
            facets=facets,
            initial_run=DriverRunResult(
                native_agent_id="",
                run_id="",
                state=RunState.ERROR,
                error_detail=f"Driver failed after dispatch ({type(exc).__name__}); "
                "the review counts against its round and budget.",
            ),
            trace_id=trace_id,
        )
        self._usage_recorded.add(session_id)
        METRICS.record_review_usage(
            endpoint=record.endpoint_id,
            model=self.review_budget.model_label(facets.get("model")),
            usage=record.usage,
        )

    async def _should_release_worktree_on_turn_end(self, session: SessionRecord) -> bool:
        if session.independent_review:
            return True
        all_eps = await self._all_endpoints()
        matched = [ep for ep in all_eps if ep.endpoint_id == session.endpoint_id]
        if not matched:
            return True
        return f"{BH_NS}FollowUpRunQueue" not in matched[0].capabilities

    async def _finalize_terminal_session(
        self,
        session: SessionRecord,
        driver_result: Any,
        *,
        release_worktree: bool = True,
    ) -> SessionRecord:
        tracked_ep = self._active_tracked_sessions.pop(session.session_id, None)
        if tracked_ep is not None:
            METRICS.dec_sessions_active(tracked_ep)
        clear_wt = False
        if release_worktree and session.worktree_path:
            await asyncio.to_thread(self._ref_verifier.cleanup_worktree, session.worktree_path)
            clear_wt = True
        updated = self._ledger.update_from_driver_result(
            session.session_id,
            driver_result,
            clear_worktree=clear_wt,
        )
        if (
            updated.independent_review
            and updated.status.is_terminal
            and updated.session_id not in self._usage_recorded
        ):
            self._usage_recorded.add(updated.session_id)
            METRICS.record_review_usage(
                endpoint=updated.endpoint_id,
                model=self.review_budget.model_label(updated.facets.get("model")),
                usage=updated.usage,
            )
        if self._caller_inbox_notifier is not None:
            await self._caller_inbox_notifier(updated)
        return updated

    async def send(
        self,
        *,
        session_id: str,
        prompt: str,
        facets: dict[str, Any] | None = None,
    ) -> SessionRecord:
        session = self._ledger.assert_followup_allowed(session_id)
        self._require_followup_driver_enabled(session)
        facets_dict = dict(facets or {})

        all_eps = await self._all_endpoints()
        matching_ep = [ep for ep in all_eps if ep.endpoint_id == session.endpoint_id]
        if matching_ep and facets_dict:
            validate_facets_for_endpoint(matching_ep[0], facets_dict, session.posture)
        if "extra_repos" in facets_dict and isinstance(facets_dict["extra_repos"], list):
            verified_extras: list[dict[str, Any]] = []
            for extra in facets_dict["extra_repos"]:
                v_extra = await asyncio.to_thread(
                    self._ref_verifier.verify_published_ref,
                    str(extra["url"]),
                    str(extra["ref"]),
                )
                verified_extras.append(
                    {**extra, "url": v_extra.repo_url, "ref": v_extra.commit_sha}
                )
            facets_dict["extra_repos"] = verified_extras

        driver = self._resolve_driver(session.driver_id)
        # Re-checked after the awaits above (discovery, extra ref verification): the operator
        # may have disabled this driver meanwhile. No await between this check and dispatch.
        self._require_followup_driver_enabled(session)
        with bind_trace_context(session.trace_id):
            res = await driver.send_followup(session=session, prompt=prompt, facets=facets_dict)
        if res.state.is_terminal:
            release = await self._should_release_worktree_on_turn_end(session)
            return await self._finalize_terminal_session(
                session,
                res,
                release_worktree=release,
            )
        if session.session_id not in self._active_tracked_sessions:
            self._active_tracked_sessions[session.session_id] = session.endpoint_id
            METRICS.inc_sessions_active(session.endpoint_id)
        return self._ledger.update_from_driver_result(session_id, res)

    async def status(self, session_id: str) -> SessionRecord:
        session = self._ledger.get_session(session_id)
        if session.status.is_terminal:
            return session
        driver = self._resolve_driver(session.driver_id)
        polled = await driver.poll_run(session=session)
        if polled.state.is_terminal:
            release = await self._should_release_worktree_on_turn_end(session)
            return await self._finalize_terminal_session(
                session,
                polled,
                release_worktree=release,
            )
        return self._ledger.update_from_driver_result(session_id, polled)

    async def wait(self, session_id: str, *, timeout_seconds: float = 120.0) -> SessionRecord:
        session = self._ledger.get_session(session_id)
        if session.status.is_terminal:
            return session
        driver = self._resolve_driver(session.driver_id)
        waited = await driver.wait_run(session=session, timeout_seconds=timeout_seconds)
        if waited.state.is_terminal:
            release = await self._should_release_worktree_on_turn_end(session)
            return await self._finalize_terminal_session(
                session,
                waited,
                release_worktree=release,
            )
        return self._ledger.update_from_driver_result(session_id, waited)

    async def result(self, session_id: str) -> SessionRecord:
        return await self.status(session_id)

    async def cancel(self, session_id: str) -> SessionRecord:
        session = self._ledger.get_session(session_id)
        if session.status.is_terminal:
            if session.worktree_path:
                await asyncio.to_thread(self._ref_verifier.cleanup_worktree, session.worktree_path)
                return self._ledger.update_from_driver_result(
                    session_id,
                    DriverRunResult(
                        native_agent_id=session.native_agent_id,
                        run_id=session.latest_run_id,
                        state=session.status,
                        answer=session.answer,
                        structured_output=session.structured_output,
                        error_detail=session.error_detail,
                    ),
                    clear_worktree=True,
                )
            return session
        driver = self._resolve_driver(session.driver_id)
        cancelled = await driver.cancel_run(session=session)
        return await self._finalize_terminal_session(
            session,
            cancelled,
            release_worktree=True,
        )

    async def review(
        self,
        *,
        prompt: str,
        repo_url: str,
        ref: str = "HEAD",
        base_ref: str | None = None,
        target_endpoint_id: str | None = None,
        required_capabilities: Sequence[str] = (),
        preferred_capabilities: Sequence[str] = (),
        exclude_model_families: Sequence[str] = (),
        ranking_profile: RankingProfile | str = RankingProfile.BALANCED,
        max_cost_tier: CostTier | str | None = None,
        max_latency_class: LatencyClass | str | None = None,
        facets: dict[str, Any] | None = None,
        timeout_seconds: float = 300.0,
        review_pr: str | None = None,
    ) -> SessionRecord:
        if not repo_url or not repo_url.strip():
            # Same refusal as start() gives a repo-free independent review.
            METRICS.inc_review_refusal("no_repo")
            raise ReviewBudgetError(
                "An independent review needs a published repo_url and review_pr; "
                "repo-free independent reviews are refused (#14).",
                reason="no_repo",
            )

        resolved_profile = (
            ranking_profile
            if isinstance(ranking_profile, RankingProfile)
            else RankingProfile.from_shorthand(ranking_profile)
        )
        resolved_cost = (
            max_cost_tier
            if isinstance(max_cost_tier, CostTier) or max_cost_tier is None
            else CostTier.from_shorthand(max_cost_tier)
        )
        resolved_latency = (
            max_latency_class
            if isinstance(max_latency_class, LatencyClass) or max_latency_class is None
            else LatencyClass.from_shorthand(max_latency_class)
        )

        selection = DiscoveryQuery(
            required_capabilities=tuple(required_capabilities),
            preferred_capabilities=tuple(preferred_capabilities),
            exclude_model_families=tuple(exclude_model_families),
            required_posture=ExecutionPosture.OBSERVE_ONLY,
            ranking_profile=resolved_profile,
            max_cost_tier=resolved_cost,
            max_latency_class=resolved_latency,
            only_alive=True,
        )
        started = await self.start(
            prompt=prompt,
            repo_url=repo_url,
            ref=ref,
            base_ref=base_ref,
            target_endpoint_id=target_endpoint_id,
            selection=selection,
            posture=ExecutionPosture.OBSERVE_ONLY,
            facets=facets,
            independent_review=True,
            review_pr=review_pr,
        )
        return await self.wait(started.session_id, timeout_seconds=timeout_seconds)


def _default_beast_peer_driver(
    secrets: ChainedSecretProvider,
    *,
    env: Mapping[str, str] | None = None,
) -> BeastPeerDriver | None:
    source = env if env is not None else os.environ
    redis_url = source.get("REDIS_URL")
    redis_host = source.get("BEAST_REDIS_HOST") or source.get("REDIS_HOST")
    if not redis_url and not redis_host:
        return None

    host = redis_host or "localhost"
    port = int(source.get("BEAST_REDIS_PORT") or source.get("REDIS_PORT") or "6379")
    db = int(source.get("BEAST_REDIS_DB", "0"))
    if redis_url and not redis_host:
        parsed = urlsplit(redis_url)
        if parsed.hostname:
            host = parsed.hostname
        if parsed.port:
            port = parsed.port
        if parsed.path and parsed.path.strip("/").isdigit():
            db = int(parsed.path.strip("/"))

    caller_id = source.get("BEAST_CALLER_AGENT_ID", "beast-harness-mcp")
    candidate = BeastPeerDriver(
        caller_agent_id=caller_id,
        redis_host=host,
        redis_port=port,
        redis_db=db,
        secrets=secrets,
    )
    return candidate if candidate.is_available() else None


def _load_env_admitted_digests(
    env: Mapping[str, str] | None = None,
) -> dict[str, str | tuple[str, ...]]:
    source = env if env is not None else os.environ
    raw = source.get("BEAST_HARNESS_ADMITTED_DIGESTS_JSON")
    if not raw or not raw.strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise CapabilityValidationError(
            "BEAST_HARNESS_ADMITTED_DIGESTS_JSON must decode to a JSON object."
        )
    out: dict[str, str | tuple[str, ...]] = {}
    for k, v in parsed.items():
        if isinstance(v, list):
            out[str(k)] = tuple(str(item) for item in v)
        else:
            out[str(k)] = str(v)
    return out


_HARNESS_SCRUBBED_ENV_KEYS = SCRUBBED_DRIVER_ENV_KEYS


def _scrub_driver_base_env(env_source: Mapping[str, str]) -> dict[str, str]:
    """Scrub harness/1Password/MCP/GitHub/cross-provider secrets before spawning child processes."""
    return scrub_driver_env(env_source)


def _default_peer_registry(db_path: Path) -> PeerRegistry | None:
    """Build the interactive peer registry; never let it block the rest of the harness."""
    try:
        return PeerRegistry(db_path)
    except Exception as exc:
        logger.warning("Interactive peer registry disabled (%s): %s", db_path, exc)
        return None


def create_default_substrate(
    state_dir: Path | None = None,
    *,
    secrets: SecretProvider | None = None,
    admitted_capability_digests: Mapping[str, str | Collection[str]] | None = None,
    drivers: Sequence[HarnessDriver] | None = None,
    base_env: Mapping[str, str] | None = None,
    include_beast_peers: bool = True,
) -> HarnessSubstrate:
    env_source = base_env if base_env is not None else os.environ
    if state_dir is not None:
        root = ensure_directory(Path(state_dir))
        db_path = root / "sessions.sqlite3"
    else:
        env_state = env_source.get("BEAST_HARNESS_STATE_DIR")
        resolved_root = Path(env_state) if env_state else Path.home() / ".beast-harness"
        root = ensure_directory(resolved_root)
        env_db = env_source.get("BEAST_HARNESS_DB")
        db_path = Path(env_db) if env_db else root / "sessions.sqlite3"

    if secrets is not None:
        effective_secrets = ensure_chained_secret_provider(secrets)
    else:
        providers: list[SecretProvider] = [EnvSecretProvider(base_env)]
        op_provider = OnePasswordSecretProvider.from_env(env_source)
        if op_provider is not None:
            providers.append(op_provider)
        effective_secrets = ChainedSecretProvider(providers)

    driver_base_env = _scrub_driver_base_env(env_source)

    codex_allow_cli_login = env_source.get(
        "BEAST_HARNESS_CODEX_ALLOW_CLI_LOGIN", ""
    ).strip().lower() in {"1", "true", "yes"}
    codex_oauth_max_age_seconds: int | None = None
    raw_codex_max_age = env_source.get("BEAST_HARNESS_CODEX_OAUTH_MAX_AGE_SECONDS", "").strip()
    if raw_codex_max_age:
        try:
            parsed_codex_max_age = int(raw_codex_max_age)
            if parsed_codex_max_age <= 0:
                raise ValueError("must be positive")
            codex_oauth_max_age_seconds = parsed_codex_max_age
        except ValueError:
            # Fail closed for Codex CLI login without crashing other drivers.
            codex_allow_cli_login = False

    effective_drivers: list[HarnessDriver] = (
        list(drivers)
        if drivers is not None
        else [
            AntigravitySdkDriver(secrets=effective_secrets, state_root=root / "antigravity"),
            ClaudeManagedDriver(secrets=effective_secrets, base_env=driver_base_env),
            ClaudeSdkDriver(
                secrets=effective_secrets,
                state_root=root / "claude",
                base_env=driver_base_env,
            ),
            CodexAppServerDriver(
                secrets=effective_secrets,
                state_root=root / "codex",
                base_env=driver_base_env,
                allow_cli_login=codex_allow_cli_login,
                oauth_max_age_seconds=codex_oauth_max_age_seconds,
            ),
            KiroCliDriver(
                secrets=effective_secrets,
                state_root=root / "kiro",
                base_env=driver_base_env,
                allow_cli_login=(
                    env_source.get("BEAST_HARNESS_KIRO_ALLOW_CLI_LOGIN", "").strip().lower()
                    in {"1", "true", "yes"}
                ),
            ),
        ]
    )
    effective_admitted = (
        dict(admitted_capability_digests)
        if admitted_capability_digests is not None
        else _load_env_admitted_digests(env_source)
    )
    env_wt_root = env_source.get("BEAST_HARNESS_WORKTREE_ROOT", "").strip()
    wt_root = Path(env_wt_root) if env_wt_root else (root / "worktrees")
    ledger = SessionLedger(db_path)
    # A malformed budget setting raises here: the server refuses to start (fail closed).
    review_budget = ReviewBudgetGate(ledger, ReviewBudgetPolicy.from_env(env_source))
    return HarnessSubstrate(
        ledger=ledger,
        review_budget=review_budget,
        verdict_poster=Ring1ReviewPoster.from_env(env_source, effective_secrets),
        peer_registry=_default_peer_registry(
            root / "peers.sqlite3"
            if state_dir is not None
            else Path(
                env_source.get("BEAST_HARNESS_PEERS_DB", "").strip() or root / "peers.sqlite3"
            )
        ),
        ref_verifier=PublishedRefVerifier(wt_root, secrets=effective_secrets),
        drivers=effective_drivers,
        beast_peer_driver=(
            _default_beast_peer_driver(effective_secrets, env=env_source)
            if (drivers is None and include_beast_peers)
            else None
        ),
        admitted_capability_digests=effective_admitted,
        secrets=effective_secrets,
        state_root=root,
        disabled_endpoints=parse_disabled_endpoints(
            env_source.get("BEAST_HARNESS_DISABLED_ENDPOINTS", "")
        ),
    )
