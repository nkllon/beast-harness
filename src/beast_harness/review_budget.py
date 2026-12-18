"""Review spend metering and caps (nkllon/beast-harness#14).

Measure: every session's usage is derived from its audit events (token_usage events from
codex-app-server and claude-sdk, Kiro metering credits, tool-call events), so the ledger
already holds it and nothing extra has to be kept in step.

Cap: an independent review must name its PR. Per PR at most ``max_rounds`` distinct heads
are reviewed; a later round must be a delta whose base is the previous reviewed head; one
head gets at most ``max_sessions_per_head`` sessions; and each endpoint has a rolling 24 h
budget in the unit it reports. Every refusal raises ReviewBudgetError with a reason.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from beast_harness.ledger import SessionLedger
from beast_harness.telemetry import _REVIEW_REFUSAL_REASONS, METRICS, _format_labels
from beast_harness.types import HarnessError
from beast_harness.usage import BUDGET_UNITS, _nonneg_number, usage_from_audit, usage_in_unit

REFUSAL_REASONS = _REVIEW_REFUSAL_REASONS

DEFAULT_MAX_ROUNDS = 2
DEFAULT_MAX_SESSIONS_PER_HEAD = 3
DEFAULT_DAILY_BUDGETS: dict[str, dict[str, float]] = {
    "codex-app-server": {"tokens": 3_000_000},
    "kiro-cli": {"credits": 60},
}
BUDGET_WINDOW = timedelta(hours=24)

_PR_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]{0,9}$")


class ReviewBudgetError(HarnessError):
    """A review was refused by a configured spend or round cap (fail closed)."""

    def __init__(self, message: str, *, reason: str, trace_id: str | None = None) -> None:
        super().__init__(message, trace_id=trace_id, error_reason=reason)
        self.reason = reason


def normalize_review_pr(value: str | None) -> str:
    pr = (value or "").strip()
    if not pr:
        raise ReviewBudgetError(
            "An independent review must name its pull request as review_pr='owner/repo#N', "
            "so the per-PR round cap can count rounds (#14).",
            reason="missing_pr",
        )
    if not _PR_KEY_RE.fullmatch(pr):
        raise ReviewBudgetError(
            f"review_pr {pr!r} is not of the form 'owner/repo#N'.", reason="missing_pr"
        )
    owner_repo, number = pr.split("#", 1)
    return f"{owner_repo.lower()}#{int(number)}"


@dataclass(frozen=True)
class ReviewBudgetPolicy:
    max_rounds: int = DEFAULT_MAX_ROUNDS
    max_sessions_per_head: int = DEFAULT_MAX_SESSIONS_PER_HEAD
    daily_budgets: Mapping[str, Mapping[str, float]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_DAILY_BUDGETS.items()}
    )

    def __post_init__(self) -> None:
        if self.max_rounds < 1:
            raise ValueError("max_rounds must be at least 1")
        if self.max_sessions_per_head < 1:
            raise ValueError("max_sessions_per_head must be at least 1")
        for endpoint, caps in self.daily_budgets.items():
            for unit, cap in caps.items():
                if unit not in BUDGET_UNITS:
                    raise ValueError(f"budget unit for {endpoint!r} must be one of {BUDGET_UNITS}")
                if _nonneg_number(cap) is None:
                    raise ValueError(f"budget for {endpoint!r}/{unit} must be a number >= 0")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ReviewBudgetPolicy:
        """Read the policy from the environment; a malformed value fails startup (fail closed).

        BEAST_HARNESS_REVIEW_BUDGETS is a JSON object of endpoint -> {unit: cap}; it replaces
        the defaults for the endpoints it names and keeps the rest.
        """
        source = os.environ if env is None else env

        def _int(name: str, default: int) -> int:
            raw = str(source.get(name, "")).strip()
            if not raw:
                return default
            try:
                return int(raw)
            except ValueError as exc:
                raise ValueError(f"{name} must be an integer, got {raw!r}") from exc

        budgets = {k: dict(v) for k, v in DEFAULT_DAILY_BUDGETS.items()}
        raw_budgets = str(source.get("BEAST_HARNESS_REVIEW_BUDGETS", "")).strip()
        if raw_budgets:
            try:
                parsed = json.loads(raw_budgets)
            except json.JSONDecodeError as exc:
                raise ValueError("BEAST_HARNESS_REVIEW_BUDGETS must be a JSON object") from exc
            if not isinstance(parsed, dict) or not all(
                isinstance(v, dict) for v in parsed.values()
            ):
                raise ValueError(
                    "BEAST_HARNESS_REVIEW_BUDGETS must map endpoint ids to {unit: cap} objects"
                )
            budgets.update({str(k): dict(v) for k, v in parsed.items()})
        return cls(
            max_rounds=_int("BEAST_HARNESS_REVIEW_MAX_ROUNDS", DEFAULT_MAX_ROUNDS),
            max_sessions_per_head=_int(
                "BEAST_HARNESS_REVIEW_MAX_SESSIONS_PER_HEAD", DEFAULT_MAX_SESSIONS_PER_HEAD
            ),
            daily_budgets=budgets,
        )


@dataclass(frozen=True)
class ReviewReservation:
    session_id: str
    review_pr: str
    head_sha: str
    round_number: int


class ReviewBudgetGate:
    """Enforces the per-PR round cap and per-endpoint rolling budgets before a review runs."""

    def __init__(self, ledger: SessionLedger, policy: ReviewBudgetPolicy | None = None) -> None:
        self._ledger = ledger
        self.policy = policy or ReviewBudgetPolicy()
        self._init_schema()
        METRICS.register_collector("review_budget", self.prometheus_lines)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._ledger.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS review_rounds (
                    session_id TEXT PRIMARY KEY,
                    review_pr TEXT NOT NULL,
                    repo_url TEXT NOT NULL,
                    head_sha TEXT NOT NULL,
                    base_sha TEXT,
                    round_number INTEGER NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS review_rounds_pr ON review_rounds (review_pr)")

    # -- measuring -----------------------------------------------------------------------

    def window_usage(self, endpoint_id: str, *, now: datetime | None = None) -> dict[str, float]:
        """Rolling-window spend of finished and running sessions on one endpoint."""
        since = (now or datetime.now(UTC)) - BUDGET_WINDOW
        totals: dict[str, float] = {}
        for record in self._ledger.list_sessions_since(since, endpoint_id=endpoint_id):
            usage = usage_from_audit(record.audit_events)
            for unit in BUDGET_UNITS:
                amount = usage_in_unit(usage, unit)
                if amount is not None:
                    totals[unit] = totals.get(unit, 0.0) + amount
        return totals

    def prometheus_lines(self) -> list[str]:
        name = "beast_harness_review_budget_used_ratio"
        lines = [
            f"# HELP {name} Rolling 24h review spend on an endpoint divided by its configured "
            "budget (#14). Alert at >= 0.8; new reviews are refused at >= 1.",
            f"# TYPE {name} gauge",
        ]
        for endpoint_id in sorted(self.policy.daily_budgets):
            caps = self.policy.daily_budgets[endpoint_id]
            try:
                used = self.window_usage(endpoint_id)
            except Exception:
                continue  # a ledger hiccup must not take /metrics down
            for unit in sorted(caps):
                cap = float(caps[unit])
                ratio = (used.get(unit, 0.0) / cap) if cap > 0 else 1.0
                lbl = _format_labels((("endpoint", endpoint_id), ("unit", unit)))
                lines.append(f"{name}{lbl} {round(ratio, 6)}")
        return lines

    # -- enforcing -----------------------------------------------------------------------

    def _refuse(self, reason: str, message: str) -> ReviewBudgetError:
        METRICS.inc_review_refusal(reason)
        return ReviewBudgetError(message, reason=reason)

    def check_daily_budget(self, endpoint_id: str) -> None:
        caps = self.policy.daily_budgets.get(endpoint_id) or {}
        if not caps:
            return
        used = self.window_usage(endpoint_id)
        for unit, cap in sorted(caps.items()):
            spent = used.get(unit, 0.0)
            if spent >= float(cap):
                raise self._refuse(
                    "daily_budget",
                    f"Endpoint {endpoint_id!r} has used {spent:g} {unit} of its {float(cap):g} "
                    f"{unit} 24-hour review budget; the review was not started. Ask the "
                    "coordinator before spending more (#14).",
                )

    def reserve(
        self,
        *,
        session_id: str,
        review_pr: str | None,
        repo_url: str,
        head_sha: str,
        base_sha: str | None,
        endpoint_id: str,
    ) -> ReviewReservation:
        """Check every cap and record the session's round atomically, or raise."""
        try:
            pr = normalize_review_pr(review_pr)
        except ReviewBudgetError as exc:
            METRICS.inc_review_refusal(exc.reason)
            raise
        self.check_daily_budget(endpoint_id)
        now = datetime.now(UTC).isoformat()
        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    "SELECT head_sha, round_number FROM review_rounds "
                    "WHERE review_pr = ? ORDER BY round_number, created_at",
                    (pr,),
                ).fetchall()
                heads: dict[str, int] = {}
                for row in rows:
                    heads.setdefault(str(row["head_sha"]), int(row["round_number"]))
                if head_sha in heads:
                    round_number = heads[head_sha]
                    same_head = sum(1 for r in rows if r["head_sha"] == head_sha)
                    if same_head >= self.policy.max_sessions_per_head:
                        raise self._refuse(
                            "head_session_cap",
                            f"Head {head_sha[:12]} of {pr} already had {same_head} review "
                            f"sessions (cap {self.policy.max_sessions_per_head}); it will not "
                            "be reviewed again.",
                        )
                else:
                    if len(heads) >= self.policy.max_rounds:
                        listed = ", ".join(h[:12] for h in heads)
                        raise self._refuse(
                            "round_cap",
                            f"{pr} already had {len(heads)} review rounds (heads {listed}); "
                            "there is no further round. Escalate the remaining findings to "
                            "the coordinator as a merge decision.",
                        )
                    round_number = len(heads) + 1
                    if heads:
                        previous_head = max(heads, key=lambda h: heads[h])
                        if base_sha != previous_head:
                            raise self._refuse(
                                "not_delta",
                                f"Round {round_number} of {pr} must be a delta review: pass "
                                f"base_ref={previous_head} (the last reviewed head), got "
                                f"{(base_sha or 'none')!r}.",
                            )
                conn.execute(
                    "INSERT INTO review_rounds (session_id, review_pr, repo_url, head_sha, "
                    "base_sha, round_number, endpoint_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (session_id, pr, repo_url, head_sha, base_sha, round_number, endpoint_id, now),
                )
                conn.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
        METRICS.inc_review_round_started(round_number)
        return ReviewReservation(
            session_id=session_id, review_pr=pr, head_sha=head_sha, round_number=round_number
        )

    def release(self, session_id: str) -> None:
        """Drop a reservation whose driver never started (no model was called)."""
        with contextlib.closing(self._connect()) as conn:
            conn.execute("DELETE FROM review_rounds WHERE session_id = ?", (session_id,))

    def pr_summary(self, review_pr: str) -> dict[str, Any]:
        """Rounds, remaining caps and summed spend over every review session of one PR."""
        pr = normalize_review_pr(review_pr)
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT session_id, head_sha, base_sha, round_number, endpoint_id "
                "FROM review_rounds WHERE review_pr = ? ORDER BY round_number, created_at",
                (pr,),
            ).fetchall()
        rounds: dict[int, dict[str, Any]] = {}
        totals: dict[str, Any] = {}
        for row in rows:
            rnd = rounds.setdefault(
                int(row["round_number"]),
                {
                    "round": int(row["round_number"]),
                    "head_sha": row["head_sha"],
                    "base_sha": row["base_sha"],
                    "sessions": [],
                },
            )
            try:
                record = self._ledger.get_session(str(row["session_id"]))
            except HarnessError:
                usage: dict[str, Any] = {}
                status = "unknown"
            else:
                usage = record.usage
                status = record.status.value
            rnd["sessions"].append(
                {
                    "session_id": row["session_id"],
                    "endpoint_id": row["endpoint_id"],
                    "status": status,
                    "usage": usage,
                }
            )
            for key, value in usage.items():
                totals[key] = totals.get(key, 0) + value
        return {
            "review_pr": pr,
            "max_rounds": self.policy.max_rounds,
            "max_sessions_per_head": self.policy.max_sessions_per_head,
            "rounds_used": len(rounds),
            "rounds": [rounds[k] for k in sorted(rounds)],
            "usage": totals,
        }
