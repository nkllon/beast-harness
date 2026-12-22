"""Review spend metering and caps (nkllon/beast-harness#14).

Measure: every session's usage is derived from its audit events (beast_harness.usage), so
the ledger already holds it and nothing extra has to be kept in step.

Cap: an independent review must name its PR, and the PR's owner/repo must be the reviewed
repository. Per PR at most ``max_rounds`` distinct heads are reviewed; a later round must be
a delta whose base is the previous reviewed head; one head gets at most
``max_sessions_per_head`` sessions; and each endpoint has a rolling 24 h budget in the unit
it reports. Admission and the reservation happen in one SQLite write transaction, and a
review that is still running (or reported nothing) counts at a conservative estimate.
Every refusal raises ReviewBudgetError with a reason.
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
from urllib.parse import urlsplit

from beast_harness.ledger import SessionLedger
from beast_harness.telemetry import _REVIEW_REFUSAL_REASONS, METRICS, _format_labels
from beast_harness.types import HarnessError, RunState
from beast_harness.usage import (
    BUDGET_UNITS,
    DEFAULT_MODEL_LABELS,
    MODEL_LABEL_RE,
    nonneg_number,
    usage_from_audit,
    usage_in_unit,
)

REFUSAL_REASONS = _REVIEW_REFUSAL_REASONS

DEFAULT_MAX_ROUNDS = 2
DEFAULT_MAX_SESSIONS_PER_HEAD = 3
DEFAULT_DAILY_BUDGETS: dict[str, dict[str, float]] = {
    "codex-app-server": {"tokens": 3_000_000},
    "kiro-cli": {"credits": 60},
}
# What one review counts for while it runs, or when it finished without reporting usage.
DEFAULT_REVIEW_ESTIMATES: dict[str, dict[str, float]] = {
    "codex-app-server": {"tokens": 500_000},
    "kiro-cli": {"credits": 5},
}
# A budgeted unit with no configured estimate reserves this share of its cap per review.
FALLBACK_ESTIMATE_SHARE = 0.1
BUDGET_WINDOW = timedelta(hours=24)
# A reservation must reach dispatch (or get its ledger session) within this lease. An
# undispatched reservation with no session past it is an orphan (a cancelled request or a
# crash between reserve and dispatch): it stops counting and is reaped at the next reserve.
RESERVATION_LEASE = timedelta(minutes=10)

_TERMINAL_STATES = tuple(sorted(s.value for s in RunState if s.is_terminal))
_PR_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,9})$")


class ReviewBudgetError(HarnessError):
    """A review was refused by a configured spend or round cap (fail closed)."""

    def __init__(self, message: str, *, reason: str, trace_id: str | None = None) -> None:
        super().__init__(message, trace_id=trace_id, error_reason=reason)
        self.reason = reason


def _strip_git(name: str) -> str:
    return name[:-4] if name.lower().endswith(".git") else name


def repo_slug(repo_url: str) -> str:
    """owner/repo of a repository URL, lower-cased, without .git or credentials.

    Works for https/ssh/file URLs and scp-like ``git@host:owner/repo.git``.
    """
    raw = (repo_url or "").strip()
    if "://" not in raw and ":" in raw and not raw.startswith("/"):
        path = raw.split(":", 1)[1]  # scp-like: [user@]host:owner/repo.git
    else:
        path = urlsplit(raw).path
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        raise ReviewBudgetError(
            f"Cannot tell owner/repo from repository URL path {path!r}.", reason="pr_mismatch"
        )
    owner, repo = parts[-2], _strip_git(parts[-1])
    if not owner or not repo:
        raise ReviewBudgetError(
            f"Cannot tell owner/repo from repository URL path {path!r}.", reason="pr_mismatch"
        )
    return f"{owner}/{repo}".lower()


def normalize_review_pr(value: str | None) -> str:
    """Canonical ``owner/repo#N`` key (lower case, no .git), or ReviewBudgetError."""
    pr = (value or "").strip()
    if not pr:
        raise ReviewBudgetError(
            "An independent review must name its pull request as review_pr='owner/repo#N', "
            "so the per-PR round cap can count rounds (#14).",
            reason="missing_pr",
        )
    match = _PR_RE.fullmatch(pr)
    if not match:
        raise ReviewBudgetError(
            f"review_pr {pr!r} is not of the form 'owner/repo#N'.", reason="missing_pr"
        )
    owner, repo = match.group(1).split("/", 1)
    return f"{owner.lower()}/{_strip_git(repo).lower()}#{int(match.group(2))}"


def review_key(review_pr: str | None, repo_url: str) -> str:
    """The round-cap key for a review: review_pr, which must name the reviewed repo."""
    key = normalize_review_pr(review_pr)
    slug = repo_slug(repo_url)
    if key.split("#", 1)[0] != slug:
        raise ReviewBudgetError(
            f"review_pr {review_pr!r} names {key.split('#', 1)[0]!r}, but the reviewed "
            f"repository is {slug!r}. Name the pull request of the repository under review.",
            reason="pr_mismatch",
        )
    return key


def _validate_unit_map(name: str, mapping: Mapping[str, Mapping[str, Any]]) -> None:
    for endpoint, caps in mapping.items():
        if not isinstance(caps, Mapping):
            raise ValueError(f"{name} for {endpoint!r} must be a {{unit: number}} object")
        for unit, cap in caps.items():
            if unit not in BUDGET_UNITS:
                raise ValueError(f"{name} unit for {endpoint!r} must be one of {BUDGET_UNITS}")
            if nonneg_number(cap) is None:
                raise ValueError(f"{name} for {endpoint!r}/{unit} must be a finite number >= 0")


@dataclass(frozen=True)
class ReviewBudgetPolicy:
    max_rounds: int = DEFAULT_MAX_ROUNDS
    max_sessions_per_head: int = DEFAULT_MAX_SESSIONS_PER_HEAD
    daily_budgets: Mapping[str, Mapping[str, float]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_DAILY_BUDGETS.items()}
    )
    review_estimates: Mapping[str, Mapping[str, float]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_REVIEW_ESTIMATES.items()}
    )
    model_labels: frozenset[str] = DEFAULT_MODEL_LABELS

    def __post_init__(self) -> None:
        if self.max_rounds < 1:
            raise ValueError("max_rounds must be at least 1")
        if self.max_sessions_per_head < 1:
            raise ValueError("max_sessions_per_head must be at least 1")
        _validate_unit_map("budget", self.daily_budgets)
        _validate_unit_map("review estimate", self.review_estimates)
        for label in self.model_labels:
            if not MODEL_LABEL_RE.fullmatch(label):
                raise ValueError(f"model label {label!r} must match {MODEL_LABEL_RE.pattern}")

    def estimate(self, endpoint_id: str, unit: str) -> float:
        """What one review on this endpoint counts for while running or unreported."""
        configured = (self.review_estimates.get(endpoint_id) or {}).get(unit)
        if configured is not None:
            return float(configured)
        cap = (self.daily_budgets.get(endpoint_id) or {}).get(unit)
        return float(cap) * FALLBACK_ESTIMATE_SHARE if cap is not None else 0.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ReviewBudgetPolicy:
        """Read the policy from the environment; a malformed value fails startup (fail closed).

        BEAST_HARNESS_REVIEW_BUDGETS and BEAST_HARNESS_REVIEW_ESTIMATES are JSON objects of
        endpoint -> {unit: number}; each replaces the defaults for the endpoints it names.
        BEAST_HARNESS_REVIEW_MODEL_LABELS adds comma-separated model ids to the label list.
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

        def _units(name: str, defaults: Mapping[str, Mapping[str, float]]) -> dict[str, Any]:
            merged: dict[str, Any] = {k: dict(v) for k, v in defaults.items()}
            raw = str(source.get(name, "")).strip()
            if not raw:
                return merged
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{name} must be a JSON object") from exc
            if not isinstance(parsed, dict) or not all(
                isinstance(v, dict) for v in parsed.values()
            ):
                raise ValueError(f"{name} must map endpoint ids to {{unit: number}} objects")
            merged.update({str(k): dict(v) for k, v in parsed.items()})
            return merged

        extra_labels = {
            label.strip().lower()
            for label in str(source.get("BEAST_HARNESS_REVIEW_MODEL_LABELS", "")).split(",")
            if label.strip()
        }
        return cls(
            max_rounds=_int("BEAST_HARNESS_REVIEW_MAX_ROUNDS", DEFAULT_MAX_ROUNDS),
            max_sessions_per_head=_int(
                "BEAST_HARNESS_REVIEW_MAX_SESSIONS_PER_HEAD", DEFAULT_MAX_SESSIONS_PER_HEAD
            ),
            daily_budgets=_units("BEAST_HARNESS_REVIEW_BUDGETS", DEFAULT_DAILY_BUDGETS),
            review_estimates=_units("BEAST_HARNESS_REVIEW_ESTIMATES", DEFAULT_REVIEW_ESTIMATES),
            model_labels=DEFAULT_MODEL_LABELS | frozenset(extra_labels),
        )


@dataclass(frozen=True)
class ReviewReservation:
    session_id: str
    review_pr: str
    head_sha: str
    round_number: int
    new_round: bool


def _aware(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    # A naive time is taken as UTC, never as the host's local time.
    return now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)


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
                    created_at TEXT NOT NULL,
                    dispatched_at TEXT
                )
                """
            )
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(review_rounds)")}
            if "dispatched_at" not in cols:
                with contextlib.suppress(sqlite3.OperationalError):
                    conn.execute("ALTER TABLE review_rounds ADD COLUMN dispatched_at TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS review_rounds_pr ON review_rounds (review_pr)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS review_rounds_endpoint_time "
                "ON review_rounds (endpoint_id, created_at)"
            )

    def model_label(self, model: Any) -> str:
        """Bounded `model` label: allowlisted id; "default" if unset; otherwise "other"."""
        if model is None or (isinstance(model, str) and not model.strip()):
            return "default"
        if not isinstance(model, str):
            return "other"
        text = model.strip().lower()
        return text if text in self.policy.model_labels else "other"

    # -- measuring -----------------------------------------------------------------------

    def _window_usage(
        self, conn: sqlite3.Connection, endpoint_id: str, now: datetime
    ) -> dict[str, float]:
        """Rolling-window spend of the endpoint's reviews, read through ``conn``.

        A review with a ledger session counts while it was reserved or last updated inside
        the window, or is still running. A reservation without a session counts only within
        its lease until it is dispatched, and within the window once dispatched (the provider
        may have billed it before a crash). A running review, or a finished one that reported
        nothing in a unit, counts at least the policy's per-review estimate for that unit.
        """
        caps = self.policy.daily_budgets.get(endpoint_id) or {}
        units = tuple(caps) or BUDGET_UNITS
        since = (now - BUDGET_WINDOW).isoformat()
        lease_since = (now - RESERVATION_LEASE).isoformat()
        placeholders = ",".join("?" for _ in _TERMINAL_STATES)
        rows = conn.execute(
            "SELECT s.status AS status, s.audit_events_json AS audit "
            "FROM review_rounds r LEFT JOIN harness_sessions s ON s.session_id = r.session_id "
            "WHERE r.endpoint_id = ? AND ("
            "(s.session_id IS NULL AND r.dispatched_at IS NULL AND r.created_at >= ?) "
            "OR (s.session_id IS NULL AND r.dispatched_at IS NOT NULL AND r.created_at >= ?) "
            "OR (s.session_id IS NOT NULL AND (r.created_at >= ? OR s.updated_at >= ? "
            f"OR s.status NOT IN ({placeholders}))))",
            (endpoint_id, lease_since, since, since, since, *_TERMINAL_STATES),
        ).fetchall()
        totals: dict[str, float] = {}
        for row in rows:
            status = row["status"]
            try:
                usage = usage_from_audit(json.loads(row["audit"])) if row["audit"] else {}
            except (TypeError, ValueError):
                usage = {}
            for unit in units:
                actual = usage_in_unit(usage, unit)
                estimate = self.policy.estimate(endpoint_id, unit)
                if status in _TERMINAL_STATES:
                    amount = actual if actual is not None else estimate
                else:
                    amount = max(actual or 0.0, estimate)
                totals[unit] = totals.get(unit, 0.0) + amount
        return {unit: amount for unit, amount in totals.items() if amount > 0}

    def window_usage(self, endpoint_id: str, *, now: datetime | None = None) -> dict[str, float]:
        with contextlib.closing(self._connect()) as conn:
            return self._window_usage(conn, endpoint_id, _aware(now))

    def prometheus_lines(self) -> list[str]:
        name = "beast_harness_review_budget_used_ratio"
        lines = [
            f"# HELP {name} Rolling 24h review spend on an endpoint (running reviews at their "
            "estimate) divided by its configured budget (#14). Alert at >= 0.8.",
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

    def _check_daily_budget(
        self, conn: sqlite3.Connection, endpoint_id: str, now: datetime
    ) -> None:
        caps = self.policy.daily_budgets.get(endpoint_id) or {}
        if not caps:
            return
        used = self._window_usage(conn, endpoint_id, now)
        for unit, cap in sorted(caps.items()):
            spent = used.get(unit, 0.0)
            needed = self.policy.estimate(endpoint_id, unit)
            if spent + needed > float(cap):
                raise self._refuse(
                    "daily_budget",
                    f"Endpoint {endpoint_id!r} has {spent:g} {unit} of its {float(cap):g} "
                    f"{unit} 24-hour review budget used or reserved, and a review reserves "
                    f"{needed:g} more; the review was not started. Ask the coordinator before "
                    "spending more (#14).",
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
        now: datetime | None = None,
    ) -> ReviewReservation:
        """Check every cap and record the session's round in one transaction, or raise."""
        try:
            pr = review_key(review_pr, repo_url)
        except ReviewBudgetError as exc:
            METRICS.inc_review_refusal(exc.reason)
            raise
        at = _aware(now)
        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                reaped = self._reap_orphans(conn, at)
                self._check_daily_budget(conn, endpoint_id, at)
                rows = conn.execute(
                    "SELECT head_sha, base_sha, round_number FROM review_rounds "
                    "WHERE review_pr = ? ORDER BY round_number, created_at",
                    (pr,),
                ).fetchall()
                heads: dict[str, int] = {}
                bases: dict[str, str | None] = {}  # base of the session that opened the round
                for row in rows:
                    heads.setdefault(str(row["head_sha"]), int(row["round_number"]))
                    bases.setdefault(str(row["head_sha"]), row["base_sha"])
                required_base: str | None = None
                new_round = head_sha not in heads
                if not new_round:
                    round_number = heads[head_sha]
                    same_head = sum(1 for r in rows if r["head_sha"] == head_sha)
                    if same_head >= self.policy.max_sessions_per_head:
                        raise self._refuse(
                            "head_session_cap",
                            f"Head {head_sha[:12]} of {pr} already had {same_head} review "
                            f"sessions (cap {self.policy.max_sessions_per_head}); it will not "
                            "be reviewed again.",
                        )
                    if round_number > 1:
                        # Already checked when the round opened. The recorded base still
                        # holds if the previous round's reservation was released since.
                        required_base = bases[head_sha]
                        if not required_base:
                            # A joiner recorded before every session was checked can outlive
                            # the opener. Its missing base must not switch the rule off.
                            raise self._refuse(
                                "not_delta",
                                f"Round {round_number} of {pr} has no recorded base for head "
                                f"{head_sha[:12]}, so a delta review cannot be verified; the "
                                "review was not started. Escalate to the coordinator.",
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
                        required_base = max(heads, key=lambda h: heads[h])
                if required_base is not None and base_sha != required_base:
                    raise self._refuse(
                        "not_delta",
                        f"Round {round_number} of {pr} must be a delta review: pass "
                        f"base_ref={required_base} (the last reviewed head), got "
                        f"{(base_sha or 'none')!r}.",
                    )
                conn.execute(
                    "INSERT INTO review_rounds (session_id, review_pr, repo_url, head_sha, "
                    "base_sha, round_number, endpoint_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        session_id,
                        pr,
                        repo_url,
                        head_sha,
                        base_sha,
                        round_number,
                        endpoint_id,
                        at.isoformat(),
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
        if reaped:
            METRICS.inc_review_reservations_expired(reaped)
        METRICS.inc_review_admitted(round_number, new_round=new_round)
        return ReviewReservation(
            session_id=session_id,
            review_pr=pr,
            head_sha=head_sha,
            round_number=round_number,
            new_round=new_round,
        )

    def _reap_orphans(self, conn: sqlite3.Connection, now: datetime) -> int:
        """Delete undispatched reservations past their lease that never got a session."""
        cur = conn.execute(
            "DELETE FROM review_rounds WHERE dispatched_at IS NULL AND created_at < ? "
            "AND session_id NOT IN (SELECT session_id FROM harness_sessions)",
            ((now - RESERVATION_LEASE).isoformat(),),
        )
        return max(0, cur.rowcount or 0)

    def mark_dispatched(self, session_id: str, *, now: datetime | None = None) -> None:
        """Record that the driver is about to be called; fail closed if the lease was lost."""
        at = _aware(now)
        with contextlib.closing(self._connect()) as conn:
            cur = conn.execute(
                "UPDATE review_rounds SET dispatched_at = ? WHERE session_id = ?",
                (at.isoformat(), session_id),
            )
        if (cur.rowcount or 0) != 1:
            raise self._refuse(
                "lease_expired",
                f"The review reservation for {session_id} expired before dispatch "
                f"(lease {int(RESERVATION_LEASE.total_seconds())} s); the review was not "
                "started. Request it again.",
            )

    def release(self, session_id: str) -> None:
        """Drop a reservation whose driver was never dispatched (no model was called)."""
        with contextlib.closing(self._connect()) as conn:
            conn.execute("DELETE FROM review_rounds WHERE session_id = ?", (session_id,))

    def admitted_pr(self, session_id: str) -> str | None:
        """The PR a review session was admitted for, or None if it never passed this gate."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT review_pr FROM review_rounds WHERE session_id = ?", (session_id,)
            ).fetchone()
        return str(row["review_pr"]) if row is not None else None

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
