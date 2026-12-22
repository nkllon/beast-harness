"""Review spend metering and caps (#14)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from beast_harness.drivers.claude_driver import _claude_usage_event
from beast_harness.drivers.codex_driver import CodexAppServerDriver, _codex_token_usage
from beast_harness.ledger import SessionLedger
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.review_budget import (
    ReviewBudgetError,
    ReviewBudgetGate,
    ReviewBudgetPolicy,
    normalize_review_pr,
    repo_slug,
    review_key,
)
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import METRICS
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
from beast_harness.usage import billable_tokens, nonneg_number, usage_from_audit

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
PR = "nkllon/beast-harness#14"
REPO = "https://github.com/nkllon/beast-harness.git"
CREDIT_ONLY = {"kiro-cli": {"credits": 60}}


@pytest.fixture(autouse=True)
def _reset_metrics():
    METRICS.reset()
    yield
    METRICS.reset()
    METRICS.unregister_collector("review_budget")


def _gate(tmp_path: Path, **policy: Any) -> tuple[SessionLedger, ReviewBudgetGate]:
    ledger = SessionLedger(tmp_path / "sessions.sqlite3")
    return ledger, ReviewBudgetGate(ledger, ReviewBudgetPolicy(**policy))


def _reserve(gate: ReviewBudgetGate, sid: str, head: str, base: str | None = None, **kw: Any):
    return gate.reserve(
        session_id=sid,
        review_pr=kw.get("review_pr", PR),
        repo_url=kw.get("repo_url", REPO),
        head_sha=head,
        base_sha=base,
        endpoint_id=kw.get("endpoint_id", "kiro-cli"),
        now=kw.get("now"),
    )


def _record_session(
    ledger: SessionLedger,
    sid: str,
    endpoint_id: str,
    audit: list[dict[str, Any]],
    state: RunState = RunState.FINISHED,
) -> SessionRecord:
    return ledger.create_session(
        session_id=sid,
        endpoint_id=endpoint_id,
        driver_id=endpoint_id,
        repo_ref=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        independent_review=True,
        facets={},
        initial_run=DriverRunResult(
            native_agent_id="n", run_id="r", state=state, audit_events=audit
        ),
    )


def _credits(value: float) -> list[dict[str, Any]]:
    return [{"type": "metadata", "metering_usage": [{"value": value, "unit": "credit"}]}]


# -- measuring ----------------------------------------------------------------------------


def test_usage_from_audit_normalizes_every_driver_shape():
    audit = [
        {"type": "tool_call", "tool_call_id": "t1"},
        {"type": "tool_call_update", "tool_call_id": "t1", "status": "completed"},
        *_credits(0.05),
        {"type": "metadata", "metering_usage": [{"value": 0.25, "unit": "credits"}]},
        {"type": "metadata", "metering_usage": [{"value": 9, "unit": "seconds"}]},
        {"type": "commandExecution", "id": "c1"},
        {"type": "tool_use", "id": "u1"},
        {
            "type": "token_usage",
            "input_tokens": 1000,
            "cached_input_tokens": 400,
            "output_tokens": 50,
            "reasoning_tokens": 20,
        },
        {"type": "token_usage", "cost_usd": 0.5, "input_tokens": True, "output_tokens": -3},
    ]
    usage = usage_from_audit(audit)
    assert usage == {
        "tool_calls": 3,
        "credits": 0.3,
        "input_tokens": 1000,
        "cached_input_tokens": 400,
        "output_tokens": 50,
        "reasoning_tokens": 20,
        "cost_usd": 0.5,
    }
    assert billable_tokens(usage) == 650  # (1000 - 400 cached) + 50 output


def test_usage_absent_fields_are_not_zero_filled():
    assert usage_from_audit([{"type": "agentMessage"}]) == {"tool_calls": 0}


def test_nan_and_infinity_are_not_usage():
    nan, inf = float("nan"), float("inf")
    for bad in (nan, inf, -inf, -1, True, "3", None):
        assert nonneg_number(bad) is None
    assert nonneg_number(0) == 0.0
    usage = usage_from_audit(
        [
            {"type": "token_usage", "input_tokens": inf, "output_tokens": nan, "cost_usd": inf},
            {"type": "metadata", "metering_usage": [{"value": inf, "unit": "credit"}]},
            {"type": "metadata", "metering_usage": [{"value": nan, "unit": "credit"}]},
        ]
    )
    assert usage == {"tool_calls": 0}


def test_cumulative_snapshots_count_once_even_when_the_ledger_keeps_several(tmp_path: Path):
    """Finding 5: the ledger merge can keep an earlier Codex snapshot next to a later one."""
    snap1 = {"type": "token_usage", "cumulative": True, "input_tokens": 100, "output_tokens": 5}
    snap2 = {"type": "token_usage", "cumulative": True, "input_tokens": 300, "output_tokens": 40}
    ledger = SessionLedger(tmp_path / "s.sqlite3")
    _record_session(ledger, "bh-1", "codex-app-server", [snap1], state=RunState.RUNNING)
    merged = ledger.update_from_driver_result(
        "bh-1",
        DriverRunResult(
            native_agent_id="n",
            run_id="r",
            state=RunState.FINISHED,
            audit_events=[{"type": "commandExecution", "id": "c"}, snap2],
        ),
    )
    assert snap1 in merged.audit_events and snap2 in merged.audit_events
    assert merged.usage == {"input_tokens": 300, "output_tokens": 40, "tool_calls": 1}
    # Per-query (non-cumulative) events still add up.
    per_query = {"type": "token_usage", "input_tokens": 10, "output_tokens": 1}
    assert usage_from_audit([per_query, per_query, snap1])["input_tokens"] == 120


def test_codex_token_usage_reads_v2_and_legacy_shapes():
    v2 = {
        "threadId": "t",
        "tokenUsage": {
            "total": {
                "inputTokens": 12,
                "cachedInputTokens": 2,
                "outputTokens": 5,
                "reasoningOutputTokens": 3,
                "totalTokens": 17,
            },
            "last": {"inputTokens": 1},
        },
    }
    assert _codex_token_usage(v2) == {
        "input_tokens": 12,
        "cached_input_tokens": 2,
        "output_tokens": 5,
        "reasoning_tokens": 3,
    }
    legacy = {"msg": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 7}}}}
    assert _codex_token_usage(legacy) == {"input_tokens": 7}
    assert _codex_token_usage({"tokenUsage": None}) is None
    assert _codex_token_usage({"tokenUsage": {"total": {"inputTokens": "x"}}}) is None


def test_claude_usage_event_counts_cached_input_inside_input_tokens():
    class _Msg:
        usage = {
            "input_tokens": 10,
            "cache_read_input_tokens": 100,
            "cache_creation_input_tokens": 5,
            "output_tokens": 7,
        }
        total_cost_usd = 0.012

    assert _claude_usage_event(_Msg()) == {
        "type": "token_usage",
        "input_tokens": 115,
        "cached_input_tokens": 100,
        "output_tokens": 7,
        "cost_usd": 0.012,
    }

    class _Bare:
        usage = None
        total_cost_usd = None

    assert _claude_usage_event(_Bare()) is None


def test_ledger_records_carry_usage(tmp_path: Path):
    ledger = SessionLedger(tmp_path / "s.sqlite3")
    rec = _record_session(
        ledger, "bh-1", "kiro-cli", [{"type": "metadata", "metering_usage": [{"value": 1.5}]}]
    )
    assert rec.usage == {"tool_calls": 0}  # no unit: not a credit
    rec2 = _record_session(ledger, "bh-2", "kiro-cli", _credits(1.5))
    assert ledger.get_session("bh-2").usage == rec2.usage == {"credits": 1.5, "tool_calls": 0}


# -- PR identity --------------------------------------------------------------------------


def test_pr_key_is_required_and_normalized():
    assert normalize_review_pr(" NKLLON/Beast-Harness#14 ") == PR
    assert normalize_review_pr("nkllon/beast-harness.git#14") == PR
    for bad in (None, "", "14", "nkllon/beast-harness", "a/b#0", "a/b#014", "a/b#1 ; x", "a#1"):
        with pytest.raises(ReviewBudgetError) as exc:
            normalize_review_pr(bad)
        assert exc.value.reason == "missing_pr"


def test_repo_slug_reads_every_url_form():
    for url in (
        "https://github.com/nkllon/beast-harness",
        "https://github.com/NKLLON/beast-harness.git",
        "https://user:secret@github.com/nkllon/beast-harness.git/",
        "ssh://git@github.com/nkllon/beast-harness.git",
        "git@github.com:nkllon/beast-harness.git",
        "file:///tmp/x/nkllon/beast-harness.git",
    ):
        assert repo_slug(url) == "nkllon/beast-harness", url
    with pytest.raises(ReviewBudgetError):
        repo_slug("https://github.com/only-one")


def test_review_pr_must_name_the_reviewed_repo(tmp_path: Path):
    """Finding 4: a different owner/repo string can't buy fresh rounds."""
    assert review_key("nkllon/beast-harness.git#14", REPO) == PR
    with pytest.raises(ReviewBudgetError) as exc:
        review_key("nkllon/other#14", REPO)
    assert exc.value.reason == "pr_mismatch"

    _, gate = _gate(tmp_path, max_rounds=1, daily_budgets=CREDIT_ONLY)
    _reserve(gate, "s1", SHA_A)
    for alias in ("NKLLON/Beast-Harness#14", "nkllon/beast-harness.git#14"):
        with pytest.raises(ReviewBudgetError) as exc:
            _reserve(gate, f"s-{alias}", SHA_B, base=SHA_A, review_pr=alias)
        assert exc.value.reason == "round_cap"
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s9", SHA_B, review_pr="nkllon/beast-harness-fork#14")
    assert exc.value.reason == "pr_mismatch"
    assert 'beast_harness_review_refusals_total{reason="pr_mismatch"} 1' in (
        METRICS.render_prometheus_text()
    )


# -- round cap ----------------------------------------------------------------------------


def test_round_cap_delta_rule_and_head_session_cap(tmp_path: Path):
    _, gate = _gate(tmp_path, max_rounds=2, max_sessions_per_head=3, daily_budgets={})

    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s0", SHA_A, review_pr=None)
    assert exc.value.reason == "missing_pr"

    # Round 1: two families on the ready head, plus one retry.
    assert _reserve(gate, "s1", SHA_A).round_number == 1
    assert _reserve(gate, "s2", SHA_A, endpoint_id="codex-app-server").round_number == 1
    assert _reserve(gate, "s3", SHA_A).round_number == 1
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s4", SHA_A)
    assert exc.value.reason == "head_session_cap"

    # Round 2 must be a delta from the round-1 head.
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s5", SHA_B, base=SHA_C)
    assert exc.value.reason == "not_delta"
    assert SHA_A in str(exc.value)
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s5", SHA_B, base=None)
    assert exc.value.reason == "not_delta"
    assert _reserve(gate, "s5", SHA_B, base=SHA_A).round_number == 2
    assert _reserve(gate, "s6", SHA_B, base=SHA_A).round_number == 2

    # No third round, whatever the base.
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s7", SHA_C, base=SHA_B)
    assert exc.value.reason == "round_cap"
    assert "coordinator" in str(exc.value)

    # Other PRs of the same repo are counted apart.
    assert _reserve(gate, "s8", SHA_C, review_pr="nkllon/beast-harness#15").round_number == 1

    metrics = METRICS.render_prometheus_text()
    assert 'beast_harness_review_refusals_total{reason="missing_pr"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="head_session_cap"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="not_delta"} 2' in metrics
    assert 'beast_harness_review_refusals_total{reason="round_cap"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="daily_budget"} 0' in metrics
    # Finding 9: sessions admitted and rounds opened are separate series.
    assert 'beast_harness_review_sessions_admitted_total{round="1"} 4' in metrics
    assert 'beast_harness_review_sessions_admitted_total{round="2"} 2' in metrics
    assert 'beast_harness_review_rounds_opened_total{round="1"} 2' in metrics
    assert 'beast_harness_review_rounds_opened_total{round="2"} 1' in metrics


def test_every_session_of_a_later_round_must_be_a_delta(tmp_path: Path):
    """A second reviewer cannot join round 2 with a full or unrelated diff."""
    _, gate = _gate(tmp_path, max_rounds=2, max_sessions_per_head=3, daily_budgets={})
    _reserve(gate, "s1", SHA_A, base=SHA_C)
    # Round 1 has no previous head, so its sessions are free to differ.
    assert _reserve(gate, "s2", SHA_A).round_number == 1
    assert _reserve(gate, "s3", SHA_B, base=SHA_A).round_number == 2

    for base in (None, SHA_C, SHA_B):
        with pytest.raises(ReviewBudgetError) as exc:
            _reserve(gate, "s4", SHA_B, base=base, endpoint_id="codex-app-server")
        assert exc.value.reason == "not_delta"
        assert SHA_A in str(exc.value)

    # A refusal uses no slot, and the rule outlives round 1's reservations.
    gate.release("s1")
    gate.release("s2")
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s4", SHA_B, base=SHA_C)
    assert exc.value.reason == "not_delta"
    assert _reserve(gate, "s4", SHA_B, base=SHA_A).round_number == 2
    assert _reserve(gate, "s5", SHA_B, base=SHA_A).round_number == 2
    assert 'beast_harness_review_refusals_total{reason="not_delta"} 4' in (
        METRICS.render_prometheus_text()
    )


@pytest.mark.parametrize("base", [None, SHA_A, SHA_B, SHA_C])
def test_later_round_without_a_recorded_base_is_refused(tmp_path: Path, base: str | None):
    """A legacy joiner with no base cannot switch the delta rule off once the opener is gone."""
    ledger, gate = _gate(tmp_path, max_rounds=2, max_sessions_per_head=3, daily_budgets={})
    _reserve(gate, "s1", SHA_A)
    _reserve(gate, "s2", SHA_B, base=SHA_A)
    _reserve(gate, "legacy", SHA_B, base=SHA_A)
    # Before every session was checked, a round-2 joiner could be recorded without a base.
    with contextlib.closing(sqlite3.connect(str(ledger.db_path))) as conn, conn:
        conn.execute("UPDATE review_rounds SET base_sha = NULL WHERE session_id = 'legacy'")
    gate.release("s2")

    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s3", SHA_B, base=base)
    assert exc.value.reason == "not_delta"
    assert "no recorded base" in str(exc.value)
    assert gate.admitted_pr("s3") is None


def test_release_returns_the_round_slot(tmp_path: Path):
    _, gate = _gate(tmp_path, max_rounds=1, max_sessions_per_head=1)
    _reserve(gate, "s1", SHA_A)
    gate.release("s1")
    assert _reserve(gate, "s2", SHA_B).round_number == 1


def test_pr_summary_sums_spend_per_round(tmp_path: Path):
    ledger, gate = _gate(tmp_path)
    _reserve(gate, "bh-1", SHA_A)
    _record_session(ledger, "bh-1", "kiro-cli", [*_credits(2), {"type": "tool_call"}])
    _reserve(gate, "bh-2", SHA_B, base=SHA_A)
    _record_session(ledger, "bh-2", "kiro-cli", _credits(2))

    summary = gate.pr_summary("nkllon/Beast-Harness#14")
    assert summary["review_pr"] == PR
    assert summary["rounds_used"] == 2
    assert [r["head_sha"] for r in summary["rounds"]] == [SHA_A, SHA_B]
    assert summary["rounds"][1]["base_sha"] == SHA_A
    assert summary["usage"] == {"credits": 4.0, "tool_calls": 1}


# -- rolling budget -----------------------------------------------------------------------


def test_daily_budget_counts_reserved_and_running_reviews_at_their_estimate(tmp_path: Path):
    """Finding 1: a review still running counts before it reports anything."""
    ledger, gate = _gate(
        tmp_path,
        daily_budgets={"kiro-cli": {"credits": 10}},
        review_estimates={"kiro-cli": {"credits": 3}},
    )
    _reserve(gate, "s1", SHA_A)  # reserved, no ledger row yet
    assert gate.window_usage("kiro-cli") == {"credits": 3.0}
    _record_session(ledger, "s1", "kiro-cli", _credits(1), state=RunState.RUNNING)
    assert gate.window_usage("kiro-cli") == {"credits": 3.0}  # max(actual, estimate)
    ledger.update_from_driver_result(
        "s1",
        DriverRunResult(
            native_agent_id="n", run_id="r", state=RunState.FINISHED, audit_events=_credits(3)
        ),
    )
    assert gate.window_usage("kiro-cli") == {"credits": 4.0}  # 1 + 3 reported, now actual


def test_finished_review_without_usage_counts_its_estimate(tmp_path: Path):
    """Finding 6: unknown usage on a budgeted endpoint is not free."""
    ledger, gate = _gate(
        tmp_path,
        daily_budgets={"kiro-cli": {"credits": 10}},
        review_estimates={"kiro-cli": {"credits": 2}},
    )
    _reserve(gate, "s1", SHA_A)
    _record_session(ledger, "s1", "kiro-cli", [], state=RunState.ERROR)
    assert gate.window_usage("kiro-cli") == {"credits": 2.0}
    # A budgeted unit with no configured estimate reserves 10% of its cap.
    policy = ReviewBudgetPolicy(daily_budgets={"x": {"tokens": 1000}}, review_estimates={})
    assert policy.estimate("x", "tokens") == 100.0


def test_daily_budget_refuses_and_exports_ratio(tmp_path: Path):
    ledger, gate = _gate(
        tmp_path,
        daily_budgets={"kiro-cli": {"credits": 3}},
        review_estimates={"kiro-cli": {"credits": 0.5}},
    )
    _reserve(gate, "s1", SHA_A)
    _record_session(ledger, "s1", "kiro-cli", _credits(2.4))
    assert 'beast_harness_review_budget_used_ratio{endpoint="kiro-cli",unit="credits"} 0.8' in (
        METRICS.render_prometheus_text()
    )
    _reserve(gate, "s2", SHA_A)  # 2.4 + 0.5 <= 3: admitted, now reserved at 0.5
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s3", SHA_A)  # 2.9 + 0.5 > 3
    assert exc.value.reason == "daily_budget"
    assert "3 credits" in str(exc.value)
    # Endpoints without a budget are only round-capped.
    _reserve(gate, "s4", SHA_B, base=SHA_A, endpoint_id="claude-sdk")


def test_daily_budget_admission_is_atomic_under_concurrency(tmp_path: Path):
    """Finding 1: concurrent reviews cannot all pass the check before any reserves."""
    _, gate = _gate(
        tmp_path,
        daily_budgets={"kiro-cli": {"credits": 10}},
        review_estimates={"kiro-cli": {"credits": 3}},
    )
    barrier = threading.Barrier(8)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        barrier.wait()
        try:
            _reserve(gate, f"s{i}", SHA_A, review_pr=f"nkllon/beast-harness#{i + 1}")
            result = "ok"
        except ReviewBudgetError as exc:
            result = exc.reason
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["daily_budget"] * 5 + ["ok"] * 3  # 3 x 3 <= 10 < 4 x 3


def test_window_drops_old_finished_reviews_but_not_running_or_recent_ones(tmp_path: Path):
    """Finding 7: keyed on review reservations and last update; naive times are UTC."""
    ledger, gate = _gate(
        tmp_path,
        daily_budgets={"codex-app-server": {"tokens": 10_000}},
        review_estimates={"codex-app-server": {"tokens": 50}},
    )
    usage = {
        "type": "token_usage",
        "cumulative": True,
        "input_tokens": 5000,
        "cached_input_tokens": 4500,
        "output_tokens": 400,
    }
    _reserve(gate, "bh-1", SHA_A, endpoint_id="codex-app-server")
    _record_session(ledger, "bh-1", "codex-app-server", [usage])
    # A non-review session on the same endpoint is never counted.
    ledger.create_session(
        session_id="bh-plain",
        endpoint_id="codex-app-server",
        driver_id="codex-app-server",
        repo_ref=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        independent_review=False,
        facets={},
        initial_run=DriverRunResult(
            native_agent_id="n", run_id="r", state=RunState.FINISHED, audit_events=[usage]
        ),
    )
    assert gate.window_usage("codex-app-server") == {"tokens": 900.0}

    later = datetime.now(UTC) + timedelta(hours=25)
    assert gate.window_usage("codex-app-server", now=later) == {}
    naive_later = later.replace(tzinfo=None)
    assert gate.window_usage("codex-app-server", now=naive_later) == {}

    # A review reserved long ago but still running keeps counting.
    _reserve(
        gate,
        "bh-2",
        SHA_B,
        base=SHA_A,
        endpoint_id="codex-app-server",
        now=datetime.now(UTC) - timedelta(hours=30),
    )
    _record_session(ledger, "bh-2", "codex-app-server", [], state=RunState.RUNNING)
    assert gate.window_usage("codex-app-server") == {"tokens": 950.0}


def test_policy_from_env_overrides_and_fails_closed():
    policy = ReviewBudgetPolicy.from_env(
        {
            "BEAST_HARNESS_REVIEW_MAX_ROUNDS": "1",
            "BEAST_HARNESS_REVIEW_MAX_SESSIONS_PER_HEAD": "2",
            "BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"credits": 10}}),
            "BEAST_HARNESS_REVIEW_ESTIMATES": json.dumps({"kiro-cli": {"credits": 1}}),
            "BEAST_HARNESS_REVIEW_MODEL_LABELS": "my-model-1, Other-Model",
        }
    )
    assert policy.max_rounds == 1
    assert policy.max_sessions_per_head == 2
    assert policy.daily_budgets["kiro-cli"] == {"credits": 10}
    assert policy.daily_budgets["codex-app-server"] == {"tokens": 3_000_000}
    assert policy.estimate("kiro-cli", "credits") == 1.0
    assert {"my-model-1", "other-model", "gpt-5.6-luna"} <= policy.model_labels

    defaults = ReviewBudgetPolicy.from_env({})
    assert defaults.max_rounds == 2 and defaults.max_sessions_per_head == 3

    for env in (
        {"BEAST_HARNESS_REVIEW_MAX_ROUNDS": "two"},
        {"BEAST_HARNESS_REVIEW_MAX_ROUNDS": "0"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": "{"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": "[]"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"dollars": 1}})},
        {"BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"credits": -1}})},
        {"BEAST_HARNESS_REVIEW_BUDGETS": '{"kiro-cli": {"credits": Infinity}}'},
        {"BEAST_HARNESS_REVIEW_ESTIMATES": '{"kiro-cli": {"credits": NaN}}'},
        {"BEAST_HARNESS_REVIEW_MODEL_LABELS": "bad label"},
    ):
        with pytest.raises(ValueError):
            ReviewBudgetPolicy.from_env(env)


def test_model_label_is_bounded(tmp_path: Path):
    """Finding 8: request facets never become arbitrary label values."""
    _, gate = _gate(tmp_path)
    assert gate.model_label(None) == "default"
    assert gate.model_label("GPT-5.6-Luna") == "gpt-5.6-luna"
    assert gate.model_label("nkllon/beast-harness#14") == "other"
    assert gate.model_label("sk-live-0123456789") == "other"


# -- through the substrate ----------------------------------------------------------------


def _git(work: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(work), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _published_repo(tmp_path: Path, commits: int) -> tuple[str, list[str], str]:
    bare = tmp_path / "nkllon" / "beast-harness.git"
    bare.parent.mkdir(parents=True, exist_ok=True)
    work = tmp_path / "work"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", str(work)], check=True, capture_output=True)
    _git(work, "config", "user.email", "t@e.com")
    _git(work, "config", "user.name", "Tester")
    shas = []
    for i in range(commits):
        (work / "README.md").write_text(f"v{i}\n")
        _git(work, "add", ".")
        _git(work, "commit", "-m", f"c{i}")
        shas.append(_git(work, "rev-parse", "HEAD"))
    _git(work, "remote", "add", "origin", str(bare))
    _git(work, "push", "origin", "HEAD:refs/heads/main")
    repo_url = bare.as_uri()
    assert repo_slug(repo_url) == "nkllon/beast-harness"
    return repo_url, shas, PR


class _MeteredDriver:
    """Finishes at once with one tool call and 1 Kiro credit."""

    driver_id = "metered"

    def __init__(self, *, fail: bool = False) -> None:
        self.started: list[str] = []
        self.fail = fail

    def is_available(self) -> bool:
        return True

    def announce_capabilities_ttl(self) -> list[str]:
        return [
            f"""\
@prefix bh: <{BH_NS}> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:beast:endpoint:metered> a bh:AgentEndpoint ;
    rdfs:label "Metered" ;
    bh:endpointId "metered" ;
    bh:driverId "metered" ;
    bh:costTier "low" ;
    bh:latencyClass "interactive" ;
    bh:trustTier bh:RuntimeSelfAnnounced ;
    bh:defaultPosture bh:ObserveOnly ;
    bh:supportsPosture bh:ObserveOnly ;
    bh:hasCapability bh:LocalDetachedWorktree ;
    bh:hasCapability bh:RepoFreePrompt .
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
        if self.fail:
            raise HarnessError("driver failed after the provider call")
        self.started.append(repo_ref.commit_sha if repo_ref else "repo-free")
        return DriverRunResult(
            native_agent_id="n",
            run_id=f"r-{len(self.started)}",
            state=RunState.FINISHED,
            answer="APPROVE",
            audit_events=[{"type": "tool_call", "tool_call_id": "t"}, *_credits(1)],
        )

    async def send_followup(self, **_: Any) -> DriverRunResult:
        raise NotImplementedError

    async def poll_run(self, **_: Any) -> DriverRunResult:
        raise NotImplementedError

    async def wait_run(self, **_: Any) -> DriverRunResult:
        raise NotImplementedError

    async def cancel_run(self, **_: Any) -> DriverRunResult:
        raise NotImplementedError


def _substrate(tmp_path: Path, driver: Any, **policy: Any) -> HarnessSubstrate:
    ledger = SessionLedger(tmp_path / "sessions.sqlite3")
    return HarnessSubstrate(
        ledger=ledger,
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[driver],
        review_budget=ReviewBudgetGate(ledger, ReviewBudgetPolicy(**policy)),
    )


@pytest.mark.asyncio
async def test_substrate_enforces_caps_before_the_driver_runs(tmp_path: Path):
    repo_url, (c0, c1, c2), pr = _published_repo(tmp_path, 3)
    driver = _MeteredDriver()
    substrate = _substrate(
        tmp_path,
        driver,
        daily_budgets={"metered": {"credits": 10}},
        review_estimates={"metered": {"credits": 1}},
    )

    async def review(ref: str, base: str | None = None, review_pr: str | None = pr, **kw: Any):
        return await substrate.review(
            prompt="review",
            repo_url=repo_url,
            ref=ref,
            base_ref=base,
            target_endpoint_id="metered",
            review_pr=review_pr,
            **kw,
        )

    with pytest.raises(ReviewBudgetError, match="review_pr"):
        await review(c1, c0, review_pr=None)
    with pytest.raises(ReviewBudgetError) as exc:
        await review(c1, c0, review_pr="nkllon/other#14")
    assert exc.value.reason == "pr_mismatch"
    assert driver.started == []

    first = await review(c1, c0)
    assert first.status == RunState.FINISHED
    assert first.usage == {"credits": 1.0, "tool_calls": 1}

    with pytest.raises(ReviewBudgetError) as exc:
        await review(c2, c0)  # not a delta from the round-1 head
    assert exc.value.reason == "not_delta"

    second = await review(c2, c1)
    assert second.status == RunState.FINISHED

    with pytest.raises(ReviewBudgetError) as exc:
        await review(c0)
    assert exc.value.reason == "round_cap"
    assert driver.started == [c1, c2]
    sessions_dir = tmp_path / "wt" / "sessions"
    assert not sessions_dir.exists() or list(sessions_dir.iterdir()) == []

    metrics = METRICS.render_prometheus_text()
    assert 'beast_harness_review_credits_total{endpoint="metered",model="default"} 2.0' in metrics
    assert 'beast_harness_review_budget_used_ratio{endpoint="metered",unit="credits"} 0.2' in (
        metrics
    )
    assert substrate.review_budget.pr_summary(pr)["usage"] == {"credits": 2.0, "tool_calls": 2}


@pytest.mark.asyncio
async def test_substrate_without_explicit_gate_still_fails_closed(tmp_path: Path):
    """Finding 3: a substrate built without a gate gets the default policy, not none."""
    repo_url, (c0, c1), _ = _published_repo(tmp_path, 2)
    driver = _MeteredDriver()
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[driver],
    )
    with pytest.raises(ReviewBudgetError) as exc:
        await substrate.review(prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered")
    assert exc.value.reason == "missing_pr"
    assert driver.started == []


@pytest.mark.asyncio
async def test_repo_free_independent_review_is_refused(tmp_path: Path):
    """Finding 3: no repo means no head to count rounds on, so no review."""
    driver = _MeteredDriver()
    substrate = _substrate(tmp_path, driver)
    with pytest.raises(ReviewBudgetError) as exc:
        await substrate.start(
            prompt="r",
            target_endpoint_id="metered",
            independent_review=True,
            review_pr=PR,
        )
    assert exc.value.reason == "no_repo"
    assert driver.started == []
    # A repo-free run that is not an independent review is unaffected.
    plain = await substrate.start(prompt="r", target_endpoint_id="metered")
    assert plain.status == RunState.FINISHED


@pytest.mark.asyncio
async def test_failure_before_dispatch_releases_the_slot(tmp_path: Path, monkeypatch):
    repo_url, (c0, c1), pr = _published_repo(tmp_path, 2)
    driver = _MeteredDriver()
    substrate = _substrate(tmp_path, driver, max_rounds=1, max_sessions_per_head=1)

    def broken_worktree(*_: Any, **__: Any) -> VerifiedRepoRef:
        raise HarnessError("worktree failed")

    with monkeypatch.context() as m:
        m.setattr(substrate._ref_verifier, "materialize_worktree", broken_worktree)
        with pytest.raises(HarnessError, match="worktree failed"):
            await substrate.review(
                prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=pr
            )
    assert substrate.review_budget.pr_summary(pr)["rounds_used"] == 0
    done = await substrate.review(
        prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=pr
    )
    assert done.status == RunState.FINISHED


@pytest.mark.asyncio
async def test_failure_after_dispatch_keeps_the_slot_and_records_an_error(tmp_path: Path):
    """Finding 2: the provider may have billed a run the driver then failed on."""
    repo_url, (c0, c1), pr = _published_repo(tmp_path, 2)
    failing = _MeteredDriver(fail=True)
    substrate = _substrate(
        tmp_path,
        failing,
        max_rounds=1,
        max_sessions_per_head=1,
        daily_budgets={"metered": {"credits": 10}},
        review_estimates={"metered": {"credits": 4}},
    )
    with pytest.raises(HarnessError, match="after the provider call"):
        await substrate.review(
            prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=pr
        )
    summary = substrate.review_budget.pr_summary(pr)
    assert summary["rounds_used"] == 1
    session = summary["rounds"][0]["sessions"][0]
    assert session["status"] == "error"
    assert substrate.review_budget.window_usage("metered") == {"credits": 4.0}
    assert 'beast_harness_review_usage_missing_total{endpoint="metered"} 1' in (
        METRICS.render_prometheus_text()
    )

    failing.fail = False
    with pytest.raises(ReviewBudgetError) as exc:
        await substrate.review(
            prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=pr
        )
    assert exc.value.reason == "head_session_cap"


@pytest.mark.asyncio
async def test_codex_token_usage_reaches_session_usage_and_metrics(tmp_path: Path):
    repo_url, (c0, c1), pr = _published_repo(tmp_path, 2)
    script = tmp_path / "fake_codex.py"
    script.write_text(
        """\
import contextlib
import json
import sys

def out(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

def usage(inp, cached, outp, reason):
    return {"method": "thread/tokenUsage/updated", "params": {"threadId": "t", "tokenUsage": {
        "total": {"inputTokens": inp, "cachedInputTokens": cached, "outputTokens": outp,
                  "reasoningOutputTokens": reason}}}}

for raw in sys.stdin:
    msg = json.loads(raw)
    method, req_id = msg.get("method"), msg.get("id")
    if method == "initialize":
        out({"id": req_id, "result": {}})
    elif method == "thread/start":
        out({"id": req_id, "result": {"thread": {"id": "t"}}})
    elif method == "turn/start":
        out({"id": req_id, "result": {"turn": {"id": "u", "status": "inProgress"}}})
        out(usage(100, 10, 5, 1))
        out({"method": "item/completed", "params": {"threadId": "t", "item": {
            "type": "commandExecution", "id": "c1", "status": "completed"}}})
        out(usage(300, 200, 40, 20))
        out({"method": "item/completed", "params": {"threadId": "t", "item": {
            "type": "agentMessage", "id": "m", "text": "APPROVE"}}})
        out({"method": "turn/completed", "params": {"threadId": "t", "turn": {
            "id": "u", "status": "completed"}}})
"""
    )
    driver = CodexAppServerDriver(
        secrets=EnvSecretProvider({"OPENAI_API_KEY": "sk-test"}),
        state_root=tmp_path / "codex",
        app_server_cmd=[sys.executable, "-u", str(script)],
    )
    substrate = _substrate(tmp_path, driver)
    done = await substrate.review(
        prompt="r",
        repo_url=repo_url,
        ref=c1,
        base_ref=c0,
        target_endpoint_id="codex-app-server",
        review_pr=pr,
        facets={"background": False, "model": "gpt-5.6-luna"},
    )
    assert done.status == RunState.FINISHED, done.error_detail
    # Cumulative snapshots: only the latest counts, never the sum of snapshots.
    assert done.usage == {
        "input_tokens": 300,
        "cached_input_tokens": 200,
        "output_tokens": 40,
        "reasoning_tokens": 20,
        "tool_calls": 1,
    }
    assert substrate.review_budget.window_usage("codex-app-server") == {"tokens": 140.0}
    metrics = METRICS.render_prometheus_text()
    for kind, value in (("input", 300), ("cached_input", 200), ("output", 40), ("reasoning", 20)):
        assert (
            "beast_harness_review_tokens_total"
            f'{{endpoint="codex-app-server",model="gpt-5.6-luna",kind="{kind}"}} {value}'
        ) in metrics


# -- round 2 findings ---------------------------------------------------------------------


def test_orphan_reservation_ages_out_and_is_reaped(tmp_path: Path):
    """Round 2 High: a reservation that never got a session can't leak forever."""
    _, gate = _gate(
        tmp_path,
        max_sessions_per_head=1,
        daily_budgets={"kiro-cli": {"credits": 10}},
        review_estimates={"kiro-cli": {"credits": 3}},
    )
    now = datetime.now(UTC)
    # Within its lease an orphan still counts and holds its head slot.
    _reserve(gate, "fresh", SHA_A, now=now - timedelta(minutes=5))
    assert gate.window_usage("kiro-cli") == {"credits": 3.0}
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "again", SHA_A)
    assert exc.value.reason == "head_session_cap"

    # Past its lease it stops counting, and the next reserve reaps it and takes the slot.
    later = now + timedelta(minutes=6)
    assert gate.window_usage("kiro-cli", now=later) == {}
    assert _reserve(gate, "again", SHA_A, now=later).round_number == 1
    assert [s["session_id"] for s in gate.pr_summary(PR)["rounds"][0]["sessions"]] == ["again"]
    metrics = METRICS.render_prometheus_text()
    assert "beast_harness_review_reservations_expired_total 1" in metrics


def test_dispatched_orphan_keeps_counting_for_the_window(tmp_path: Path):
    """A crash after dispatch may have been billed: it stays charged for 24h, not forever."""
    _, gate = _gate(
        tmp_path,
        daily_budgets={"kiro-cli": {"credits": 10}},
        review_estimates={"kiro-cli": {"credits": 3}},
    )
    start = datetime.now(UTC) - timedelta(hours=1)
    _reserve(gate, "crashed", SHA_A, now=start)
    gate.mark_dispatched("crashed", now=start)
    assert gate.window_usage("kiro-cli") == {"credits": 3.0}
    _reserve(gate, "next", SHA_A)  # reaping leaves dispatched rows alone
    assert len(gate.pr_summary(PR)["rounds"][0]["sessions"]) == 2
    assert gate.window_usage("kiro-cli", now=start + timedelta(hours=25)) == {}


def test_mark_dispatched_fails_closed_once_the_lease_is_lost(tmp_path: Path):
    _, gate = _gate(tmp_path, daily_budgets={})
    old = datetime.now(UTC) - timedelta(minutes=20)
    _reserve(gate, "slow", SHA_A, now=old)
    _reserve(gate, "other", SHA_A)  # reaps "slow"
    with pytest.raises(ReviewBudgetError) as exc:
        gate.mark_dispatched("slow")
    assert exc.value.reason == "lease_expired"


@pytest.mark.asyncio
async def test_cancellation_mid_reserve_leaves_no_reservation(tmp_path: Path, monkeypatch):
    """Round 2 High: the worker thread commits after the request was cancelled."""
    import asyncio

    repo_url, (c0, c1), pr = _published_repo(tmp_path, 2)
    driver = _MeteredDriver()
    substrate = _substrate(tmp_path, driver)
    gate = substrate.review_budget
    real_reserve = gate.reserve
    committed = threading.Event()
    proceed = threading.Event()

    def slow_reserve(**kwargs: Any):
        reservation = real_reserve(**kwargs)  # commits the row
        committed.set()
        proceed.wait(5)
        return reservation

    monkeypatch.setattr(gate, "reserve", slow_reserve)
    task = asyncio.create_task(
        substrate.review(
            prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=pr
        )
    )
    assert await asyncio.to_thread(committed.wait, 5)
    assert gate.pr_summary(pr)["rounds_used"] == 1  # committed while the caller waits
    task.cancel()
    proceed.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert gate.pr_summary(pr)["rounds_used"] == 0
    assert gate.window_usage("metered") == {}
    assert driver.started == []


@pytest.mark.asyncio
async def test_blank_repo_url_is_a_repo_free_review(tmp_path: Path):
    substrate = _substrate(tmp_path, _MeteredDriver())
    for blank in ("", "   "):
        with pytest.raises(ReviewBudgetError) as exc:
            await substrate.review(
                prompt="r", repo_url=blank, target_endpoint_id="metered", review_pr=PR
            )
        assert exc.value.reason == "no_repo"
        with pytest.raises(ReviewBudgetError) as exc:
            await substrate.start(
                prompt="r",
                repo_url=blank,
                target_endpoint_id="metered",
                independent_review=True,
                review_pr=PR,
            )
        assert exc.value.reason == "no_repo"


def test_model_label_falsey_non_strings_are_other(tmp_path: Path):
    _, gate = _gate(tmp_path)
    for unset in (None, "", "   "):
        assert gate.model_label(unset) == "default"
    for odd in (0, False, [], {}, 5, ["gpt-5.6-luna"]):
        assert gate.model_label(odd) == "other"


def test_huge_integers_are_not_usage():
    huge = 10**400
    assert nonneg_number(huge) is None
    usage = usage_from_audit(
        [
            {"type": "token_usage", "input_tokens": huge, "output_tokens": 3},
            {"type": "metadata", "metering_usage": [{"value": huge, "unit": "credit"}]},
        ]
    )
    assert usage == {"output_tokens": 3, "tool_calls": 0}
