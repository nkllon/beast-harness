"""Review spend metering and caps (#14)."""

from __future__ import annotations

import json
import subprocess
import sys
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
from beast_harness.usage import billable_tokens, usage_from_audit

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
PR = "nkllon/beast-harness#14"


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
        repo_url="https://github.com/nkllon/beast-harness.git",
        head_sha=head,
        base_sha=base,
        endpoint_id=kw.get("endpoint_id", "kiro-cli"),
    )


def _record_session(
    ledger: SessionLedger, sid: str, endpoint_id: str, audit: list[dict[str, Any]]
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
            native_agent_id="n", run_id="r", state=RunState.FINISHED, audit_events=audit
        ),
    )


# -- measuring ----------------------------------------------------------------------------


def test_usage_from_audit_normalizes_every_driver_shape():
    audit = [
        {"type": "tool_call", "tool_call_id": "t1"},
        {"type": "tool_call_update", "tool_call_id": "t1", "status": "completed"},
        {"type": "metadata", "metering_usage": [{"value": 0.05, "unit": "credit"}]},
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
    # unit missing: not a credit, not counted
    assert rec.usage == {"tool_calls": 0}
    rec2 = _record_session(
        ledger,
        "bh-2",
        "kiro-cli",
        [{"type": "metadata", "metering_usage": [{"value": 1.5, "unit": "credit"}]}],
    )
    assert ledger.get_session("bh-2").usage == rec2.usage == {"credits": 1.5, "tool_calls": 0}


# -- round cap ----------------------------------------------------------------------------


def test_pr_key_is_required_and_normalized():
    assert normalize_review_pr(" NKLLON/Beast-Harness#14 ") == "nkllon/beast-harness#14"
    for bad in (None, "", "14", "nkllon/beast-harness", "a/b#0", "a/b#014", "a/b#1 ; x", "a#1"):
        with pytest.raises(ReviewBudgetError) as exc:
            normalize_review_pr(bad)
        assert exc.value.reason == "missing_pr"


def test_round_cap_delta_rule_and_head_session_cap(tmp_path: Path):
    _, gate = _gate(tmp_path, max_rounds=2, max_sessions_per_head=3)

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
    # A second family on the round-2 head is still round 2.
    assert _reserve(gate, "s6", SHA_B, base=SHA_A).round_number == 2

    # No third round, whatever the base.
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s7", SHA_C, base=SHA_B)
    assert exc.value.reason == "round_cap"
    assert "coordinator" in str(exc.value)

    # Other PRs are counted apart.
    assert _reserve(gate, "s8", SHA_C, review_pr="nkllon/beast-harness#15").round_number == 1

    metrics = METRICS.render_prometheus_text()
    assert 'beast_harness_review_refusals_total{reason="missing_pr"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="head_session_cap"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="not_delta"} 2' in metrics
    assert 'beast_harness_review_refusals_total{reason="round_cap"} 1' in metrics
    assert 'beast_harness_review_refusals_total{reason="daily_budget"} 0' in metrics
    assert 'beast_harness_review_rounds_started_total{round="1"} 4' in metrics
    assert 'beast_harness_review_rounds_started_total{round="2"} 2' in metrics


def test_release_returns_the_round_slot(tmp_path: Path):
    _, gate = _gate(tmp_path, max_rounds=1, max_sessions_per_head=1)
    _reserve(gate, "s1", SHA_A)
    gate.release("s1")
    assert _reserve(gate, "s2", SHA_B).round_number == 1


def test_pr_summary_sums_spend_per_round(tmp_path: Path):
    ledger, gate = _gate(tmp_path)
    credit = [{"type": "metadata", "metering_usage": [{"value": 2, "unit": "credit"}]}]
    _reserve(gate, "bh-1", SHA_A)
    _record_session(ledger, "bh-1", "kiro-cli", [*credit, {"type": "tool_call"}])
    _reserve(gate, "bh-2", SHA_B, base=SHA_A)
    _record_session(ledger, "bh-2", "kiro-cli", credit)

    summary = gate.pr_summary("nkllon/Beast-Harness#14")
    assert summary["review_pr"] == PR
    assert summary["rounds_used"] == 2
    assert [r["head_sha"] for r in summary["rounds"]] == [SHA_A, SHA_B]
    assert summary["rounds"][1]["base_sha"] == SHA_A
    assert summary["usage"] == {"credits": 4.0, "tool_calls": 1}


# -- rolling budget -----------------------------------------------------------------------


def test_daily_budget_refuses_once_spent_and_exports_ratio(tmp_path: Path):
    ledger, gate = _gate(tmp_path, daily_budgets={"kiro-cli": {"credits": 3}})
    _record_session(
        ledger,
        "bh-1",
        "kiro-cli",
        [{"type": "metadata", "metering_usage": [{"value": 2.4, "unit": "credit"}]}],
    )
    assert 'beast_harness_review_budget_used_ratio{endpoint="kiro-cli",unit="credits"} 0.8' in (
        METRICS.render_prometheus_text()
    )
    _reserve(gate, "s1", SHA_A)  # 2.4 < 3: allowed

    _record_session(
        ledger,
        "bh-2",
        "kiro-cli",
        [{"type": "metadata", "metering_usage": [{"value": 0.6, "unit": "credit"}]}],
    )
    with pytest.raises(ReviewBudgetError) as exc:
        _reserve(gate, "s2", SHA_A)
    assert exc.value.reason == "daily_budget"
    assert "3 credits" in str(exc.value)
    # Endpoints without a budget are only round-capped.
    _reserve(gate, "s3", SHA_A, endpoint_id="claude-sdk")


def test_daily_budget_counts_billable_tokens_in_window_only(tmp_path: Path):
    ledger, gate = _gate(tmp_path, daily_budgets={"codex-app-server": {"tokens": 1000}})
    _record_session(
        ledger,
        "bh-1",
        "codex-app-server",
        [
            {
                "type": "token_usage",
                "input_tokens": 5000,
                "cached_input_tokens": 4500,
                "output_tokens": 400,
            }
        ],
    )
    assert gate.window_usage("codex-app-server") == {"tokens": 900.0}
    gate.check_daily_budget("codex-app-server")
    later = datetime.now(UTC) + timedelta(hours=25)
    assert gate.window_usage("codex-app-server", now=later) == {}


def test_policy_from_env_overrides_and_fails_closed():
    policy = ReviewBudgetPolicy.from_env(
        {
            "BEAST_HARNESS_REVIEW_MAX_ROUNDS": "1",
            "BEAST_HARNESS_REVIEW_MAX_SESSIONS_PER_HEAD": "2",
            "BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"credits": 10}}),
        }
    )
    assert policy.max_rounds == 1
    assert policy.max_sessions_per_head == 2
    assert policy.daily_budgets["kiro-cli"] == {"credits": 10}
    assert policy.daily_budgets["codex-app-server"] == {"tokens": 3_000_000}

    defaults = ReviewBudgetPolicy.from_env({})
    assert defaults.max_rounds == 2 and defaults.max_sessions_per_head == 3

    for env in (
        {"BEAST_HARNESS_REVIEW_MAX_ROUNDS": "two"},
        {"BEAST_HARNESS_REVIEW_MAX_ROUNDS": "0"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": "{"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": "[]"},
        {"BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"dollars": 1}})},
        {"BEAST_HARNESS_REVIEW_BUDGETS": json.dumps({"kiro-cli": {"credits": -1}})},
    ):
        with pytest.raises(ValueError):
            ReviewBudgetPolicy.from_env(env)


# -- through the substrate ----------------------------------------------------------------


def _git(work: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(work), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _published_repo(tmp_path: Path, commits: int) -> tuple[str, list[str]]:
    bare = tmp_path / "repo.git"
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
    return bare.as_uri(), shas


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
        assert repo_ref is not None
        if self.fail:
            raise HarnessError("driver could not start")
        self.started.append(repo_ref.commit_sha)
        return DriverRunResult(
            native_agent_id="n",
            run_id=f"r-{len(self.started)}",
            state=RunState.FINISHED,
            answer="APPROVE",
            audit_events=[
                {"type": "tool_call", "tool_call_id": "t"},
                {"type": "metadata", "metering_usage": [{"value": 1, "unit": "credit"}]},
            ],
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
    repo_url, (c0, c1, c2) = _published_repo(tmp_path, 3)
    driver = _MeteredDriver()
    substrate = _substrate(tmp_path, driver, daily_budgets={"metered": {"credits": 10}})

    async def review(ref: str, base: str | None = None, pr: str | None = PR) -> SessionRecord:
        return await substrate.review(
            prompt="review",
            repo_url=repo_url,
            ref=ref,
            base_ref=base,
            target_endpoint_id="metered",
            review_pr=pr,
        )

    with pytest.raises(ReviewBudgetError, match="review_pr"):
        await review(c1, c0, pr=None)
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
    # Refused reviews left no worktree behind.
    sessions_dir = tmp_path / "wt" / "sessions"
    assert not sessions_dir.exists() or list(sessions_dir.iterdir()) == []

    metrics = METRICS.render_prometheus_text()
    assert 'beast_harness_review_credits_total{endpoint="metered",model="default"} 2.0' in metrics
    assert 'beast_harness_review_tool_calls_total{endpoint="metered",model="default"} 2' in metrics
    assert 'beast_harness_review_budget_used_ratio{endpoint="metered",unit="credits"} 0.2' in (
        metrics
    )
    summary = substrate.review_budget.pr_summary(PR)
    assert summary["usage"] == {"credits": 2.0, "tool_calls": 2}


@pytest.mark.asyncio
async def test_substrate_releases_reservation_when_driver_fails_to_start(tmp_path: Path):
    repo_url, (c0, c1) = _published_repo(tmp_path, 2)
    failing = _MeteredDriver(fail=True)
    substrate = _substrate(tmp_path, failing, max_rounds=1, max_sessions_per_head=1)
    with pytest.raises(HarnessError, match="could not start"):
        await substrate.review(
            prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=PR
        )
    assert substrate.review_budget.pr_summary(PR)["rounds_used"] == 0
    failing.fail = False
    done = await substrate.review(
        prompt="r", repo_url=repo_url, ref=c1, target_endpoint_id="metered", review_pr=PR
    )
    assert done.status == RunState.FINISHED


@pytest.mark.asyncio
async def test_codex_token_usage_reaches_session_usage_and_metrics(tmp_path: Path):
    repo_url, (c0, c1) = _published_repo(tmp_path, 2)
    script = tmp_path / "fake_codex.py"
    script.write_text(
        """\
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
        review_pr=PR,
        facets={"background": False},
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
            f'{{endpoint="codex-app-server",model="default",kind="{kind}"}} {value}'
        ) in metrics
