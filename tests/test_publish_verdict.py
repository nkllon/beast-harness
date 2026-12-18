"""Publishing review verdicts as the GitHub App bot (#19). Ring 1 is a fake."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

import beast_harness.ring1 as ring1_module
import beast_harness.verdict as verdict_module
from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.review_budget import ReviewBudgetGate
from beast_harness.ring1 import Ring1ReviewPoster
from beast_harness.secrets import (
    CallbackSecretProvider,
    ChainedSecretProvider,
    EnvSecretProvider,
    scrub_driver_env,
)
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import METRICS
from beast_harness.types import (
    DriverRunResult,
    ExecutionPosture,
    RunState,
    SecretResolutionError,
    SessionRecord,
    VerifiedRepoRef,
)
from beast_harness.verdict import (
    MAX_BODY_CHARS,
    VerdictPublisher,
    VerdictPublishError,
    model_family,
)

HEAD = "a" * 40
OTHER = "b" * 40
PR = "nkllon/beast-harness#18"
REPO = "https://github.com/nkllon/beast-harness.git"
BODY = "## Beast Mode review\n\nOne blocking finding."
KIRO, GOOGLE = "bh-000000000001", "bh-000000000002"
BOT = "energration-eudorus-automation[bot]"
CALLER_KEY = "k" * 40


@pytest.fixture(autouse=True)
def _reset_metrics():
    METRICS.reset()
    yield
    METRICS.reset()
    METRICS.unregister_collector("review_budget")


class World:
    """A ledger with two good reviews, and a fake Ring 1 broker."""

    def __init__(self, tmp_path: Path) -> None:
        self.ledger = SessionLedger(tmp_path / "sessions.sqlite3")
        self.gate = ReviewBudgetGate(self.ledger)
        self.env = {
            "BEAST_HARNESS_GITHUB_BROKER_URL": "https://ring1.example.ts.net:8446",
            "BEAST_HARNESS_GITHUB_BROKER_KEY_ID": "beast-harness-v1",
            "BEAST_HARNESS_GITHUB_BROKER_AUDIENCE": "beast-harness-verdicts",
        }
        self.secrets = ChainedSecretProvider(
            [EnvSecretProvider({"GITHUB_BROKER_SIGNING_KEY": CALLER_KEY})]
        )
        self.calls: list[httpx.Request] = []
        self.answer: Any = None  # replaces the good answer
        self.overrides: dict[str, Any] = {}
        self.review(KIRO, "kiro-cli", model="gpt-5.6-luna")
        self.review(GOOGLE, "antigravity-sdk")

    def review(self, sid: str, driver: str, *, admitted: str | None = PR, **kw: Any) -> None:
        repo = kw.get("repo", REPO)
        head = kw.get("head", HEAD)
        if admitted:
            # Written directly: the admission rules themselves are tested in test_review_budget.
            with self.gate._connect() as conn:
                conn.execute(
                    "INSERT INTO review_rounds (session_id, review_pr, repo_url, head_sha, "
                    "round_number, endpoint_id, created_at) VALUES (?, ?, ?, ?, 1, ?, ?)",
                    (sid, admitted, repo, head, driver, datetime.now(UTC).isoformat()),
                )
        self.ledger.create_session(
            session_id=sid,
            endpoint_id=driver,
            driver_id=driver,
            repo_ref=VerifiedRepoRef(repo_url=repo, requested_ref=head, commit_sha=head),
            posture=kw.get("posture", ExecutionPosture.OBSERVE_ONLY),
            independent_review=kw.get("independent", True),
            facets={"model": kw["model"]} if "model" in kw else {},
            initial_run=DriverRunResult(
                native_agent_id="n",
                run_id="r",
                state=kw.get("state", RunState.FINISHED),
                answer=kw.get("answer", "REQUEST_CHANGES: one finding"),
            ),
        )

    def _ring1(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.answer is not None:
            return self.answer(request)
        sent = json.loads(request.content)
        state = {"REQUEST_CHANGES": "CHANGES_REQUESTED", "COMMENT": "COMMENTED"}[sent["event"]]
        return httpx.Response(
            200,
            json={
                "review_id": 1000,
                "html_url": "https://github.com/nkllon/beast-harness/pull/18#pullrequestreview-1",
                "state": state,
                "commit_id": sent["head_sha"],
                "repository": sent["repository"],
                "pr_number": sent["pr_number"],
                "service_identity_login": BOT,
                "body_sha256": hashlib.sha256(sent["body"].encode()).hexdigest(),
                "policy_package_id": "pkg",
                **self.overrides,
            },
        )

    def poster(self) -> Ring1ReviewPoster:
        return Ring1ReviewPoster.from_env(
            self.env, self.secrets, transport=httpx.MockTransport(self._ring1)
        )

    def publish(self, **kw: Any) -> dict[str, Any]:
        args = {
            "review_pr": PR,
            "head_sha": HEAD,
            "verdict": "REQUEST_CHANGES",
            "body": BODY,
            "session_ids": [KIRO, GOOGLE],
            **kw,
        }
        return VerdictPublisher(self.ledger, self.gate, self.poster()).publish(**args)

    def refused(self, **kw: Any) -> VerdictPublishError:
        with pytest.raises(VerdictPublishError) as err:
            self.publish(**kw)
        line = f'beast_harness_verdict_refusals_total{{reason="{err.value.reason}"}} '
        assert line in METRICS.render_prometheus_text()
        return err.value

    def forbid_credentials(self) -> None:
        def fail(name: str) -> str:
            pytest.fail(f"secret {name} was fetched")

        self.secrets = ChainedSecretProvider([CallbackSecretProvider(fail)])

    def receipts(self) -> list[dict[str, Any]]:
        return VerdictPublisher(self.ledger, self.gate, self.poster()).receipts.for_pr(PR)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


# -- publishing ---------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["REQUEST_CHANGES", "COMMENT"])
def test_publishes_pinned_to_the_head_and_writes_a_receipt(world: World, verdict: str):
    receipt = world.publish(verdict=verdict)
    (call,) = world.calls
    assert str(call.url) == "https://ring1.example.ts.net:8446/v1/github/reviews"
    post = json.loads(call.content)
    body = post.pop("body")
    assert post == {
        "repository": "nkllon/beast-harness",
        "pr_number": 18,
        "head_sha": HEAD,
        "event": verdict,
    }
    assert body.startswith(BODY)
    assert f"`{KIRO}`: openai (`kiro-cli`, model `gpt-5.6-luna`)" in body
    assert f"`{GOOGLE}`: google (`antigravity-sdk`, model `default`)" in body
    assert receipt["state"] == "published"
    assert receipt["review_pr"] == PR
    assert receipt["head_sha"] == HEAD
    assert receipt["verdict"] == verdict
    assert receipt["review_id"] == 1000
    assert receipt["bot_login"] == BOT
    assert [s["session_id"] for s in receipt["sessions"]] == [KIRO, GOOGLE]
    assert receipt["body_sha256"] == hashlib.sha256(body.encode()).hexdigest()
    assert world.receipts() == [receipt]
    metric = f'beast_harness_verdicts_published_total{{verdict="{verdict}"}} 1'
    assert metric in METRICS.render_prometheus_text()


def test_pr_name_is_normalized(world: World):
    assert world.publish(review_pr="NKLLON/Beast-Harness.git#18")["review_pr"] == PR


def _claims(call: httpx.Request) -> dict[str, Any]:
    payload = call.headers["authorization"].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def test_caller_token_and_session_stamp_name_the_receipt(world: World):
    """The stamp must be an exact line carrying the token's session, or Ring 1 refuses."""
    before = int(time.time())
    receipt = world.publish()
    after = int(time.time())
    world.publish(verdict="COMMENT")
    call, second = world.calls
    scheme, _, token = call.headers["authorization"].partition(" ")
    assert scheme == "Bearer"
    version, payload, sig = token.split(".")
    assert version == "v1"
    expected = hmac.new(CALLER_KEY.encode(), payload.encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64encode(expected).rstrip(b"=").decode() == sig
    claims, second_claims = _claims(call), _claims(second)
    assert before <= claims["iat"] <= after
    assert claims["jti"] and second_claims["jti"]
    assert claims["jti"] != second_claims["jti"]
    assert claims["kid"] == "beast-harness-v1"
    assert claims["aud"] == "beast-harness-verdicts"
    assert claims["exp"] - claims["iat"] == 60
    assert claims["session_id"] == receipt["receipt_id"]
    stamp = f"Agent: {BOT} | Session: {receipt['receipt_id']}"
    assert stamp in json.loads(call.content)["body"].splitlines()


# -- refusals on local data: no credential may be fetched ---------------------------------


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        ({"verdict": "APPROVE"}, "verdict_not_allowed"),
        ({"verdict": "approve"}, "verdict_not_allowed"),
        ({"verdict": "request_changes"}, "verdict_not_allowed"),
        ({"verdict": None}, "verdict_not_allowed"),
        ({"verdict": ["COMMENT"]}, "verdict_not_allowed"),
        ({"review_pr": ""}, "missing_pr"),
        ({"review_pr": None}, "missing_pr"),
        ({"review_pr": "nkllon/beast-harness"}, "missing_pr"),
        ({"review_pr": "someone/else#1"}, "owner_not_allowed"),
        ({"head_sha": HEAD[:12]}, "bad_head_sha"),
        ({"head_sha": HEAD.upper()}, "bad_head_sha"),
        ({"head_sha": HEAD + "\n"}, "bad_head_sha"),
        ({"body": ""}, "bad_body"),
        ({"body": "no heading"}, "bad_body"),
        ({"body": BODY + "x" * MAX_BODY_CHARS}, "bad_body"),
        ({"session_ids": []}, "bad_sessions"),
        ({"session_ids": [KIRO]}, "bad_sessions"),
        ({"session_ids": [KIRO, KIRO]}, "bad_sessions"),
        ({"session_ids": [KIRO, "bh-xyz"]}, "bad_sessions"),
        ({"session_ids": f"{KIRO},{GOOGLE}"}, "bad_sessions"),
        ({"session_ids": [KIRO, "bh-ffffffffffff"]}, "unknown_session"),
        ({"review_pr": "nkllon/other#18"}, "pr_mismatch"),
        ({"review_pr": "nkllon/beast-harness#19"}, "pr_mismatch"),
        ({"head_sha": OTHER}, "session_head_mismatch"),
    ],
)
def test_bad_arguments_are_refused(world: World, args: dict[str, Any], reason: str):
    world.forbid_credentials()
    assert world.refused(**args).reason == reason
    assert not world.calls and not world.receipts()


BAD = "bh-00000000bad0"


@pytest.mark.parametrize(
    ("session", "reason"),
    [
        ({"independent": False}, "not_independent"),
        ({"posture": ExecutionPosture.PROPOSE_DIFF}, "not_independent"),
        ({"state": RunState.RUNNING}, "session_not_finished"),
        ({"state": RunState.ERROR}, "session_not_finished"),
        ({"state": RunState.CANCELLED}, "session_not_finished"),
        ({"answer": "  "}, "session_not_finished"),
        ({"answer": None}, "session_not_finished"),
        ({"repo": "https://github.com/nkllon/other"}, "pr_mismatch"),
        ({"repo": "https://evil.example/nkllon/beast-harness"}, "pr_mismatch"),
        ({"repo": "https://github.com.evil.example/nkllon/beast-harness"}, "pr_mismatch"),
        ({"repo": "file:///srv/nkllon/beast-harness"}, "pr_mismatch"),
        ({"repo": "git@evil.example:nkllon/beast-harness.git"}, "pr_mismatch"),
        ({"admitted": None}, "pr_mismatch"),
        ({"admitted": "nkllon/beast-harness#17"}, "pr_mismatch"),
        ({"head": OTHER}, "session_head_mismatch"),
    ],
)
def test_one_bad_session_refuses_the_verdict(world: World, session: dict[str, Any], reason: str):
    """Two good families are present too: a bad extra session is never just ignored."""
    world.review(BAD, "claude-sdk", **session)
    world.forbid_credentials()
    assert world.refused(session_ids=[KIRO, GOOGLE, BAD]).reason == reason
    assert not world.calls and not world.receipts()


@pytest.mark.parametrize("repo", ["git@github.com:nkllon/beast-harness.git", REPO[:-4]])
def test_other_github_url_forms_are_accepted(world: World, repo: str):
    world.review(BAD, "claude-sdk", repo=repo)
    assert world.publish(session_ids=[KIRO, BAD])["state"] == "published"


@pytest.mark.parametrize(
    ("driver", "model", "family"),
    [
        ("antigravity-sdk", None, "google"),
        ("antigravity-sdk", "gemini-3.8-pro", "google"),
        ("antigravity-sdk", "claude-opus-5.5", None),
        ("claude-sdk", None, "anthropic"),
        ("claude-managed", None, "anthropic"),
        ("codex-app-server", "gpt-5.6-sol", "openai"),
        ("kiro-cli", "gpt-5.6-luna", "openai"),
        ("kiro-cli", "claude-sonnet-5.5", "anthropic"),
        ("kiro-cli", "qwen3-coder-next", "qwen"),
        ("kiro-cli", "auto", None),
        ("kiro-cli", None, None),
        ("beast-peer", "gpt-5.6-luna", None),
    ],
)
def test_model_family_is_the_vendor(driver: str, model: str | None, family: str | None):
    now = datetime.now(UTC)
    session = SessionRecord(
        session_id="s",
        endpoint_id=driver,
        driver_id=driver,
        native_agent_id="n",
        latest_run_id="r",
        facets={"model": model} if model else {},
        created_at=now,
        updated_at=now,
    )
    assert model_family(session) == family


def test_unprovable_family_is_refused(world: World):
    world.review(BAD, "kiro-cli", model="auto")
    world.forbid_credentials()
    assert world.refused(session_ids=[GOOGLE, BAD]).reason == "unknown_family"


def test_two_endpoints_on_one_vendor_are_one_family(world: World):
    world.review(BAD, "codex-app-server")
    world.forbid_credentials()
    err = world.refused(session_ids=[KIRO, BAD])
    assert err.reason == "too_few_families"
    assert "openai" in str(err)
    assert not world.calls


# -- refusals on the credential and Ring 1 ------------------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("URL", ""),
        ("URL", "http://ring1.example"),
        ("URL", "https://user:pw@ring1.example"),
        ("URL", "https://ring1.example:notaport"),
        ("URL", "https://ring1.example/a b"),
        ("URL", "https://ring1.exa\tmple"),
        ("URL", "https://ring1.exa\nmple"),
        ("URL", "https://ring1.example/\x7f"),
        ("URL", "https://ring1.example/\x00"),
        ("URL", "https://@ring1.example"),
        ("URL", "https://ring1.example/a@b"),
        ("URL", "https://ring1.ex\u00e4mple"),
        ("URL", "https://ring1.example?x=1"),
        ("URL", "https://ring1.example?"),
        ("URL", "https://ring1.example#"),
        ("URL", "https://ring1.example/base?#"),
        ("KEY_ID", ""),
        ("AUDIENCE", ""),
    ],
)
def test_incomplete_settings_disable_publishing(world: World, name: str, value: str):
    world.env[f"BEAST_HARNESS_GITHUB_BROKER_{name}"] = value
    err = world.refused()
    assert err.reason == "not_configured"
    assert f"BEAST_HARNESS_GITHUB_BROKER_{name}" in str(err)
    assert "user:pw" not in str(err)
    assert not world.calls and not world.receipts()


def _broken_provider(_name: str) -> str:
    raise SecretResolutionError("op failed: SECRET detail")


def _crashing_provider(_name: str) -> str:
    raise RuntimeError("SECRET detail")  # not a HarnessError


@pytest.mark.parametrize(
    "provider",
    [
        EnvSecretProvider({}),
        EnvSecretProvider({"GITHUB_BROKER_SIGNING_KEY": "too-short"}),
        EnvSecretProvider({"GITHUB_TOKEN": "g" * 40}),
        CallbackSecretProvider(_broken_provider),
        CallbackSecretProvider(_crashing_provider),
    ],
)
def test_unusable_caller_key_fails_closed(world: World, provider: Any):
    world.secrets = ChainedSecretProvider([provider])
    err = world.refused()
    assert err.reason == "credential_unavailable"
    assert "too-short" not in str(err) and "SECRET" not in str(err)
    assert not world.calls and not world.receipts()


def _error(status: int, message: str) -> Any:
    return lambda _r: httpx.Response(status, json={"error": message})


def _raises(exc: type[httpx.HTTPError]) -> Any:
    def answer(request: httpx.Request) -> httpx.Response:
        raise exc("network", request=request)

    return answer


# Messages copied from eudorus develop: github_broker/{server,models,backend,github_app_auth}.py
# and github_identity_bootstrap.py.
NOT_POSTED = [
    (_raises(httpx.ConnectError), "ring1_unreachable"),
    (_raises(httpx.ConnectTimeout), "ring1_unreachable"),
    (_error(401, "Unknown or revoked caller key ID."), "ring1_auth"),
    (_error(401, "Caller token expired before write execution."), "ring1_auth"),
    (
        _error(403, "Audience 'x' lacks required scope 'github:non-approving-review'."),
        "ring1_denied",
    ),
    (
        _error(
            403,
            "non-author gate denied review: service identity authored the target pull request.",
        ),
        "self_authored",
    ),
    (
        _error(403, "GitHub App repository installation lookup denied with HTTP 404."),
        "app_not_installed",
    ),
    (_error(403, "GitHub App installation token mint denied with HTTP 422."), "app_permission"),
    (_error(409, f"PR head SHA mismatch: expected {HEAD}, live head is {OTHER}."), "head_moved"),
    (_error(400, "body exceeds maximum permitted length."), "ring1_rejected"),
    (_error(404, "Unknown endpoint."), "ring1_rejected"),
    (
        _error(502, "Failed to resolve policy from ModelOps service (TimeoutError)."),
        "ring1_upstream",
    ),
    (_error(502, "GitHub App identity probe failed with HTTP 500."), "ring1_upstream"),
    (_error(502, "GitHub PR lookup returned HTTP 503."), "ring1_upstream"),
    (_error(502, "GitHub review REST API returned HTTP 422."), "github_refused"),
]


@pytest.mark.parametrize(("answer", "reason"), NOT_POSTED)
def test_certain_refusal_leaves_a_failed_receipt_and_can_be_retried(
    world: World, answer: Any, reason: str
):
    world.answer = answer
    err = world.refused()
    assert err.reason == reason
    assert "Nothing was posted" in str(err)
    assert [(r["state"], r["error_reason"]) for r in world.receipts()] == [("failed", reason)]
    assert len(world.calls) == 1
    world.answer = None
    assert world.publish()["state"] == "published"


def _unexpected(_request: httpx.Request) -> httpx.Response:
    raise RuntimeError("SECRET detail")


def _invalid_url(_request: httpx.Request) -> httpx.Response:
    raise httpx.InvalidURL("SECRET detail")  # not an httpx.HTTPError


UNCONFIRMED = [
    _unexpected,
    _invalid_url,
    _raises(httpx.ReadTimeout),
    _raises(httpx.WriteTimeout),
    _raises(httpx.RemoteProtocolError),
    _error(502, "GitHub review REST API failed (TimeoutError)."),
    _error(502, "GitHub review REST API returned HTTP 502."),
    _error(502, "GitHub review REST API returned non-object payload."),
    _error(502, "a message this code does not know"),
    _error(500, "Internal GitHub broker error (RuntimeError)."),
    _error(418, "unexpected"),
    lambda _r: httpx.Response(502),  # a proxy in front of Ring 1, not Ring 1
    lambda _r: httpx.Response(403, text="denied"),
    lambda _r: httpx.Response(302, headers={"location": "https://evil.example/"}),
    lambda _r: httpx.Response(200, text="not json"),
    lambda _r: httpx.Response(200, json=[]),
]


@pytest.mark.parametrize("answer", UNCONFIRMED)
def test_unconfirmed_post_is_never_sent_twice(world: World, answer: Any):
    world.answer = answer
    err = world.refused()
    assert err.reason == "post_unconfirmed"
    (receipt,) = world.receipts()
    assert receipt["state"] == "unknown"
    assert receipt["receipt_id"] in str(err)
    assert "SECRET" not in str(err)
    assert ("failed unexpectedly" in str(err)) == (answer in (_unexpected, _invalid_url))

    world.answer = None
    again = world.refused()
    assert again.reason == "earlier_unconfirmed"
    assert receipt["receipt_id"] in str(again)
    assert len(world.calls) == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"commit_id": OTHER},
        {"service_identity_login": "louspringer"},
        {"state": "APPROVED"},
        {"state": "REQUEST_CHANGES"},  # Ring 1's fallback when GitHub gave no state
        {"review_id": None},
        {"review_id": True},
        {"repository": "nkllon/other"},
        {"pr_number": 99},
        {"body_sha256": "0" * 64},
    ],
)
def test_unexpected_result_is_never_receipted_as_published(world: World, overrides: dict[str, Any]):
    world.overrides = overrides
    assert world.refused().reason == "post_unconfirmed"
    assert [r["state"] for r in world.receipts()] == ["unknown"]


@pytest.mark.parametrize(
    ("status", "template"),
    [
        (401, "{}"),
        (403, "{}"),
        (403, "non-author {}"),
        (409, "{}"),
        (400, "{}"),
        (502, "GitHub App {}"),
        (502, "GitHub review REST API returned HTTP 422. {}"),
        (502, "{}"),
        (500, "{}"),
        (200, "{}"),
    ],
)
def test_an_echoed_caller_token_is_never_passed_on(world: World, status: int, template: str):
    tokens: list[str] = []

    def echo(request: httpx.Request) -> httpx.Response:
        tokens.append(request.headers["authorization"].removeprefix("Bearer "))
        text = template.format(request.headers["authorization"])
        return httpx.Response(status, json={"error": text, "state": text, "commit_id": text})

    world.answer = echo
    err = world.refused()
    (token,) = tokens
    for part in (token, *token.split(".")[1:]):
        assert part not in str(err)
        assert part not in json.dumps(world.receipts())


def test_review_link_is_kept_only_if_it_is_one(world: World):
    world.overrides = {"html_url": "https://evil.example/?Bearer v1.x.y"}
    receipt = world.publish()
    assert (receipt["state"], receipt["review_url"]) == ("published", "")


# -- receipts and duplicates --------------------------------------------------------------


def test_same_verdict_is_published_once_per_head(world: World):
    url = world.publish()["review_url"]
    assert url
    world.forbid_credentials()
    err = world.refused()
    assert err.reason == "already_published"
    assert url in str(err)
    assert len(world.calls) == 1


def test_the_other_verdict_can_follow_on_the_same_head(world: World):
    world.publish()
    assert world.publish(verdict="COMMENT")["state"] == "published"


def test_receipt_is_written_before_the_post(world: World):
    seen: list[str] = []

    def crash(_request: httpx.Request) -> httpx.Response:
        seen.extend(r["state"] for r in world.receipts())
        raise KeyboardInterrupt

    world.answer = crash
    with pytest.raises(KeyboardInterrupt):
        world.publish()
    assert seen == ["publishing"]
    assert [r["state"] for r in world.receipts()] == ["unknown"]


def test_receipt_left_by_a_killed_server_blocks_a_second_post(world: World):
    """No handler runs when the process dies, so the row stays `publishing`."""
    seen: list[VerdictPublishError] = []

    def during(_request: httpx.Request) -> httpx.Response:
        answer, world.answer = world.answer, None
        seen.append(world.refused())
        world.answer = answer
        return httpx.Response(502)

    world.answer = during
    world.refused()
    assert [e.reason for e in seen] == ["publish_in_progress"]
    assert len(world.calls) == 1


def test_result_that_cannot_be_stored_is_unknown_not_stuck(world: World):
    world.overrides = {"review_id": 2**70}
    assert world.refused().reason == "post_unconfirmed"
    assert [r["state"] for r in world.receipts()] == ["unknown"]


def test_concurrent_publish_loses_the_slot_and_does_not_post(world: World):
    raced: list[dict[str, Any]] = []

    def racing(_name: str) -> str:
        # Another caller publishes after our duplicate check, before our receipt.
        world.secrets = ChainedSecretProvider(
            [EnvSecretProvider({"GITHUB_BROKER_SIGNING_KEY": CALLER_KEY})]
        )
        raced.append(world.publish())
        return CALLER_KEY

    world.secrets = ChainedSecretProvider([CallbackSecretProvider(racing)])
    assert world.refused().reason == "already_published"
    assert len(raced) == 1 and len(world.calls) == 1


def test_every_failure_reason_is_documented_and_tested():
    source = Path(verdict_module.__file__).read_text()
    reasons = set(re.findall(r'_refuse\(\s*"([a-z0-9_]+)"', source))
    reasons |= set(ring1_module.NOT_POSTED_MESSAGES)
    assert len(reasons) == 29
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    tests = Path(__file__).read_text()
    assert [r for r in sorted(reasons) if f"`{r}`" not in readme] == []
    assert [r for r in sorted(reasons) if f'"{r}"' not in tests] == []


# -- server wiring ------------------------------------------------------------------------


def _text(result: Any) -> dict[str, Any]:
    while isinstance(result, tuple | list):
        result = result[0]
    if hasattr(result, "content"):
        result = result.content[0]
    return json.loads(result.text)


async def test_mcp_tools_publish_and_list_receipts(world: World, tmp_path: Path):
    substrate = HarnessSubstrate(
        ledger=world.ledger,
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        review_budget=world.gate,
        verdict_poster=world.poster(),
    )
    mcp = build_mcp_server(substrate)
    args = {
        "review_pr": PR,
        "head_sha": HEAD,
        "verdict": "REQUEST_CHANGES",
        "body": BODY,
        "session_ids": [KIRO, GOOGLE],
    }
    refused = _text(await mcp.call_tool("harness_publish_verdict", {**args, "verdict": "APPROVE"}))
    assert (refused["ok"], refused["error_type"], refused["error_reason"]) == (
        False,
        "VerdictPublishError",
        "verdict_not_allowed",
    )
    published = _text(await mcp.call_tool("harness_publish_verdict", args))
    assert published["ok"] is True
    listed = _text(await mcp.call_tool("harness_verdict_receipts", {"review_pr": PR}))
    assert listed["receipts"] == [published["receipt"]]


async def test_server_without_settings_refuses_to_publish(world: World, tmp_path: Path):
    substrate = HarnessSubstrate(
        ledger=world.ledger,
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        review_budget=world.gate,
    )
    with pytest.raises(VerdictPublishError) as err:
        substrate.verdict_publisher.publish(
            review_pr=PR,
            head_sha=HEAD,
            verdict="COMMENT",
            body=BODY,
            session_ids=[KIRO, GOOGLE],
        )
    assert err.value.reason == "not_configured"


def test_publishing_settings_never_reach_reviewer_processes(world: World):
    assert scrub_driver_env({**world.env, "GITHUB_BROKER_SIGNING_KEY": "k", "PATH": "/bin"}) == {
        "PATH": "/bin"
    }
