"""Publishing review verdicts as the GitHub App bot (#19). GitHub and the broker are fakes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import beast_harness.verdict as verdict_module
from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.review_budget import ReviewBudgetGate
from beast_harness.secrets import scrub_driver_env
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import METRICS
from beast_harness.types import (
    DriverRunResult,
    ExecutionPosture,
    RunState,
    SessionRecord,
    VerifiedRepoRef,
)
from beast_harness.verdict import (
    MAX_BODY_CHARS,
    GitHubAppPoster,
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
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
).decode()
BROKER_KEY = "k" * 40
APP_TOKEN = "installation-token-for-tests"


@pytest.fixture(autouse=True)
def _reset_metrics():
    METRICS.reset()
    yield
    METRICS.reset()
    METRICS.unregister_collector("review_budget")


class World:
    """A ledger with two good reviews, a fake op broker and a fake GitHub."""

    def __init__(self, tmp_path: Path) -> None:
        self.ledger = SessionLedger(tmp_path / "sessions.sqlite3")
        self.gate = ReviewBudgetGate(self.ledger)
        self.key_file = tmp_path / "broker.key"
        self.key_file.write_text(BROKER_KEY)
        self.env = {
            "BEAST_HARNESS_GITHUB_APP_ID": "4290598",
            "BEAST_HARNESS_GITHUB_APP_SLUG": "energration-eudorus-automation",
            "BEAST_HARNESS_GITHUB_APP_KEY_REF": "op://vault/[AKV] app key/password",
            "EUDORUS_OP_BROKER_URL": "https://broker.example.ts.net",
            "EUDORUS_OP_BROKER_KEY_FILE": str(self.key_file),
            "EUDORUS_OP_BROKER_KEY_ID": "beast-harness-v1",
            "EUDORUS_OP_BROKER_RUNTIME": "beast-harness-mcp",
            "EUDORUS_OP_BROKER_SUBJECT": "beast-harness",
        }
        self.broker_calls: list[httpx.Request] = []
        self.github_calls: list[httpx.Request] = []
        self.broker_answer: Any = lambda: httpx.Response(200, json={"value": PEM})
        self.slug = "energration-eudorus-automation"
        self.installation: Any = lambda: httpx.Response(
            200, json={"id": 7, "permissions": {"pull_requests": "write", "metadata": "read"}}
        )
        self.pull: dict[str, Any] = {
            "number": 18,
            "state": "open",
            "user": {"login": "louspringer"},
            "head": {"sha": HEAD},
            "base": {"repo": {"full_name": "nkllon/beast-harness"}},
        }
        self.reviews: list[dict[str, Any]] = []
        self.store_reviews = True
        self.on_post: Any = None
        self.review_overrides: dict[str, Any] = {}
        self.now = datetime.now(UTC)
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

    def _broker(self, request: httpx.Request) -> httpx.Response:
        self.broker_calls.append(request)
        return self.broker_answer()

    def _github(self, request: httpx.Request) -> httpx.Response:
        self.github_calls.append(request)
        path, method = request.url.path, request.method
        assert request.url.host == "api.github.com"
        if path == "/app":
            return httpx.Response(200, json={"slug": self.slug})
        if path == "/repos/nkllon/beast-harness/installation":
            return self.installation()
        if path == "/app/installations/7/access_tokens":
            return httpx.Response(201, json={"token": APP_TOKEN})
        assert request.headers["authorization"] == f"Bearer {APP_TOKEN}"
        if path == "/repos/nkllon/beast-harness/pulls/18":
            return httpx.Response(200, json=self.pull)
        assert path == "/repos/nkllon/beast-harness/pulls/18/reviews"
        if method == "GET":
            page = int(request.url.params["page"])
            return httpx.Response(200, json=self.reviews[(page - 1) * 100 : page * 100])
        sent = json.loads(request.content)
        review = {
            "id": 1000 + len(self.reviews),
            "html_url": "https://github.com/nkllon/beast-harness/pull/18#pullrequestreview-1",
            "user": {"login": BOT},
            "commit_id": sent["commit_id"],
            "body": sent["body"],
            "state": {"REQUEST_CHANGES": "CHANGES_REQUESTED", "COMMENT": "COMMENTED"}[
                sent["event"]
            ],
            **self.review_overrides,
        }
        if self.store_reviews:
            self.reviews.append(review)
        if self.on_post is not None:
            return self.on_post(request)
        return httpx.Response(200, json=review)

    def poster(self) -> GitHubAppPoster:
        return GitHubAppPoster.from_env(
            self.env,
            broker_transport=httpx.MockTransport(self._broker),
            github_transport=httpx.MockTransport(self._github),
        )

    def publish(self, **kw: Any) -> dict[str, Any]:
        publisher = VerdictPublisher(self.ledger, self.gate, self.poster(), clock=lambda: self.now)
        args = {
            "review_pr": PR,
            "head_sha": HEAD,
            "verdict": "REQUEST_CHANGES",
            "body": BODY,
            "session_ids": [KIRO, GOOGLE],
            **kw,
        }
        return publisher.publish(**args)

    def refused(self, **kw: Any) -> VerdictPublishError:
        with pytest.raises(VerdictPublishError) as err:
            self.publish(**kw)
        line = f'beast_harness_verdict_refusals_total{{reason="{err.value.reason}"}} '
        assert line in METRICS.render_prometheus_text()
        return err.value

    def posts(self) -> list[dict[str, Any]]:
        return [
            json.loads(r.content)
            for r in self.github_calls
            if r.method == "POST" and r.url.path.endswith("/reviews")
        ]

    def receipts(self) -> list[dict[str, Any]]:
        return VerdictPublisher(self.ledger, self.gate, self.poster()).receipts.for_pr(PR)


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


# -- publishing ---------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["REQUEST_CHANGES", "COMMENT"])
def test_publishes_pinned_to_the_head_and_writes_a_receipt(world: World, verdict: str):
    receipt = world.publish(verdict=verdict)
    (post,) = world.posts()
    assert (post["commit_id"], post["event"]) == (HEAD, verdict)
    assert post["body"].startswith(BODY)
    assert f"`{KIRO}`: openai (`kiro-cli`, model `gpt-5.6-luna`)" in post["body"]
    assert f"`{GOOGLE}`: google (`antigravity-sdk`, model `default`)" in post["body"]
    assert receipt["state"] == "published"
    assert receipt["review_pr"] == PR
    assert receipt["head_sha"] == HEAD
    assert receipt["verdict"] == verdict
    assert receipt["review_id"] == 1000
    assert receipt["bot_login"] == BOT
    assert [s["session_id"] for s in receipt["sessions"]] == [KIRO, GOOGLE]
    assert receipt["body_sha256"] == hashlib.sha256(post["body"].encode()).hexdigest()
    assert world.receipts() == [receipt]
    metric = f'beast_harness_verdicts_published_total{{verdict="{verdict}"}} 1'
    assert metric in METRICS.render_prometheus_text()


def test_pr_name_is_normalized(world: World):
    assert world.publish(review_pr="NKLLON/Beast-Harness.git#18")["review_pr"] == PR


def test_key_comes_from_the_broker_and_the_token_is_least_privilege(world: World):
    world.publish()
    (call,) = world.broker_calls
    assert str(call.url) == "https://broker.example.ts.net/v1/broker/read-secret"
    sent = json.loads(call.content)
    assert sent["reference"] == world.env["BEAST_HARNESS_GITHUB_APP_KEY_REF"]
    assert sent["use_cache"] is False
    version, payload, sig = call.headers["authorization"].removeprefix("Bearer ").split(".")
    assert version == "v1"
    expected = hmac.new(BROKER_KEY.encode(), payload.encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64encode(expected).rstrip(b"=").decode() == sig
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert claims["kid"] == "beast-harness-v1"
    assert claims["exp"] - claims["iat"] == 60

    app_call = world.github_calls[0]
    head, body, jwt_sig = app_call.headers["authorization"].removeprefix("Bearer ").split(".")
    KEY.public_key().verify(
        base64.urlsafe_b64decode(jwt_sig + "=" * (-len(jwt_sig) % 4)),
        f"{head}.{body}".encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    mint = next(r for r in world.github_calls if r.url.path.endswith("/access_tokens"))
    assert json.loads(mint.content) == {
        "repositories": ["beast-harness"],
        "permissions": {"pull_requests": "write"},
    }


def test_key_is_fetched_again_for_every_publish(world: World):
    world.publish()
    world.publish(verdict="COMMENT")
    assert len(world.broker_calls) == 2


def test_key_stored_as_one_escaped_line_works(world: World):
    world.broker_answer = lambda: httpx.Response(200, json={"value": PEM.replace("\n", "\\n")})
    assert world.publish()["state"] == "published"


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
    assert world.refused(**args).reason == reason
    assert not world.broker_calls and not world.github_calls and not world.receipts()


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
    assert world.refused(session_ids=[KIRO, GOOGLE, BAD]).reason == reason
    assert not world.broker_calls and not world.posts()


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
    assert world.refused(session_ids=[GOOGLE, BAD]).reason == "unknown_family"


def test_two_endpoints_on_one_vendor_are_one_family(world: World):
    world.review(BAD, "codex-app-server")
    err = world.refused(session_ids=[KIRO, BAD])
    assert err.reason == "too_few_families"
    assert "openai" in str(err)
    assert not world.broker_calls


# -- refusals on the credential and GitHub ------------------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("BEAST_HARNESS_GITHUB_APP_ID", ""),
        ("BEAST_HARNESS_GITHUB_APP_ID", "abc"),
        ("BEAST_HARNESS_GITHUB_APP_SLUG", ""),
        ("BEAST_HARNESS_GITHUB_APP_KEY_REF", "not-a-reference"),
        ("EUDORUS_OP_BROKER_URL", ""),
        ("EUDORUS_OP_BROKER_URL", "http://broker.example"),
        ("EUDORUS_OP_BROKER_URL", "https://user:pw@broker.example"),
        ("EUDORUS_OP_BROKER_KEY_FILE", ""),
        ("EUDORUS_OP_BROKER_KEY_ID", ""),
        ("EUDORUS_OP_BROKER_RUNTIME", ""),
        ("EUDORUS_OP_BROKER_SUBJECT", ""),
    ],
)
def test_incomplete_settings_disable_publishing(world: World, name: str, value: str):
    world.env[name] = value
    err = world.refused()
    assert err.reason == "not_configured"
    assert name in str(err)
    assert "user:pw" not in str(err) and "not-a-reference" not in str(err)
    assert not world.broker_calls and not world.github_calls


def _broker_down() -> httpx.Response:
    raise httpx.ConnectError("down")


@pytest.mark.parametrize(
    "answer",
    [
        _broker_down,
        lambda: httpx.Response(403, json={"error": "denied SECRETBODY"}),
        lambda: httpx.Response(302, headers={"location": "https://evil.example/"}),
        lambda: httpx.Response(200, json={"value": " "}),
        lambda: httpx.Response(200, text="SECRETBODY"),
        lambda: httpx.Response(200, json={"value": "SECRETBODY"}),
    ],
)
def test_broker_failure_fails_closed_without_fallback(
    world: World, answer: Any, monkeypatch: pytest.MonkeyPatch
):
    def no_fallback(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a fallback credential was tried")

    monkeypatch.setattr("subprocess.run", no_fallback)
    monkeypatch.setenv("GITHUB_TOKEN", "ambient")
    world.broker_answer = answer
    err = world.refused()
    assert err.reason == "credential_unavailable"
    assert "SECRETBODY" not in str(err)
    assert err.__cause__ is None
    assert len(world.broker_calls) == 1 and not world.github_calls and not world.receipts()


@pytest.mark.parametrize("content", [None, "short"])
def test_unusable_broker_signing_key_fails_closed(world: World, content: str | None):
    if content is None:
        world.key_file.unlink()
    else:
        world.key_file.write_text(content)
    assert world.refused().reason == "credential_unavailable"
    assert not world.broker_calls


def test_key_of_another_app_is_refused(world: World):
    world.slug = "some-other-app"
    assert world.refused().reason == "identity_mismatch"


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.Response(404, json={"message": "Not Found"}), "app_not_installed"),
        (
            httpx.Response(
                200,
                json={
                    "id": 7,
                    "suspended_at": "2026-12-01T00:00:00Z",
                    "permissions": {"pull_requests": "write"},
                },
            ),
            "app_not_installed",
        ),
        (
            httpx.Response(
                200, json={"id": 7, "permissions": {"issues": "write", "metadata": "read"}}
            ),
            "app_permission",
        ),
        (
            httpx.Response(200, json={"id": 7, "permissions": {"pull_requests": "read"}}),
            "app_permission",
        ),
        (httpx.Response(500), "github_error"),
    ],
)
def test_installation_problems_are_refused(world: World, answer: httpx.Response, reason: str):
    world.installation = lambda: answer
    assert world.refused().reason == reason
    assert not world.posts() and not world.receipts()


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"state": "closed"}, "pr_not_open"),
        ({"head": {"sha": OTHER}}, "head_moved"),
        ({"user": {"login": BOT}}, "self_authored"),
        ({"base": {"repo": {"full_name": "nkllon/renamed"}}}, "pr_mismatch"),
        ({"number": 99}, "pr_mismatch"),
    ],
)
def test_pull_request_state_is_enforced(world: World, change: dict[str, Any], reason: str):
    world.pull.update(change)
    assert world.refused().reason == reason
    assert not world.posts() and not world.receipts()


# -- receipts, duplicates and unconfirmed posts -------------------------------------------


def test_same_verdict_is_published_once_per_head(world: World):
    url = world.publish()["review_url"]
    err = world.refused()
    assert err.reason == "already_published"
    assert url in str(err)
    assert len(world.posts()) == 1
    assert len(world.broker_calls) == 1  # refused before any credential


def test_github_refusal_leaves_a_failed_receipt_and_frees_the_slot(world: World):
    world.store_reviews = False
    world.on_post = lambda _r: httpx.Response(422, json={"message": "Can not\nrequest changes"})
    err = world.refused()
    assert err.reason == "github_refused"
    assert "Can not request changes" in str(err)
    assert [(r["state"], r["error_reason"]) for r in world.receipts()] == [
        ("failed", "github_refused")
    ]
    world.on_post, world.store_reviews = None, True
    assert world.publish()["state"] == "published"


def _timeout(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("slow", request=request)


@pytest.mark.parametrize("lost", [_timeout, lambda _r: httpx.Response(502)])
def test_lost_answer_is_recovered_without_a_second_post(world: World, lost: Any):
    world.on_post = lost
    first = world.refused()
    assert first.reason == "post_unconfirmed"
    (receipt,) = world.receipts()
    assert receipt["state"] == "unknown"
    assert receipt["receipt_id"] in str(first)

    world.on_post = None
    assert world.refused().reason == "publish_in_progress"

    world.now += timedelta(minutes=3)
    world.pull["head"]["sha"] = OTHER  # the recovered review is still the pinned one
    recovered = world.publish()
    assert recovered["receipt_id"] == receipt["receipt_id"]
    assert (recovered["state"], recovered["review_id"]) == ("published", 1000)
    assert len(world.posts()) == 1


def test_lost_request_is_posted_again_after_checking_github(world: World):
    world.on_post, world.store_reviews = _timeout, False
    world.refused()
    world.on_post, world.store_reviews = None, True
    world.now += timedelta(minutes=3)
    assert world.publish()["state"] == "published"
    assert [(r["state"], r["error_reason"]) for r in world.receipts()] == [
        ("failed", "not_on_github"),
        ("published", None),
    ]


def test_recovery_reads_every_page_and_ignores_copies_by_others(world: World):
    world.on_post = _timeout
    world.refused()
    real = world.reviews.pop()
    copy = {**real, "id": 5, "user": {"login": "someone"}}
    world.reviews = [copy] * 100 + [real]
    world.on_post = None
    world.now += timedelta(minutes=3)
    assert world.publish()["review_id"] == 1000
    assert len(world.posts()) == 1


def test_recovery_never_reposts_when_the_review_list_is_incomplete(
    world: World, monkeypatch: pytest.MonkeyPatch
):
    world.on_post = _timeout
    world.refused()
    world.on_post = None
    world.now += timedelta(minutes=3)
    world.reviews = [{"id": 1, "user": {"login": "x"}, "body": ""}] * 200
    monkeypatch.setattr(verdict_module, "_MAX_REVIEW_PAGES", 2)
    assert world.refused().reason == "github_error"
    assert len(world.posts()) == 1
    assert world.receipts()[0]["state"] == "unknown"


@pytest.mark.parametrize(
    "overrides",
    [
        {"commit_id": OTHER},
        {"user": {"login": "louspringer"}},
        {"state": "APPROVED"},
        {"id": None},
    ],
)
def test_unexpected_review_is_never_receipted_as_published(world: World, overrides: dict[str, Any]):
    world.review_overrides = overrides
    assert world.refused().reason == "post_unconfirmed"
    assert [r["state"] for r in world.receipts()] == ["unknown"]


def test_receipt_is_written_before_the_post(world: World):
    seen: list[str] = []

    def crash(_request: httpx.Request) -> httpx.Response:
        seen.extend(r["state"] for r in world.receipts())
        raise KeyboardInterrupt

    world.on_post = crash
    with pytest.raises(KeyboardInterrupt):
        world.publish()
    assert seen == ["publishing"]
    assert [r["state"] for r in world.receipts()] == ["publishing"]
    assert world.refused().reason == "publish_in_progress"


def test_concurrent_publish_loses_the_slot_and_does_not_post(world: World):
    original = world._github

    def racing(request: httpx.Request) -> httpx.Response:
        # Another caller takes the slot after our duplicate check, before our receipt.
        if request.url.path.endswith("/pulls/18") and not world.receipts():
            world._github = original
            world.publish()
        return original(request)

    world._github = racing
    assert world.refused().reason == "publish_in_progress"
    assert len(world.posts()) == 1


def test_every_failure_reason_is_documented_and_tested():
    source = Path(verdict_module.__file__).read_text()
    reasons = set(re.findall(r'(?:_refuse\(\s*|reason=)"([a-z_]+)"', source))
    reasons -= {"not_on_github"}  # a receipt's error_reason only
    assert len(reasons) == 26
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
    assert scrub_driver_env({**world.env, "PATH": "/bin"}) == {"PATH": "/bin"}
