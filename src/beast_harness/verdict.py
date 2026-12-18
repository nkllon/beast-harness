"""Publish Beast review verdicts to GitHub as a GitHub App bot (nkllon/beast-harness#19).

The caller supplies a verdict, a body and session ids. Everything that makes the verdict
trustworthy is checked here against the harness's own ledger and GitHub's current state,
and anything that does not hold is refused with a stable reason. Local checks all run
before a credential is fetched.

A receipt row is written before the POST, so a crash or timeout leaves an ``unknown``
receipt rather than silence. The receipt id ends the review body; a retry looks for it on
GitHub before posting again.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from beast_harness.ledger import SessionLedger
from beast_harness.op_broker import OpBrokerClient, OpBrokerConfig, is_op_reference
from beast_harness.review_budget import (
    ReviewBudgetError,
    ReviewBudgetGate,
    normalize_review_pr,
    review_key,
)
from beast_harness.telemetry import METRICS
from beast_harness.types import (
    ExecutionPosture,
    HarnessError,
    RunState,
    SecretResolutionError,
    SessionRecord,
)
from beast_harness.usage import MODEL_LABEL_RE

GITHUB_API = "https://api.github.com"
# Verdict -> the state GitHub gives the resulting review. APPROVE is deliberately absent.
VERDICT_STATES = {"REQUEST_CHANGES": "CHANGES_REQUESTED", "COMMENT": "COMMENTED"}
ALLOWED_OWNERS = frozenset({"energration", "nkllon"})
MIN_FAMILIES = 2
MAX_SESSIONS = 10
MAX_BODY_CHARS = 65_536  # GitHub's limit, applied to the body with its footer
# An attempt this recent may still be in flight, so it is neither retried nor reconciled.
IN_FLIGHT_WINDOW = timedelta(minutes=2)
_MAX_REVIEW_PAGES = 50

_SHA_RE = re.compile(r"[0-9a-f]{40}")
_SESSION_RE = re.compile(r"bh-[0-9a-f]{12}")
_HEADING_RE = re.compile(r"^## Beast Mode review\b", re.MULTILINE)

# Drivers that only ever reach one vendor's models.
_DRIVER_FAMILY = {
    "antigravity-sdk": "google",
    "claude-managed": "anthropic",
    "claude-sdk": "anthropic",
    "codex-app-server": "openai",
}
# Drivers that serve several vendors: only an explicitly requested model proves the family.
_MULTI_VENDOR_DRIVERS = frozenset({"kiro-cli"})
_MODEL_PREFIX_FAMILY = (
    ("claude-", "anthropic"),
    ("gpt-", "openai"),
    ("gemini-", "google"),
    ("grok-", "xai"),
    ("qwen", "qwen"),
)


class VerdictPublishError(HarnessError):
    """A verdict was not published (or not confirmed); ``reason`` is stable."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message, error_reason=reason)
        self.reason = reason


def model_family(session: SessionRecord) -> str | None:
    """The vendor whose model ran the session, or None when the ledger can't prove it."""
    raw = session.facets.get("model")
    model = raw.strip().lower() if isinstance(raw, str) else ""
    named = next((fam for prefix, fam in _MODEL_PREFIX_FAMILY if model.startswith(prefix)), None)
    if session.driver_id in _MULTI_VENDOR_DRIVERS:
        return named
    family = _DRIVER_FAMILY.get(session.driver_id)
    return None if named is not None and named != family else family


def _is_github_url(repo_url: str) -> bool:
    raw = repo_url.strip()
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            return (
                parsed.scheme in {"https", "ssh"}
                and (parsed.hostname or "").lower() == "github.com"
                and parsed.port in {None, 443, 22}
            )
        except ValueError:
            return False
    return bool(re.match(r"(?:[A-Za-z0-9_.-]+@)?github\.com:", raw, re.IGNORECASE))


def _marker(receipt_id: str) -> str:
    return f"<!-- beast-verdict-receipt:{receipt_id} -->"


# -- GitHub ------------------------------------------------------------------------------


class ReviewConnection(Protocol):
    """One repository, authenticated as the bot."""

    bot_login: str

    def get_pull(self, number: int) -> dict[str, Any]: ...

    def list_reviews(self, number: int) -> list[dict[str, Any]]: ...

    def create_review(
        self, number: int, *, head_sha: str, event: str, body: str
    ) -> dict[str, Any]: ...


class ReviewPoster(Protocol):
    """Where verdicts are posted. The one seam to change to post through another service."""

    def require_configured(self) -> None: ...

    def connect(
        self, repo: str, *, receipt_id: str
    ) -> contextlib.AbstractContextManager[ReviewConnection]: ...


class GitHubCallError(Exception):
    """A GitHub call failed. ``status`` is None when no answer was received."""

    def __init__(self, what: str, status: int | None, detail: str = "") -> None:
        outcome = f"HTTP {status}" if status is not None else "no usable answer"
        super().__init__(f"GitHub {what}: {outcome}" + (f" ({detail})" if detail else ""))
        self.status = status


def sign_app_jwt(app_id: str, private_key_pem: str) -> str:
    """RS256 GitHub App JWT, valid for two minutes."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    def b64url(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA key")
    now = int(time.time())
    header = b64url(b'{"alg":"RS256","typ":"JWT"}')
    claims = {"iat": now - 60, "exp": now + 120, "iss": app_id}
    signing_input = f"{header}.{b64url(json.dumps(claims).encode())}"
    signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64url(signature)}"


@dataclass(frozen=True)
class GitHubAppConfig:
    app_id: str
    slug: str
    key_ref: str
    broker: OpBrokerConfig

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> GitHubAppConfig:
        names = ("BEAST_HARNESS_GITHUB_APP_ID", "BEAST_HARNESS_GITHUB_APP_SLUG")
        ref_name = "BEAST_HARNESS_GITHUB_APP_KEY_REF"
        app_id, slug = (env.get(name, "").strip() for name in names)
        key_ref = env.get(ref_name, "").strip()
        if not re.fullmatch(r"[0-9]{1,20}", app_id):
            raise ValueError(f"{names[0]} must be a numeric App id")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug):
            raise ValueError(f"{names[1]} must be the App's slug")
        if not is_op_reference(key_ref):
            raise ValueError(f"{ref_name} must be an op:// reference")
        return cls(app_id, slug, key_ref, OpBrokerConfig.from_env(env))


class _GitHubRepoConnection:
    def __init__(self, client: httpx.Client, repo: str, token: str, bot_login: str) -> None:
        self._client = client
        self._repo = repo
        self._token = token
        self.bot_login = bot_login

    def get_pull(self, number: int) -> dict[str, Any]:
        return _github_json(
            self._client, "GET", f"/repos/{self._repo}/pulls/{number}", self._token, "PR lookup"
        )

    def list_reviews(self, number: int) -> list[dict[str, Any]]:
        reviews: list[dict[str, Any]] = []
        for page in range(1, _MAX_REVIEW_PAGES + 1):
            batch = _github_call(
                self._client,
                "GET",
                f"/repos/{self._repo}/pulls/{number}/reviews?per_page=100&page={page}",
                self._token,
                "review list",
            )
            if not isinstance(batch, list):
                raise GitHubCallError("review list", None)
            reviews.extend(r for r in batch if isinstance(r, dict))
            if len(batch) < 100:
                return reviews
        # An incomplete list must never be read as "the review is not there".
        raise GitHubCallError("review list", None, "too many reviews to search")

    def create_review(self, number: int, *, head_sha: str, event: str, body: str) -> dict[str, Any]:
        return _github_json(
            self._client,
            "POST",
            f"/repos/{self._repo}/pulls/{number}/reviews",
            self._token,
            "review post",
            {"commit_id": head_sha, "event": event, "body": body},
        )


def _github_call(
    client: httpx.Client,
    method: str,
    path: str,
    bearer: str,
    what: str,
    body: dict[str, Any] | None = None,
) -> Any:
    try:
        resp = client.request(
            method, path, json=body, headers={"Authorization": f"Bearer {bearer}"}
        )
    except httpx.HTTPError as exc:
        raise GitHubCallError(what, None, type(exc).__name__) from None
    try:
        data = resp.json()
    except ValueError:
        data = None
    if not 200 <= resp.status_code < 300:
        message = data.get("message") if isinstance(data, dict) else None
        detail = " ".join(message.split())[:200] if isinstance(message, str) else ""
        raise GitHubCallError(what, resp.status_code, detail)
    return data


def _github_json(*args: Any) -> dict[str, Any]:
    data = _github_call(*args)
    if not isinstance(data, dict):
        raise GitHubCallError(args[4], None, "not a JSON object")
    return data


class GitHubAppPoster:
    """Posts as a GitHub App, with the private key read from the op broker per publish."""

    def __init__(
        self,
        config: GitHubAppConfig | None,
        *,
        config_error: str = "",
        broker_transport: httpx.BaseTransport | None = None,
        github_transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
    ) -> None:
        self._config = config
        self._config_error = config_error
        self._broker_transport = broker_transport
        self._github_transport = github_transport
        self._timeout = timeout

    @classmethod
    def from_env(cls, env: Mapping[str, str], **kwargs: Any) -> GitHubAppPoster:
        """Bad settings disable publishing only; the review service still starts."""
        try:
            return cls(GitHubAppConfig.from_env(env), **kwargs)
        except ValueError as exc:
            return cls(None, config_error=str(exc), **kwargs)

    def require_configured(self) -> None:
        if self._config is None:
            raise VerdictPublishError(
                f"Verdict publishing is not configured on this server: {self._config_error}.",
                reason="not_configured",
            )

    def _app_jwt(self, config: GitHubAppConfig, receipt_id: str) -> str:
        broker = OpBrokerClient(config.broker, transport=self._broker_transport)
        try:
            pem = broker.read_secret(
                config.key_ref,
                purpose="beast_harness_publish_verdict",
                session_id=f"beast-harness-{receipt_id}",
            )
        except SecretResolutionError as exc:
            raise VerdictPublishError(
                f"The GitHub App key could not be fetched: {exc} Nothing was posted, and there "
                "is no fallback credential.",
                reason="credential_unavailable",
            ) from None
        if "\n" not in pem:
            pem = pem.replace("\\n", "\n")  # a key stored as one escaped line
        try:
            return sign_app_jwt(config.app_id, pem)
        except Exception as exc:
            # `from None`: a parser error must not carry key material into a traceback.
            raise VerdictPublishError(
                f"The GitHub App key could not sign ({type(exc).__name__}).",
                reason="credential_unavailable",
            ) from None

    @contextlib.contextmanager
    def connect(self, repo: str, *, receipt_id: str):
        self.require_configured()
        config = self._config
        assert config is not None
        app_jwt = self._app_jwt(config, receipt_id)
        bot_login = f"{config.slug}[bot]"
        with httpx.Client(
            base_url=GITHUB_API,
            transport=self._github_transport,
            timeout=self._timeout,
            follow_redirects=False,
            trust_env=False,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "beast-harness",
            },
        ) as client:
            app = _github_json(client, "GET", "/app", app_jwt, "App lookup")
            if app.get("slug") != config.slug:
                raise VerdictPublishError(
                    f"The App key belongs to {app.get('slug')!r}, not {config.slug!r}.",
                    reason="identity_mismatch",
                )
            try:
                install = _github_json(
                    client, "GET", f"/repos/{repo}/installation", app_jwt, "installation lookup"
                )
            except GitHubCallError as exc:
                if exc.status != 404:
                    raise
                install = {}
            install_id = install.get("id")
            if type(install_id) is not int or install.get("suspended_at"):
                raise VerdictPublishError(
                    f"{bot_login} is not installed (or is suspended) on {repo}. An "
                    "organization owner has to install it.",
                    reason="app_not_installed",
                )
            permissions = install.get("permissions")
            if not isinstance(permissions, dict) or permissions.get("pull_requests") != "write":
                raise VerdictPublishError(
                    f"{bot_login}'s installation on {repo} lacks 'pull_requests: write', which "
                    "posting a review needs. An organization owner has to grant it.",
                    reason="app_permission",
                )
            minted = _github_json(
                client,
                "POST",
                f"/app/installations/{install_id}/access_tokens",
                app_jwt,
                "token mint",
                {
                    "repositories": [repo.split("/", 1)[1]],
                    "permissions": {"pull_requests": "write"},
                },
            )
            token = minted.get("token")
            if not isinstance(token, str) or not token:
                raise GitHubCallError("token mint", None, "no token in the answer")
            yield _GitHubRepoConnection(client, repo, token, bot_login)


# -- receipts ----------------------------------------------------------------------------

# States that hold the (PR, head, verdict) slot. A `failed` attempt releases it.
_HOLDING_STATES = ("publishing", "unknown", "published")


class VerdictReceiptStore:
    def __init__(self, ledger: SessionLedger) -> None:
        self._db_path = str(ledger.db_path)
        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS verdict_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    review_pr TEXT NOT NULL,
                    head_sha TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    sessions_json TEXT NOT NULL,
                    body_sha256 TEXT NOT NULL,
                    bot_login TEXT NOT NULL,
                    review_id INTEGER,
                    review_url TEXT,
                    error_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS verdict_receipts_slot "
                "ON verdict_receipts (review_pr, head_sha, verdict) "
                "WHERE state IN ('publishing', 'unknown', 'published')"
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _to_dict(row: sqlite3.Row) -> dict[str, Any]:
        receipt = dict(row)
        receipt["sessions"] = json.loads(receipt.pop("sessions_json"))
        return receipt

    def holder(self, review_pr: str, head_sha: str, verdict: str) -> dict[str, Any] | None:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM verdict_receipts WHERE review_pr = ? AND head_sha = ? "
                "AND verdict = ? AND state IN (?, ?, ?)",
                (review_pr, head_sha, verdict, *_HOLDING_STATES),
            ).fetchone()
        return self._to_dict(row) if row is not None else None

    def begin(self, receipt: Mapping[str, Any]) -> bool:
        """Take the slot with a ``publishing`` receipt; False if another attempt holds it."""
        now = datetime.now(UTC).isoformat()
        try:
            with contextlib.closing(self._connect()) as conn:
                conn.execute(
                    "INSERT INTO verdict_receipts (receipt_id, state, review_pr, head_sha, "
                    "verdict, sessions_json, body_sha256, bot_login, created_at, updated_at) "
                    "VALUES (?, 'publishing', ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        receipt["receipt_id"],
                        receipt["review_pr"],
                        receipt["head_sha"],
                        receipt["verdict"],
                        json.dumps(receipt["sessions"], sort_keys=True),
                        receipt["body_sha256"],
                        receipt["bot_login"],
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError:
            return False
        return True

    def finish(
        self,
        receipt_id: str,
        state: str,
        *,
        review_id: int | None = None,
        review_url: str | None = None,
        error_reason: str | None = None,
    ) -> dict[str, Any]:
        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                "UPDATE verdict_receipts SET state = ?, review_id = ?, review_url = ?, "
                "error_reason = ?, updated_at = ? WHERE receipt_id = ?",
                (
                    state,
                    review_id,
                    review_url,
                    error_reason,
                    datetime.now(UTC).isoformat(),
                    receipt_id,
                ),
            )
            row = conn.execute(
                "SELECT * FROM verdict_receipts WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        return self._to_dict(row)

    def for_pr(self, review_pr: str) -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM verdict_receipts WHERE review_pr = ? ORDER BY created_at",
                (normalize_review_pr(review_pr),),
            ).fetchall()
        return [self._to_dict(row) for row in rows]


# -- publishing --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Request:
    """A request that passed every local check."""

    review_pr: str
    head_sha: str
    verdict: str
    body: str
    sessions: tuple[dict[str, str], ...]

    @property
    def repo(self) -> str:
        return self.review_pr.split("#", 1)[0]

    @property
    def number(self) -> int:
        return int(self.review_pr.split("#", 1)[1])

    def rendered_body(self, receipt_id: str) -> str:
        reviewers = "\n".join(
            f"- `{s['session_id']}`: {s['model_family']} (`{s['endpoint_id']}`, "
            f"model `{s['model']}`)"
            for s in self.sessions
        )
        return (
            f"{self.body}\n\n---\n"
            f"Published by the Beast harness for `{self.review_pr}` at `{self.head_sha}`. "
            f"Reviewer sessions, from the harness ledger:\n{reviewers}\n\n"
            f"Receipt: `{receipt_id}`\n{_marker(receipt_id)}"
        )


def _refuse(reason: str, message: str) -> VerdictPublishError:
    return VerdictPublishError(message, reason=reason)


class VerdictPublisher:
    def __init__(
        self,
        ledger: SessionLedger,
        review_budget: ReviewBudgetGate,
        poster: ReviewPoster,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._ledger = ledger
        self._review_budget = review_budget
        self._poster = poster
        self._clock = clock
        self.receipts = VerdictReceiptStore(ledger)

    def publish(
        self, *, review_pr: str, head_sha: str, verdict: str, body: str, session_ids: Sequence[str]
    ) -> dict[str, Any]:
        """Check, post and receipt one verdict, or raise VerdictPublishError."""
        try:
            request = self._check_request(review_pr, head_sha, verdict, body, session_ids)
            self._poster.require_configured()
            receipt = self._publish_checked(request)
        except VerdictPublishError as exc:
            METRICS.inc_verdict_refusal(exc.reason)
            raise
        METRICS.inc_verdict_published(request.verdict)
        return receipt

    # Local checks: no credential is fetched until all of them pass.

    def _check_request(
        self, review_pr: Any, head_sha: Any, verdict: Any, body: Any, session_ids: Any
    ) -> _Request:
        if not isinstance(verdict, str) or verdict not in VERDICT_STATES:
            raise _refuse(
                "verdict_not_allowed",
                f"verdict must be exactly one of {sorted(VERDICT_STATES)}, got {verdict!r}. "
                "The harness never approves a pull request.",
            )
        try:
            pr = normalize_review_pr(review_pr if isinstance(review_pr, str) else None)
        except ReviewBudgetError:
            raise _refuse(
                "missing_pr", f"review_pr must be 'owner/repo#N', got {review_pr!r}."
            ) from None
        owner = pr.split("/", 1)[0]
        if owner not in ALLOWED_OWNERS:
            raise _refuse(
                "owner_not_allowed",
                f"Verdicts are published only to {sorted(ALLOWED_OWNERS)}, not {owner!r}.",
            )
        if not isinstance(head_sha, str) or not _SHA_RE.fullmatch(head_sha):
            raise _refuse("bad_head_sha", "head_sha must be a full 40-character lowercase SHA.")
        text = body.replace("\r\n", "\n").strip() if isinstance(body, str) else ""
        if not _HEADING_RE.search(text):
            raise _refuse("bad_body", "body must contain a '## Beast Mode review' heading.")
        request = _Request(
            review_pr=pr,
            head_sha=head_sha,
            verdict=verdict,
            body=text,
            sessions=self._check_sessions(review_pr, pr, head_sha, session_ids),
        )
        if len(request.rendered_body("bhv-" + "0" * 32)) > MAX_BODY_CHARS:
            raise _refuse(
                "bad_body", f"body with its footer exceeds GitHub's {MAX_BODY_CHARS} characters."
            )
        return request

    def _check_sessions(
        self, review_pr: str, pr: str, head_sha: str, session_ids: Any
    ) -> tuple[dict[str, str], ...]:
        ids = list(session_ids) if isinstance(session_ids, list | tuple) else []
        if not MIN_FAMILIES <= len(ids) <= MAX_SESSIONS or any(
            not isinstance(sid, str) or not _SESSION_RE.fullmatch(sid) for sid in ids
        ):
            raise _refuse(
                "bad_sessions",
                f"session_ids must list {MIN_FAMILIES} to {MAX_SESSIONS} ids like 'bh-<12 hex>'.",
            )
        if len(set(ids)) != len(ids):
            raise _refuse("bad_sessions", "session_ids lists the same session twice.")
        checked = tuple(self._check_session(review_pr, pr, head_sha, sid) for sid in ids)
        families = {s["model_family"] for s in checked}
        if len(families) < MIN_FAMILIES:
            raise _refuse(
                "too_few_families",
                f"A verdict needs reviews from at least {MIN_FAMILIES} model families; these "
                f"sessions are all {', '.join(sorted(families))}.",
            )
        return checked

    def _check_session(
        self, review_pr: str, pr: str, head_sha: str, session_id: str
    ) -> dict[str, str]:
        try:
            session = self._ledger.get_session(session_id)
        except HarnessError:
            raise _refuse(
                "unknown_session", f"Session {session_id} is not in this harness's ledger."
            ) from None
        if not session.independent_review or session.posture != ExecutionPosture.OBSERVE_ONLY:
            raise _refuse(
                "not_independent",
                f"Session {session_id} is not an observe-only independent review.",
            )
        if session.status != RunState.FINISHED or not (session.answer or "").strip():
            raise _refuse(
                "session_not_finished",
                f"Session {session_id} is {session.status.value!r} "
                f"{'with' if (session.answer or '').strip() else 'without'} an answer; a verdict "
                "needs a finished review (harness_wait first if it is still running).",
            )
        repo_url = session.repo_url or ""
        try:
            review_key(review_pr, repo_url)
        except ReviewBudgetError as exc:
            raise _refuse("pr_mismatch", f"Session {session_id}: {exc}") from None
        if not _is_github_url(repo_url):
            raise _refuse("pr_mismatch", f"Session {session_id} did not review a github.com repo.")
        admitted_pr = self._review_budget.admitted_pr(session_id)
        if admitted_pr != pr:
            raise _refuse(
                "pr_mismatch",
                f"Session {session_id} was admitted as a review of "
                f"{admitted_pr or 'no pull request'}, not {pr}.",
            )
        if session.commit_sha != head_sha:
            raise _refuse(
                "session_head_mismatch",
                f"Session {session_id} reviewed {session.commit_sha}, not {head_sha}.",
            )
        family = model_family(session)
        if family is None:
            raise _refuse(
                "unknown_family",
                f"The ledger can't prove which vendor's model ran session {session_id} "
                f"({session.driver_id}). Run Kiro reviews with an explicit facets.model.",
            )
        model = str(session.facets.get("model") or "").strip().lower()
        return {
            "session_id": session_id,
            "endpoint_id": session.endpoint_id,
            "model": model if MODEL_LABEL_RE.fullmatch(model) else "default",
            "model_family": family,
        }

    # Checks and effects on GitHub.

    def _publish_checked(self, request: _Request) -> dict[str, Any]:
        earlier = self.receipts.holder(request.review_pr, request.head_sha, request.verdict)
        if earlier is not None:
            self._refuse_if_held(earlier)
        receipt_id = f"bhv-{uuid.uuid4().hex}"
        try:
            with self._poster.connect(request.repo, receipt_id=receipt_id) as github:
                if earlier is not None:
                    recovered = self._reconcile(github, request, earlier)
                    if recovered is not None:
                        return recovered
                self._check_pull(github.get_pull(request.number), request, github.bot_login)
                return self._post(github, request, receipt_id)
        except GitHubCallError as exc:
            raise _refuse("github_error", f"{exc}. This call posted nothing.") from None

    def _refuse_if_held(self, earlier: Mapping[str, Any]) -> None:
        what = f"{earlier['verdict']} on {earlier['review_pr']} at {earlier['head_sha']}"
        if earlier["state"] == "published":
            raise _refuse(
                "already_published",
                f"{what} is already published: {earlier['review_url']} "
                f"(receipt {earlier['receipt_id']}).",
            )
        age = self._clock() - datetime.fromisoformat(earlier["updated_at"])
        if age < IN_FLIGHT_WINDOW:
            raise _refuse(
                "publish_in_progress",
                f"{what} has an attempt that may still be in flight (receipt "
                f"{earlier['receipt_id']}). Retry in "
                f"{int(IN_FLIGHT_WINDOW.total_seconds())} seconds.",
            )

    def _reconcile(
        self, github: ReviewConnection, request: _Request, earlier: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Settle an unconfirmed attempt: return its receipt if its review is on GitHub."""
        marker = _marker(earlier["receipt_id"])
        for review in github.list_reviews(request.number):
            author = (review.get("user") or {}).get("login")
            if author == github.bot_login and str(review.get("body") or "").rstrip().endswith(
                marker
            ):
                return self._settle(earlier["receipt_id"], review, request, github.bot_login)
        self.receipts.finish(earlier["receipt_id"], "failed", error_reason="not_on_github")
        return None

    @staticmethod
    def _check_pull(pull: Mapping[str, Any], request: _Request, bot_login: str) -> None:
        base_repo = ((pull.get("base") or {}).get("repo") or {}).get("full_name")
        if str(base_repo or "").lower() != request.repo or pull.get("number") != request.number:
            raise _refuse(
                "pr_mismatch", f"GitHub answered for {base_repo!r}, not {request.review_pr}."
            )
        if pull.get("state") != "open":
            raise _refuse("pr_not_open", f"{request.review_pr} is {pull.get('state')!r}, not open.")
        current = (pull.get("head") or {}).get("sha")
        if current != request.head_sha:
            raise _refuse(
                "head_moved",
                f"{request.review_pr} is now at {current}, but the reviews are of "
                f"{request.head_sha}. The new head needs its own review.",
            )
        if (pull.get("user") or {}).get("login") == bot_login:
            raise _refuse(
                "self_authored", f"{bot_login} wrote {request.review_pr} and can't review it."
            )

    def _post(self, github: ReviewConnection, request: _Request, receipt_id: str) -> dict[str, Any]:
        body = request.rendered_body(receipt_id)
        if not self.receipts.begin(
            {
                "receipt_id": receipt_id,
                "review_pr": request.review_pr,
                "head_sha": request.head_sha,
                "verdict": request.verdict,
                "sessions": list(request.sessions),
                "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                "bot_login": github.bot_login,
            }
        ):
            raise _refuse(
                "publish_in_progress", "Another call just published, or is publishing, this."
            )
        try:
            review = github.create_review(
                request.number, head_sha=request.head_sha, event=request.verdict, body=body
            )
        except GitHubCallError as exc:
            if exc.status is not None and 400 <= exc.status < 500:
                self.receipts.finish(receipt_id, "failed", error_reason="github_refused")
                raise _refuse("github_refused", f"{exc}. Nothing was posted.") from None
            raise self._unconfirmed(receipt_id, str(exc)) from None
        return self._settle(receipt_id, review, request, github.bot_login)

    def _settle(
        self, receipt_id: str, review: Mapping[str, Any], request: _Request, bot_login: str
    ) -> dict[str, Any]:
        """Mark a receipt published only if GitHub's review is exactly what was asked for."""
        review_id = review.get("id")
        expected = {
            "commit_id": (review.get("commit_id"), {request.head_sha}),
            "author": ((review.get("user") or {}).get("login"), {bot_login}),
            # DISMISSED: a reconciled review that someone has since dismissed was still posted.
            "state": (review.get("state"), {VERDICT_STATES[request.verdict], "DISMISSED"}),
        }
        wrong = [name for name, (got, allowed) in expected.items() if got not in allowed]
        if type(review_id) is not int or wrong:
            raise self._unconfirmed(
                receipt_id, f"GitHub's review has an unexpected {', '.join(wrong) or 'id'}"
            )
        return self.receipts.finish(
            receipt_id,
            "published",
            review_id=review_id,
            review_url=str(review.get("html_url") or ""),
        )

    def _unconfirmed(self, receipt_id: str, why: str) -> VerdictPublishError:
        self.receipts.finish(receipt_id, "unknown", error_reason="post_unconfirmed")
        return _refuse(
            "post_unconfirmed",
            f"{why}. The review may or may not be on the PR (receipt {receipt_id}). Retry after "
            f"{int(IN_FLIGHT_WINDOW.total_seconds())} seconds: the retry looks for it on GitHub "
            "before posting again.",
        )
