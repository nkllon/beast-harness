"""Publish Beast review verdicts to GitHub as a GitHub App bot (nkllon/beast-harness#19).

The caller supplies a verdict, a body and session ids. Everything that makes the verdict
trustworthy is checked here against the harness's own ledger, and Ring 1 checks the PR's
current head and author. Anything that does not hold is refused with a stable reason. Local
checks all run before a credential is fetched.

A receipt row is written before the POST, so a crash or timeout leaves an ``unknown``
receipt rather than silence. Posting goes through Ring 1, which has no way to look a review
up, so an unconfirmed verdict is never posted again on the same head.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from beast_harness.ledger import SessionLedger
from beast_harness.review_budget import (
    ReviewBudgetError,
    ReviewBudgetGate,
    normalize_review_pr,
    review_key,
)
from beast_harness.ring1 import ReviewNotPosted, ReviewUnconfirmed
from beast_harness.telemetry import METRICS
from beast_harness.types import (
    ExecutionPosture,
    HarnessError,
    RunState,
    SessionRecord,
)
from beast_harness.usage import MODEL_LABEL_RE

# Verdict -> the state GitHub gives the resulting review. APPROVE is deliberately absent.
VERDICT_STATES = {"REQUEST_CHANGES": "CHANGES_REQUESTED", "COMMENT": "COMMENTED"}
ALLOWED_OWNERS = frozenset({"energration", "nkllon"})
MIN_FAMILIES = 2
MAX_SESSIONS = 10
MAX_BODY_CHARS = 65_536  # GitHub's limit, applied to the body with its footer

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


class ReviewPoster(Protocol):
    """Where verdicts are posted. Both calls raise ReviewNotPosted when nothing was posted;
    ``post`` raises ReviewUnconfirmed when it can't tell."""

    bot_login: str

    def authorize(self, receipt_id: str) -> str: ...

    def post(
        self, token: str, *, repo: str, number: int, head_sha: str, event: str, body: str
    ) -> dict[str, Any]: ...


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

    def rendered_body(self, receipt_id: str, bot_login: str) -> str:
        reviewers = "\n".join(
            f"- `{s['session_id']}`: {s['model_family']} (`{s['endpoint_id']}`, "
            f"model `{s['model']}`)"
            for s in self.sessions
        )
        return (
            f"{self.body}\n\n---\n"
            f"Published by the Beast harness for `{self.review_pr}` at `{self.head_sha}`. "
            f"Reviewer sessions, from the harness ledger:\n{reviewers}\n\n"
            # Ring 1 requires this exact line. Its session is the receipt id.
            f"Agent: {bot_login} | Session: {receipt_id}"
        )


def _refuse(reason: str, message: str) -> VerdictPublishError:
    return VerdictPublishError(message, reason=reason)


class VerdictPublisher:
    def __init__(
        self,
        ledger: SessionLedger,
        review_budget: ReviewBudgetGate,
        poster: ReviewPoster,
    ) -> None:
        self._ledger = ledger
        self._review_budget = review_budget
        self._poster = poster
        self.receipts = VerdictReceiptStore(ledger)

    def publish(
        self, *, review_pr: str, head_sha: str, verdict: str, body: str, session_ids: Sequence[str]
    ) -> dict[str, Any]:
        """Check, post and receipt one verdict, or raise VerdictPublishError."""
        try:
            request = self._check_request(review_pr, head_sha, verdict, body, session_ids)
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
        if len(request.rendered_body("bhv-" + "0" * 32, self._poster.bot_login)) > MAX_BODY_CHARS:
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

    # Posting.

    def _publish_checked(self, request: _Request) -> dict[str, Any]:
        self._refuse_if_held(request)
        receipt_id = f"bhv-{uuid.uuid4().hex}"
        body = request.rendered_body(receipt_id, self._poster.bot_login)
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        try:
            token = self._poster.authorize(receipt_id)
        except ReviewNotPosted as exc:
            raise _refuse(exc.reason, f"{exc} Nothing was posted.") from None
        if not self.receipts.begin(
            {
                "receipt_id": receipt_id,
                "review_pr": request.review_pr,
                "head_sha": request.head_sha,
                "verdict": request.verdict,
                "sessions": list(request.sessions),
                "body_sha256": body_sha256,
                "bot_login": self._poster.bot_login,
            }
        ):
            self._refuse_if_held(request)
            raise _refuse("publish_in_progress", "Another call was publishing this. Try again.")
        try:
            result = self._poster.post(
                token,
                repo=request.repo,
                number=request.number,
                head_sha=request.head_sha,
                event=request.verdict,
                body=body,
            )
            self._verify(result, request, body_sha256)
            return self.receipts.finish(
                receipt_id,
                "published",
                review_id=result["review_id"],
                review_url=_review_url(result.get("html_url"), request),
            )
        except ReviewNotPosted as exc:
            self.receipts.finish(receipt_id, "failed", error_reason=exc.reason)
            raise _refuse(
                exc.reason,
                f"{exc} Nothing was posted. Ring 1's audit log may say more, under session "
                f"{receipt_id}.",
            ) from None
        except ReviewUnconfirmed as exc:
            self.receipts.finish(receipt_id, "unknown", error_reason="post_unconfirmed")
            raise _refuse("post_unconfirmed", f"{exc}. {_unknown_advice(receipt_id)}") from None
        except BaseException as exc:
            # Whatever went wrong, the post may have been sent: never leave `publishing`.
            self.receipts.finish(receipt_id, "unknown", error_reason="post_unconfirmed")
            if not isinstance(exc, Exception):
                raise
            raise _refuse(
                "post_unconfirmed",
                f"The post failed unexpectedly ({type(exc).__name__}). "
                f"{_unknown_advice(receipt_id)}",
            ) from None

    def _refuse_if_held(self, request: _Request) -> None:
        held = self.receipts.holder(request.review_pr, request.head_sha, request.verdict)
        if held is None:
            return
        what = f"{request.verdict} on {request.review_pr} at {request.head_sha}"
        if held["state"] == "published":
            raise _refuse(
                "already_published",
                f"{what} is already published: review {held['review_id']} "
                f"{held['review_url']} (receipt {held['receipt_id']}).",
            )
        if held["state"] == "publishing":
            raise _refuse(
                "publish_in_progress",
                f"{what} is being published since {held['created_at']}. If that was more than "
                "a few minutes ago, the server stopped during the post. "
                f"{_unknown_advice(held['receipt_id'])}",
            )
        raise _refuse(
            "earlier_unconfirmed",
            f"An earlier {what} is unconfirmed. {_unknown_advice(held['receipt_id'])}",
        )

    def _verify(self, result: Mapping[str, Any], request: _Request, body_sha256: str) -> None:
        """Accept only a result that is exactly the review that was asked for."""
        expected = {
            "commit_id": request.head_sha,
            "state": VERDICT_STATES[request.verdict],
            "service_identity_login": self._poster.bot_login,
            "repository": request.repo,
            "pr_number": request.number,
            "body_sha256": body_sha256,
        }
        wrong = [name for name, value in expected.items() if result.get(name) != value]
        if type(result.get("review_id")) is not int:
            wrong.append("review_id")
        if wrong:
            raise ReviewUnconfirmed(f"Ring 1 reported an unexpected {', '.join(wrong)}")


def _review_url(value: Any, request: _Request) -> str:
    """Ring 1's link to the review, kept only if it is exactly that."""
    pattern = (
        rf"https://github\.com/{re.escape(request.repo)}/pull/{request.number}"
        r"#pullrequestreview-[0-9]+"
    )
    ok = isinstance(value, str) and re.fullmatch(pattern, value, re.IGNORECASE)
    return value if ok else ""


def _unknown_advice(receipt_id: str) -> str:
    return (
        f"The review may or may not be on the PR: look there for receipt {receipt_id}. The "
        "harness can't look it up itself, so it never posts this verdict on this head again."
    )
