"""Post a non-approving PR review through the Ring 1 GitHub broker (nkllon/beast-harness#19).

The GitHub App key stays on the broker's host. The harness holds only a caller key, and the
broker (energration/eudorus ``eudorus/github_broker/server.py``) checks the verdict type,
owner allowlist, PR author and exact head again before it writes.

Every outcome is one of three: posted, certainly not posted (``ReviewNotPosted``), or
unconfirmed (``ReviewUnconfirmed``). Anything not recognised is unconfirmed. There is no
other way to post.

Text from the broker or the secret provider is never passed on, because it could echo a
credential: callers get a fixed message for each reason.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from beast_harness.operations import mint_modelops_service_token
from beast_harness.secrets import ChainedSecretProvider
from beast_harness.types import HarnessError

REVIEWS_PATH = "/v1/github/reviews"
SIGNING_KEY_SECRET_NAME = "GITHUB_BROKER_SIGNING_KEY"
BOT_LOGIN = "energration-eudorus-automation[bot]"
# The broker checks expiry again just before it writes, so a delayed request can't post late.
TOKEN_TTL_SECONDS = 60
# Longer than the broker's own chain of policy, token, PR and post calls: giving up early
# would turn a slow success into an unconfirmed post.
READ_TIMEOUT_SECONDS = 150.0

_ENV = "BEAST_HARNESS_GITHUB_BROKER_"
_URL_TEXT_RE = re.compile(r"[!-?A-~]+")  # printable ASCII without spaces or "@"
# 502 messages the broker raises only before its write. Any other 502 may follow the write.
_PRE_WRITE_502 = (
    "Failed to resolve policy from ModelOps service",
    "GitHub App ",
    "GitHub PR lookup ",
)
# The review POST itself answered 4xx: GitHub rejected it.
_REJECTED_502_RE = re.compile(r"GitHub review REST API returned HTTP 4\d\d\.")


NOT_POSTED_MESSAGES = {
    "not_configured": "Verdict publishing is not configured on this server.",
    "credential_unavailable": (
        f"The Ring 1 caller key (BEAST_HARNESS_OP_REF_{SIGNING_KEY_SECRET_NAME}) could not be "
        "resolved, or is not valid."
    ),
    "ring1_unreachable": "Ring 1 is unreachable.",
    "ring1_auth": "Ring 1 did not accept the harness's caller token.",
    "ring1_denied": "Ring 1 refused this by policy.",
    "ring1_rejected": "Ring 1 rejected the request as invalid.",
    "ring1_upstream": "Ring 1 could not reach ModelOps or GitHub before posting.",
    "self_authored": "The bot wrote this pull request, so it can't review it.",
    "app_not_installed": "The GitHub App is not installed on this repository.",
    "app_permission": "The GitHub App could not get a 'pull_requests: write' token here.",
    "head_moved": "The pull request has a different head now. The new head needs its own review.",
    "github_refused": "GitHub rejected the review.",
}


class ReviewNotPosted(Exception):
    """Certain: nothing was written to GitHub. ``detail`` must be our own text."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(NOT_POSTED_MESSAGES[reason] + (f" ({detail})" if detail else ""))
        self.reason = reason


class ReviewUnconfirmed(Exception):
    """The review may or may not be on the PR."""


@dataclass(frozen=True)
class Ring1Config:
    url: str
    key_id: str
    audience: str
    runtime: str
    subject: str

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Ring1Config:
        """Raise ValueError naming the bad setting (its name only, never its value)."""
        required = {
            name: env.get(_ENV + name, "").strip() for name in ("URL", "KEY_ID", "AUDIENCE")
        }
        missing = [_ENV + name for name, value in required.items() if not value]
        if missing:
            raise ValueError("missing " + ", ".join(missing))
        try:
            # urlsplit silently drops tabs and newlines, so the raw text is checked first;
            # httpx.URL then proves the client will accept it when a verdict is posted.
            parsed = urlsplit(required["URL"])
            httpx.URL(required["URL"])
            valid = (
                bool(_URL_TEXT_RE.fullmatch(required["URL"]))
                and parsed.scheme == "https"
                and bool(parsed.hostname)
                and not (parsed.query or parsed.fragment)
                and (parsed.port is None or parsed.port > 0)
            )
        except (ValueError, httpx.InvalidURL):
            valid = False
        if not valid:
            raise ValueError(f"{_ENV}URL must be an https URL without credentials")
        return cls(
            url=required["URL"].rstrip("/"),
            key_id=required["KEY_ID"],
            audience=required["AUDIENCE"],
            runtime=env.get(_ENV + "RUNTIME", "").strip() or "beast-harness-mcp",
            subject=env.get(_ENV + "SUBJECT", "").strip() or "beast-harness-verdict",
        )


class Ring1ReviewPoster:
    bot_login = BOT_LOGIN

    def __init__(
        self,
        config: Ring1Config | None,
        secrets: ChainedSecretProvider | None,
        *,
        config_error: str = "",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._secrets = secrets
        self._config_error = config_error
        self._transport = transport

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str],
        secrets: ChainedSecretProvider | None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> Ring1ReviewPoster:
        """Bad settings disable publishing only; the review service still starts."""
        try:
            return cls(Ring1Config.from_env(env), secrets, transport=transport)
        except ValueError as exc:
            return cls(None, secrets, config_error=str(exc), transport=transport)

    def authorize(self, receipt_id: str) -> str:
        """A single-use caller token naming this receipt, which the broker's audit records."""
        if self._config is None:
            raise ReviewNotPosted("not_configured", self._config_error)
        try:
            key = self._secrets.get_secret(SIGNING_KEY_SECRET_NAME) if self._secrets else None
            if not key:
                raise ReviewNotPosted("credential_unavailable")
            return mint_modelops_service_token(
                key_id=self._config.key_id,
                signing_key=key.encode("utf-8"),
                subject=self._config.subject,
                runtime=self._config.runtime,
                session_id=receipt_id,
                audience=self._config.audience,
                ttl_seconds=TOKEN_TTL_SECONDS,
            )
        except HarnessError:
            raise ReviewNotPosted("credential_unavailable") from None

    def post(
        self, token: str, *, repo: str, number: int, head_sha: str, event: str, body: str
    ) -> dict[str, Any]:
        """The broker's result object. Raises ReviewNotPosted or ReviewUnconfirmed."""
        assert self._config is not None  # authorize() came first
        try:
            # No redirects and no ambient proxy: the token only reaches the configured origin.
            with httpx.Client(
                transport=self._transport,
                timeout=httpx.Timeout(READ_TIMEOUT_SECONDS, connect=10.0),
                follow_redirects=False,
                trust_env=False,
            ) as client:
                resp = client.post(
                    f"{self._config.url}{REVIEWS_PATH}",
                    json={
                        "repository": repo,
                        "pr_number": number,
                        "head_sha": head_sha,
                        "event": event,
                        "body": body,
                    },
                    headers={"Authorization": f"Bearer {token}"},
                )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise ReviewNotPosted("ring1_unreachable", type(exc).__name__) from None
        except httpx.HTTPError as exc:
            raise ReviewUnconfirmed(f"Ring 1's answer was lost ({type(exc).__name__})") from None
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code == 200 and isinstance(data, dict):
            return data
        raw_error = data.get("error") if isinstance(data, dict) else None
        if not isinstance(raw_error, str):
            # Not the broker's own answer (a proxy in front of it, for example).
            raise ReviewUnconfirmed(f"Ring 1 answered HTTP {resp.status_code} without a reason")
        reason = _not_posted_reason(resp.status_code, raw_error)
        if reason is None:
            raise ReviewUnconfirmed(f"Ring 1 answered HTTP {resp.status_code}")
        raise ReviewNotPosted(reason, f"HTTP {resp.status_code}")


def _not_posted_reason(status: int, error: str) -> str | None:
    """Our reason for a broker refusal, or None if the write may have happened."""
    if status == 401:
        return "ring1_auth"
    if status == 403:
        if "non-author" in error:
            return "self_authored"
        if "repository installation lookup denied" in error:
            return "app_not_installed"
        if "installation token mint denied" in error:
            return "app_permission"
        return "ring1_denied"
    if status == 409:
        return "head_moved"
    if status in {400, 404}:
        return "ring1_rejected"
    if status == 502 and error.startswith(_PRE_WRITE_502):
        return "ring1_upstream"
    if status == 502 and _REJECTED_502_RE.match(error):
        return "github_refused"
    return None
