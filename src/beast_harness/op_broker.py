"""Read one secret through the off-box 1Password credential broker (nkllon/beast-harness#19).

Speaks the protocol of eudorus's ``remote_broker_server.py`` (the one the requester-side
proxy already uses): a single-use HMAC token that lives 60 seconds, then
``POST /v1/broker/read-secret``. There is no fallback of any kind, nothing is cached, and
no secret value or raw broker body ever reaches an exception or a log.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from beast_harness.types import SecretResolutionError

BROKER_AUDIENCE = "eudorus-operator-credential-broker"
TOKEN_TTL_SECONDS = 60
_OP_REF_RE = re.compile(r"op://[^/\x00-\x1f\x7f]+/[^/\x00-\x1f\x7f]+/[^\x00-\x1f\x7f]+")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def is_op_reference(value: str) -> bool:
    return bool(_OP_REF_RE.fullmatch(value))


@dataclass(frozen=True)
class OpBrokerConfig:
    """The harness's own broker identity. Holds the key file's path, never the key."""

    url: str
    key_file: Path
    key_id: str
    runtime: str
    subject: str

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> OpBrokerConfig:
        """Raise ValueError naming what is missing or wrong (names only, never values)."""
        names = {
            "url": "EUDORUS_OP_BROKER_URL",
            "key_file": "EUDORUS_OP_BROKER_KEY_FILE",
            "key_id": "EUDORUS_OP_BROKER_KEY_ID",
            "runtime": "EUDORUS_OP_BROKER_RUNTIME",
            "subject": "EUDORUS_OP_BROKER_SUBJECT",
        }
        values = {field: env.get(name, "").strip() for field, name in names.items()}
        missing = [names[field] for field, value in values.items() if not value]
        if missing:
            # No defaults: the harness must never sign as another caller's broker identity.
            raise ValueError("missing " + ", ".join(missing))
        parsed = urlsplit(values["url"])
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(f"{names['url']} must be an https URL without credentials")
        return cls(
            url=values["url"].rstrip("/"),
            key_file=Path(values["key_file"]),
            key_id=values["key_id"],
            runtime=values["runtime"],
            subject=values["subject"],
        )


class OpBrokerClient:
    def __init__(
        self,
        config: OpBrokerConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._config = config
        self._transport = transport
        self._timeout = timeout

    def _token(self, session_id: str) -> str:
        try:
            key = self._config.key_file.read_text(encoding="utf-8").strip().encode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise SecretResolutionError(
                f"The op broker signing key file is unreadable ({type(exc).__name__})."
            ) from None
        if len(key) < 32:
            raise SecretResolutionError("The op broker signing key is shorter than 32 bytes.")
        issued = int(time.time())
        claims = {
            "aud": BROKER_AUDIENCE,
            "exp": issued + TOKEN_TTL_SECONDS,
            "iat": issued,
            "jti": str(uuid.uuid4()),
            "kid": self._config.key_id,
            "runtime": self._config.runtime,
            "session_id": session_id,
            "sub": self._config.subject,
        }
        payload = _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        signature = hmac.new(key, payload.encode("ascii"), hashlib.sha256).digest()
        return f"v1.{payload}.{_b64url(signature)}"

    def read_secret(self, reference: str, *, purpose: str, session_id: str) -> str:
        if not is_op_reference(reference):
            raise SecretResolutionError("The op broker needs an op://<vault>/<item>/<field> ref.")
        token = self._token(session_id)
        try:
            # trust_env=False: no ambient proxy or netrc. Redirects are refused, so the
            # caller token can only ever reach the configured origin.
            with httpx.Client(
                transport=self._transport,
                timeout=self._timeout,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                resp = client.post(
                    f"{self._config.url}/v1/broker/read-secret",
                    json={
                        "reference": reference,
                        "purpose": purpose,
                        "use_cache": False,
                        "raw_session_id": session_id,
                    },
                    headers={"Authorization": f"Bearer {token}"},
                )
        except httpx.HTTPError as exc:
            raise SecretResolutionError(
                f"The op broker request failed ({type(exc).__name__})."
            ) from None
        if resp.status_code != 200:
            raise SecretResolutionError(f"The op broker answered HTTP {resp.status_code}.")
        try:
            data = resp.json()
        except ValueError:
            data = None
        value = data.get("value") if isinstance(data, dict) else None
        if not isinstance(value, str) or not value.strip():
            raise SecretResolutionError("The op broker answer held no secret value.")
        return value.strip()
