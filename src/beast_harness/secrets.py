"""Pluggable secret resolution providers without exposing secret values."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from beast_harness.types import SecretProvider, SecretResolutionError


class EnvSecretProvider:
    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = dict(env) if env is not None else None

    def has_secret(self, name: str) -> bool:
        return self.get_secret(name) is not None

    def get_secret(self, name: str) -> str | None:
        source = self._env if self._env is not None else os.environ
        val = source.get(name)
        if val is None:
            return None
        stripped = val.strip()
        return stripped if stripped else None

    def __repr__(self) -> str:
        scope = f"explicit_keys={len(self._env)}" if self._env is not None else "os.environ"
        return f"EnvSecretProvider({scope})"


class CallbackSecretProvider:
    def __init__(
        self,
        resolver: Callable[[str], str | None],
        label: str = "callback",
        *,
        has_secret_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self._resolver = resolver
        self._label = label
        self._has_secret_fn = has_secret_fn

    def has_secret(self, name: str) -> bool:
        if self._has_secret_fn is not None:
            return bool(self._has_secret_fn(name))
        return self.get_secret(name) is not None

    def get_secret(self, name: str) -> str | None:
        val = self._resolver(name)
        if val is None:
            return None
        stripped = val.strip()
        return stripped if stripped else None

    def __repr__(self) -> str:
        return f"CallbackSecretProvider(label={self._label!r})"


class CommandSecretProvider:
    def __init__(
        self,
        commands_by_name: Mapping[str, Sequence[str]],
        timeout: float = 10.0,
    ) -> None:
        self._commands = {k: tuple(v) for k, v in commands_by_name.items()}
        self._timeout = timeout

    def has_secret(self, name: str) -> bool:
        # Non-consuming configuration check (does not spawn CLI subprocess during discovery)
        return bool(self._commands.get(name))

    def get_secret(self, name: str) -> str | None:
        cmd = self._commands.get(name)
        if not cmd:
            return None
        try:
            res = subprocess.run(
                list(cmd),
                check=True,
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise SecretResolutionError(
                f"CommandSecretProvider failed while resolving {name!r}: {type(exc).__name__}"
            ) from exc
        stripped = res.stdout.strip()
        return stripped if stripped else None

    def __repr__(self) -> str:
        return f"CommandSecretProvider(keys={sorted(self._commands.keys())!r})"


class OnePasswordSecretProvider:
    """Resolve secrets on demand via 1Password CLI (`op read`) with a Service Account token."""

    _REF_ENV_PREFIX = "BEAST_HARNESS_OP_REF_"

    def __init__(
        self,
        refs_by_name: Mapping[str, str],
        *,
        service_account_token: str | None = None,
        service_account_token_file: Path | str | None = None,
        op_binary: str = "op",
        timeout: float = 20.0,
        cache: bool = True,
    ) -> None:
        self._refs: dict[str, str] = {}
        for name, ref in refs_by_name.items():
            cleaned = ref.strip()
            if cleaned and cleaned.startswith("op://"):
                self._refs[name] = cleaned
        self._token = (service_account_token or "").strip() or None
        self._token_file = Path(service_account_token_file) if service_account_token_file else None
        self._op_binary = op_binary
        self._timeout = float(timeout)
        self._cache_enabled = bool(cache)
        self._cache: dict[str, str] = {}
        # Guards _refs and _cache so a reference rebind cannot be undone by a lookup that
        # started against the old reference and finishes afterwards.
        self._lock = threading.Lock()

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
    ) -> OnePasswordSecretProvider | None:
        source = os.environ if env is None else env
        token = source.get("OP_SERVICE_ACCOUNT_TOKEN", "").strip() or None
        token_file_raw = source.get("OP_SERVICE_ACCOUNT_TOKEN_FILE", "").strip()
        token_file = Path(token_file_raw) if token_file_raw else None
        if token is None and token_file is None:
            return None

        refs: dict[str, str] = {}
        raw_json = source.get("BEAST_HARNESS_OP_REFS", "").strip()
        if raw_json:
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                raise SecretResolutionError("BEAST_HARNESS_OP_REFS must decode to a JSON object.")
            for k, v in parsed.items():
                if isinstance(v, str) and v.strip().startswith("op://"):
                    refs[str(k)] = v.strip()

        for k, v in source.items():
            if k.startswith(cls._REF_ENV_PREFIX):
                secret_name = k[len(cls._REF_ENV_PREFIX) :].strip()
                if secret_name and v.strip().startswith("op://"):
                    refs[secret_name] = v.strip()

        if not refs:
            return None

        op_bin = source.get("BEAST_HARNESS_OP_BINARY", "op").strip() or "op"
        return cls(
            refs,
            service_account_token=token,
            service_account_token_file=token_file,
            op_binary=op_bin,
        )

    def _resolve_token(self) -> str | None:
        if self._token:
            return self._token
        if self._token_file is not None:
            try:
                val = self._token_file.read_text(encoding="utf-8").strip()
                return val or None
            except OSError:
                return None
        return None

    def has_secret(self, name: str) -> bool:
        # Non-consuming check: verify ref, op binary, and token presence without invoking op.
        if name not in self._refs:
            return False
        if shutil.which(self._op_binary) is None:
            return False
        return self._resolve_token() is not None

    def get_secret(self, name: str) -> str | None:
        with self._lock:
            ref = self._refs.get(name)
            if not ref:
                return None
            if self._cache_enabled and name in self._cache:
                return self._cache[name]

        op_path = shutil.which(self._op_binary)
        if op_path is None:
            raise SecretResolutionError(
                f"OnePasswordSecretProvider cannot resolve {name!r}: {self._op_binary!r} not found."
            )
        token = self._resolve_token()
        if not token:
            raise SecretResolutionError(
                f"OnePasswordSecretProvider cannot resolve {name!r}: OP token missing."
            )

        proc_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "OP_SERVICE_ACCOUNT_TOKEN": token,
        }
        try:
            res = subprocess.run(
                [op_path, "read", "--no-newline", ref],
                check=True,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                env=proc_env,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise SecretResolutionError(
                f"OnePasswordSecretProvider failed while resolving {name!r}: {type(exc).__name__}"
            ) from exc

        stripped = res.stdout.strip()
        if not stripped:
            return None
        if self._cache_enabled:
            with self._lock:
                # Publish only if the binding we resolved is still current.
                if self._refs.get(name) == ref:
                    self._cache[name] = stripped
        return stripped

    def reference_names(self) -> frozenset[str]:
        """Names (not values or references) of the secrets this provider can resolve."""
        with self._lock:
            return frozenset(self._refs)

    def reference_matches(self, name: str, ref: str) -> bool:
        """True when ``name`` is bound to exactly ``ref``; never exposes the bound reference."""
        with self._lock:
            return self._refs.get(name) == ref.strip()

    def update_references(self, refs_by_name: Mapping[str, str]) -> list[str]:
        """Add or rebind ``op://`` references in place, dropping cached values for changed names.

        Names not given are left untouched, so a reconcile never removes a reference the
        model does not declare. Returns the names whose binding changed.
        """
        cleaned_refs: dict[str, str] = {}
        for name, ref in refs_by_name.items():
            cleaned = ref.strip()
            if not name or not cleaned.startswith("op://"):
                raise SecretResolutionError(
                    f"Refusing non-op:// reference update for secret {name!r}."
                )
            cleaned_refs[name] = cleaned
        changed: list[str] = []
        with self._lock:
            for name, cleaned in cleaned_refs.items():
                if self._refs.get(name) != cleaned:
                    self._refs[name] = cleaned
                    self._cache.pop(name, None)
                    changed.append(name)
        return sorted(changed)

    def __repr__(self) -> str:
        return f"OnePasswordSecretProvider(keys={sorted(self._refs.keys())!r})"


class ChainedSecretProvider:
    def __init__(self, providers: Sequence[SecretProvider]) -> None:
        self._providers = tuple(providers)

    def has_secret(self, name: str) -> bool:
        for provider in self._providers:
            try:
                if provider.has_secret(name):
                    return True
            except SecretResolutionError:
                continue
        return False

    def get_secret(self, name: str) -> str | None:
        for provider in self._providers:
            val = provider.get_secret(name)
            if val:
                return val
        return None

    def require_secret(self, name: str) -> str:
        val = self.get_secret(name)
        if not val:
            raise SecretResolutionError(
                f"Required secret {name!r} could not be resolved from any configured provider."
            )
        return val

    @property
    def providers(self) -> tuple[SecretProvider, ...]:
        return self._providers

    def onepassword_provider(self) -> OnePasswordSecretProvider | None:
        """The first 1Password provider in the chain, if any (used by operator reconcile)."""
        for provider in self._providers:
            if isinstance(provider, OnePasswordSecretProvider):
                return provider
        return None

    def __repr__(self) -> str:
        return f"ChainedSecretProvider(providers={self._providers!r})"


def ensure_chained_secret_provider(
    secrets: SecretProvider | ChainedSecretProvider | None,
) -> ChainedSecretProvider:
    """Wrap any SecretProvider protocol implementation in ChainedSecretProvider."""
    if isinstance(secrets, ChainedSecretProvider):
        return secrets
    if secrets is None:
        return ChainedSecretProvider([EnvSecretProvider()])
    return ChainedSecretProvider([secrets])


SCRUBBED_DRIVER_ENV_KEYS: frozenset[str] = frozenset(
    {
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_SERVICE_ACCOUNT_TOKEN_FILE",
        "BEAST_HARNESS_MCP_AUTH_TOKEN",
        "BEAST_HARNESS_MCP_AUTH_TOKEN_FILE",
        "BEAST_HARNESS_MCP_OPERATOR_TOKEN",
        "BEAST_HARNESS_MCP_OPERATOR_TOKEN_FILE",
        "BEAST_HARNESS_METRICS_TOKEN",
        "BEAST_HARNESS_METRICS_TOKEN_FILE",
        "BEAST_HARNESS_OP_REFS",
        "MODELOPS_SIGNING_KEY",
        "GITHUB_BROKER_SIGNING_KEY",
        "GITHUB_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CURSOR_API_KEY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_GENAI_API_KEY",
        "KIRO_API_KEY",
        "OPENROUTER_API_KEY",
        "XAI_API_KEY",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
    }
)

_SCRUBBED_DRIVER_ENV_PREFIXES: tuple[str, ...] = (
    "BEAST_HARNESS_OP_REF_",
    "BEAST_HARNESS_MODELOPS_",
    "BEAST_HARNESS_GITHUB_BROKER_",
    "MCP_",
    "MCP__",
)


def scrub_driver_env(env_source: Mapping[str, str]) -> dict[str, str]:
    """Return a scrubbed child-process base env dict (never None)."""
    out: dict[str, str] = {}
    for k, v in env_source.items():
        upper = k.upper()
        if upper in SCRUBBED_DRIVER_ENV_KEYS:
            continue
        if any(upper.startswith(prefix) for prefix in _SCRUBBED_DRIVER_ENV_PREFIXES):
            continue
        out[k] = v
    return out
