"""Published git ref verifier and ephemeral detached worktree manager."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from beast_harness.secrets import (
    ChainedSecretProvider,
    ensure_chained_secret_provider,
    scrub_driver_env,
)
from beast_harness.telemetry import (
    METRICS,
    get_current_trace_id,
    redact_secrets,
    sanitize_repo_url,
    start_span,
)
from beast_harness.types import (
    RefVerificationError,
    SecretProvider,
    VerifiedRepoRef,
    ensure_directory,
)

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")

# Harness artifact for reviewers that cannot run git (no shell in ObserveOnly): the pinned
# range's diff, written before the worktree is locked read-only.
PINNED_DIFF_RELPATH = ".beast-review/pinned.diff"
PINNED_DIFF_MAX_BYTES = 4 * 1024 * 1024


def write_pinned_diff(wt_dir: Path, base_sha: str, head_sha: str, env: dict[str, str]) -> bool:
    """Best effort: writes `git diff base..head` into the worktree. Returns whether it did."""
    cmd = [
        "git",
        "-C",
        str(wt_dir),
        "-c",
        "core.fsmonitor=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        base_sha,
        head_sha,
    ]
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            timeout=60.0,
            env={**env, "GIT_OPTIONAL_LOCKS": "0"},
        )
        if proc.returncode != 0:
            return False
        diff = proc.stdout
        if len(diff) > PINNED_DIFF_MAX_BYTES:
            diff = diff[:PINNED_DIFF_MAX_BYTES] + (
                b"\n\n[TRUNCATED by beast-harness: the diff exceeds "
                + str(PINNED_DIFF_MAX_BYTES).encode()
                + b" bytes; read the remaining changed files directly.]\n"
            )
        target = wt_dir / PINNED_DIFF_RELPATH
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(diff)
        # Keep it out of `git status` for reviewers that do have a shell.
        excl = subprocess.run(
            ["git", "-C", str(wt_dir), "rev-parse", "--git-path", "info/exclude"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30.0,
            env=env,
        )
        if excl.returncode == 0 and excl.stdout.strip():
            excl_path = Path(excl.stdout.strip())
            if not excl_path.is_absolute():
                excl_path = wt_dir / excl_path
            line = "/.beast-review/"
            existing = excl_path.read_text(encoding="utf-8") if excl_path.exists() else ""
            if line not in existing.splitlines():
                excl_path.parent.mkdir(parents=True, exist_ok=True)
                with excl_path.open("a", encoding="utf-8") as fh:
                    fh.write(
                        ("" if existing.endswith("\n") or not existing else "\n") + line + "\n"
                    )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)[^\s\"']+")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/@\s]+@)")
_MAX_STDERR_CHARS = 1500

_STALE_GIT_LOCK_NAMES: tuple[str, ...] = (
    "shallow.lock",
    "FETCH_HEAD.lock",
    "config.lock",
    "packed-refs.lock",
    "HEAD.lock",
)

_RECOVERABLE_CACHE_MARKERS: tuple[str, ...] = (
    "corrupt",
    "bad object",
    "shallow file has changed",
    "unable to create",
    ".lock",
    "not a git repository",
    "missing blob",
    "missing tree",
    "missing commit",
    "did not send all necessary objects",
    "index file corrupt",
)

_cache_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock_for_cache(cache_dir: Path) -> threading.Lock:
    key = str(cache_dir.resolve())
    with _locks_guard:
        lock = _cache_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _cache_locks[key] = lock
        return lock


@contextlib.contextmanager
def _cache_flock(cache_dir: Path) -> Iterator[None]:
    """Acquire both in-process threading.Lock and cross-process fcntl.flock for a bare cache."""
    ensure_directory(cache_dir.parent)
    lock_file = cache_dir.parent / f"{cache_dir.name}.lock"
    tlock = _lock_for_cache(cache_dir)
    with tlock, open(lock_file, "a+b") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _normalize_repo_cache_key(repo_url: str) -> str:
    """Normalize HTTPS repo URLs so `.git` and non-`.git` variants share one bare cache."""
    cleaned = repo_url.strip()
    if "://" not in cleaned:
        return cleaned.rstrip("/")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    path = parsed.path.rstrip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    return urlunsplit((scheme, netloc, path, "", ""))


def _validate_safe_git_token(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise RefVerificationError(f"{field_name} must be non-empty.")
    if cleaned.startswith("-"):
        raise RefVerificationError(
            f"Invalid {field_name}: leading '-' is forbidden (git option-injection guard)."
        )
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise RefVerificationError(
            f"Invalid {field_name}: whitespace and control characters are forbidden."
        )
    return cleaned


def _validate_safe_repo_url(repo_url: str) -> str:
    cleaned = _validate_safe_git_token(repo_url, field_name="repo_url")
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.username or parsed.password:
            raise RefVerificationError("Embedded userinfo credentials in repo_url are prohibited.")
        if parsed.scheme.lower() in {"http", "https"} and (parsed.query or parsed.fragment):
            raise RefVerificationError("Query strings and fragments in repo_url are prohibited.")
    return cleaned


def _display_url(url: str) -> str:
    return sanitize_repo_url(url)


def _sanitize_git_stderr(raw: str | bytes | None, secret_values: Sequence[str] = ()) -> str:
    if raw is None:
        return ""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    cleaned = text.strip()
    if not cleaned:
        return ""
    cleaned = redact_secrets(cleaned, secret_values)
    if len(cleaned) > _MAX_STDERR_CHARS:
        cleaned = f"...{cleaned[-_MAX_STDERR_CHARS:]}"
    return cleaned


def _classify_git_error(stderr: str, *, timed_out: bool = False) -> str:
    if timed_out:
        return "timeout"
    lowered = stderr.lower()
    if any(
        tok in lowered
        for tok in (
            "authentication failed",
            "could not read username",
            "could not read password",
            "invalid username or token",
            "permission denied",
            "terminal prompts disabled",
        )
    ) or re.search(r"\b(?:401|403)\b", lowered):
        return "auth_failed"
    if any(
        tok in lowered
        for tok in (
            "couldn't find remote ref",
            "not our ref",
            "remote ref does not exist",
            "no such ref",
            "repository not found",
        )
    ):
        return "ref_not_found"
    if ".lock" in lowered or "unable to create" in lowered or "shallow file has changed" in lowered:
        return "lock_contention"
    if any(
        tok in lowered
        for tok in (
            "corrupt",
            "bad object",
            "not a git repository",
            "missing blob",
            "missing tree",
            "missing commit",
            "did not send all necessary objects",
        )
    ):
        return "corrupt_cache"
    return "git_error"


def _is_recoverable_cache_error(stderr: str) -> bool:
    lowered = stderr.lower()
    return any(marker in lowered for marker in _RECOVERABLE_CACHE_MARKERS)


class PublishedRefVerifier:
    def __init__(
        self,
        worktree_root: Path | None = None,
        *,
        secrets: SecretProvider | ChainedSecretProvider | None = None,
    ) -> None:
        env_root = os.environ.get("BEAST_HARNESS_WORKTREE_ROOT", "").strip()
        default_root = (
            Path(env_root) if env_root else (Path.home() / ".beast-harness" / "worktrees")
        )
        self.worktree_root = Path(worktree_root) if worktree_root is not None else default_root
        self._secrets = ensure_chained_secret_provider(secrets) if secrets is not None else None

    def _git_env_and_secrets(self) -> tuple[dict[str, str], tuple[str, ...]]:
        env = scrub_driver_env(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        gh_token: str | None = None
        if self._secrets is not None and self._secrets.has_secret("GITHUB_TOKEN"):
            gh_token = self._secrets.get_secret("GITHUB_TOKEN")
        if not gh_token:
            gh_token = os.environ.get("GITHUB_TOKEN", "").strip() or None
        secret_values: list[str] = []
        if gh_token:
            secret_values.append(gh_token)
            if "GIT_CONFIG_COUNT" not in env:
                basic = base64.b64encode(f"x-access-token:{gh_token}".encode()).decode("ascii")
                secret_values.append(basic)
                env["GIT_CONFIG_COUNT"] = "1"
                env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
                env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
        return env, tuple(secret_values)

    def _git_env(self) -> dict[str, str]:
        env, _ = self._git_env_and_secrets()
        return env

    def _bare_cache_path(self, repo_url: str) -> Path:
        normalized = _normalize_repo_cache_key(repo_url)
        slug = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:20]
        return ensure_directory(self.worktree_root / ".bare-cache") / f"{slug}.git"

    def _clean_stale_locks(self, cache_dir: Path) -> None:
        if not cache_dir.exists():
            return
        for name in _STALE_GIT_LOCK_NAMES:
            lock_path = cache_dir / name
            if lock_path.exists():
                with contextlib.suppress(OSError):
                    lock_path.unlink()

    def _has_registered_worktree_dirs_locked(self, cache_dir: Path) -> bool:
        """Inspect `<cache_dir>/worktrees/*` directly without relying on `git`."""
        wt_admin_dir = cache_dir / "worktrees"
        if not wt_admin_dir.exists():
            return False
        if not wt_admin_dir.is_dir():
            return True
        try:
            entries = list(wt_admin_dir.iterdir())
        except OSError:
            return True
        for entry in entries:
            gitdir_file = entry / "gitdir"
            if not gitdir_file.is_file():
                # Fail closed if registration metadata is unreadable or malformed.
                return True
            try:
                raw_gitdir = gitdir_file.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return True
            if not raw_gitdir:
                return True
            gitdir_path = Path(raw_gitdir)
            if not gitdir_path.is_absolute():
                gitdir_path = (entry / gitdir_path).resolve()
            if gitdir_path.parent.exists():
                return True
        return False

    def _ensure_bare_cache_locked(self, cache_dir: Path, env: dict[str, str]) -> None:
        if (
            cache_dir.exists()
            and (cache_dir / "HEAD").exists()
            and (cache_dir / "objects").exists()
        ):
            return
        if cache_dir.exists():
            if self._has_registered_worktree_dirs_locked(cache_dir):
                raise RefVerificationError(
                    "Bare cache is corrupt while live linked worktrees still depend on it.",
                    trace_id=get_current_trace_id(),
                    error_reason="corrupt_cache_with_live_worktrees",
                )
            shutil.rmtree(cache_dir, ignore_errors=True)
        subprocess.run(
            ["git", "init", "--bare", "--", str(cache_dir)],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )

    def _bare_cache_dir(self, repo_url: str) -> Path:
        cache_dir = self._bare_cache_path(repo_url)
        env, _ = self._git_env_and_secrets()
        with _cache_flock(cache_dir):
            self._ensure_bare_cache_locked(cache_dir, env)
        return cache_dir

    def _has_live_worktrees_locked(self, cache_dir: Path, env: dict[str, str]) -> bool:
        if self._has_registered_worktree_dirs_locked(cache_dir):
            return True
        try:
            proc = subprocess.run(
                ["git", "--git-dir", str(cache_dir), "worktree", "list", "--porcelain"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10.0,
                env=env,
            )
        except (subprocess.TimeoutExpired, OSError):
            return True
        if proc.returncode != 0:
            wt_admin_dir = cache_dir / "worktrees"
            try:
                return wt_admin_dir.exists() and any(wt_admin_dir.iterdir())
            except OSError:
                return True
        resolved_cache = cache_dir.resolve()
        for line in proc.stdout.splitlines():
            if line.startswith("worktree "):
                wt_raw = line[len("worktree ") :].strip()
                if not wt_raw:
                    continue
                wt_path = Path(wt_raw)
                if wt_path.exists() and wt_path.resolve() != resolved_cache:
                    return True
        return False

    def _attempt_cache_recovery_locked(self, cache_dir: Path, env: dict[str, str]) -> bool:
        """Clean stale locks and rebuild a corrupt bare cache if no live worktrees depend on it.

        Returns True if the bare cache was actually deleted and rebuilt, False if only
        non-destructive cleanup (stale lock removal / worktree prune) was performed.
        """
        self._clean_stale_locks(cache_dir)
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            subprocess.run(
                ["git", "--git-dir", str(cache_dir), "worktree", "prune"],
                check=False,
                capture_output=True,
                text=True,
                timeout=15.0,
                env=env,
            )
        if self._has_live_worktrees_locked(cache_dir, env):
            return False
        shutil.rmtree(cache_dir, ignore_errors=True)
        self._ensure_bare_cache_locked(cache_dir, env)
        return True

    def _has_commit(self, cache_dir: Path, sha: str, env: dict[str, str] | None = None) -> bool:
        proc = subprocess.run(
            ["git", "--git-dir", str(cache_dir), "cat-file", "-e", f"{sha}^{{commit}}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10.0,
            env=env if env is not None else self._git_env(),
        )
        return proc.returncode == 0

    def _ls_remote(self, cleaned_url: str) -> tuple[dict[str, str], set[str]]:
        env, secret_values = self._git_env_and_secrets()
        with start_span("git_ls_remote", attributes={"repo_url": cleaned_url}) as span:
            try:
                proc = subprocess.run(
                    ["git", "-c", "protocol.version=2", "ls-remote", "--", cleaned_url],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    env=env,
                )
                span.set_attribute("exit_code", proc.returncode)
            except subprocess.TimeoutExpired as exc:
                stderr = _sanitize_git_stderr(exc.stderr, secret_values)
                span.set_error("RefVerificationError", "timeout")
                raise RefVerificationError(
                    f"Timed out querying remote refs for {_display_url(cleaned_url)!r}"
                    + (f" | stderr: {stderr}" if stderr else ""),
                    trace_id=get_current_trace_id(),
                    error_reason="timeout",
                ) from None
            except subprocess.CalledProcessError as exc:
                stderr = _sanitize_git_stderr(exc.stderr, secret_values)
                reason = _classify_git_error(stderr)
                span.set_attribute("exit_code", exc.returncode)
                span.set_error("RefVerificationError", reason)
                raise RefVerificationError(
                    f"Failed to query remote refs for {_display_url(cleaned_url)!r} "
                    f"(exit {exc.returncode}, reason={reason})"
                    + (f" | stderr: {stderr}" if stderr else ""),
                    trace_id=get_current_trace_id(),
                    error_reason=reason,
                ) from None
            except OSError as exc:
                span.set_error("RefVerificationError", "os_error")
                raise RefVerificationError(
                    f"Failed to query remote refs for {_display_url(cleaned_url)!r}: {exc}",
                    trace_id=get_current_trace_id(),
                    error_reason="os_error",
                ) from None

        refs_map: dict[str, str] = {}
        advertised_shas: set[str] = set()
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                sha, refname = parts[0].lower(), parts[1]
                refs_map[refname] = sha
                advertised_shas.add(sha)
        return refs_map, advertised_shas

    def _fetch_sha_locked(
        self,
        cache_dir: Path,
        cleaned_url: str,
        sha: str,
        *,
        env: dict[str, str],
        secret_values: Sequence[str],
        timeout: float = 120.0,
        allow_cache_hit: bool = True,
    ) -> bool:
        started = time.monotonic()
        with start_span(
            "git_fetch",
            attributes={"repo_url": cleaned_url, "ref": sha, "commit_sha": sha},
        ) as span:
            if allow_cache_hit and self._has_commit(cache_dir, sha, env=env):
                span.set_attribute("cache_hit", True)
                span.set_attribute("exit_code", 0)
                METRICS.inc_worktree_fetch(
                    result="cache_hit",
                    reason="ok",
                    duration_seconds=time.monotonic() - started,
                )
                return False

            self._clean_stale_locks(cache_dir)
            cmd = [
                "git",
                "-c",
                "protocol.version=2",
                "--git-dir",
                str(cache_dir),
                "fetch",
                "--depth=1",
                "--",
                cleaned_url,
                sha,
            ]
            recovered = False
            rebuilt = False
            for attempt in range(2):
                try:
                    proc = subprocess.run(
                        cmd,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        env=env,
                    )
                except subprocess.TimeoutExpired as exc:
                    stderr = _sanitize_git_stderr(exc.stderr, secret_values)
                    METRICS.inc_worktree_fetch(
                        result="error",
                        reason="timeout",
                        duration_seconds=time.monotonic() - started,
                    )
                    span.set_error("RefVerificationError", "timeout")
                    raise RefVerificationError(
                        f"Timed out fetching published commit {sha} from {cleaned_url!r} "
                        f"after {timeout:.0f}s" + (f" | stderr: {stderr}" if stderr else ""),
                        trace_id=get_current_trace_id(),
                        error_reason="timeout",
                    ) from None
                except OSError as exc:
                    METRICS.inc_worktree_fetch(
                        result="error",
                        reason="os_error",
                        duration_seconds=time.monotonic() - started,
                    )
                    span.set_error("RefVerificationError", "os_error")
                    raise RefVerificationError(
                        f"Failed to execute git fetch for {sha}: {exc}",
                        trace_id=get_current_trace_id(),
                        error_reason="os_error",
                    ) from None

                if proc.returncode == 0:
                    span.set_attribute("exit_code", 0)
                    span.set_attribute("cache_hit", False)
                    if recovered:
                        span.set_attribute("recovered", True)
                    METRICS.inc_worktree_fetch(
                        result="recovered" if recovered else "success",
                        reason="ok",
                        duration_seconds=time.monotonic() - started,
                    )
                    return rebuilt

                stderr = _sanitize_git_stderr(proc.stderr, secret_values)
                reason = _classify_git_error(stderr)
                if attempt == 0 and _is_recoverable_cache_error(stderr):
                    rebuilt = self._attempt_cache_recovery_locked(cache_dir, env)
                    recovered = True
                    continue

                span.set_attribute("exit_code", proc.returncode)
                span.set_error("RefVerificationError", reason)
                METRICS.inc_worktree_fetch(
                    result="error",
                    reason=reason,
                    duration_seconds=time.monotonic() - started,
                )
                raise RefVerificationError(
                    f"Failed to fetch published commit {sha} from {_display_url(cleaned_url)!r} "
                    f"(exit {proc.returncode}, reason={reason})"
                    + (f" | stderr: {stderr}" if stderr else ""),
                    trace_id=get_current_trace_id(),
                    error_reason=reason,
                )

        return rebuilt

    def _resolve_remote_sha(
        self,
        repo_url: str,
        ref: str,
        *,
        remote_refs: tuple[dict[str, str], set[str]] | None = None,
    ) -> str:
        cleaned_url = _validate_safe_repo_url(repo_url)
        cleaned_ref = _validate_safe_git_token(ref, field_name="ref")

        refs_map, advertised_shas = (
            remote_refs if remote_refs is not None else self._ls_remote(cleaned_url)
        )

        candidate_keys = (
            cleaned_ref,
            f"refs/heads/{cleaned_ref}",
            f"refs/tags/{cleaned_ref}^{{}}",
            f"refs/tags/{cleaned_ref}",
        )
        for key in candidate_keys:
            if key in refs_map:
                return refs_map[key]

        if _HEX40_RE.match(cleaned_ref):
            target_sha = cleaned_ref.lower()
            if target_sha in advertised_shas:
                return target_sha
            cache_dir = self._bare_cache_dir(cleaned_url)
            env, secret_values = self._git_env_and_secrets()
            with _cache_flock(cache_dir):
                self._ensure_bare_cache_locked(cache_dir, env)
                self._fetch_sha_locked(
                    cache_dir,
                    cleaned_url,
                    target_sha,
                    env=env,
                    secret_values=secret_values,
                    timeout=90.0,
                    allow_cache_hit=False,
                )
            return target_sha

        raise RefVerificationError(
            f"Reference {cleaned_ref!r} was not found on remote {_display_url(cleaned_url)!r}.",
            trace_id=get_current_trace_id(),
            error_reason="ref_not_found",
        )

    def verify_published_ref(
        self,
        repo_url: str,
        ref: str = "HEAD",
        *,
        base_ref: str | None = None,
    ) -> VerifiedRepoRef:
        cleaned_url = _validate_safe_repo_url(repo_url)
        cleaned_ref = _validate_safe_git_token(ref, field_name="ref")
        remote_refs = self._ls_remote(cleaned_url)
        commit_sha = self._resolve_remote_sha(cleaned_url, cleaned_ref, remote_refs=remote_refs)
        base_sha = (
            self._resolve_remote_sha(
                cleaned_url,
                _validate_safe_git_token(base_ref, field_name="base_ref"),
                remote_refs=remote_refs,
            )
            if base_ref
            else None
        )
        return VerifiedRepoRef(
            repo_url=cleaned_url,
            requested_ref=cleaned_ref,
            commit_sha=commit_sha,
            base_sha=base_sha,
        )

    def materialize_worktree(
        self,
        verified_ref: VerifiedRepoRef,
        *,
        session_id: str,
        writable: bool = False,
    ) -> VerifiedRepoRef:
        if session_id in {".", ".."} or not _SAFE_SESSION_RE.match(session_id):
            raise RefVerificationError(
                f"Unsafe session_id for worktree path: {session_id!r}",
                trace_id=get_current_trace_id(),
                error_reason="invalid_session_id",
            )

        cleaned_url = _validate_safe_repo_url(verified_ref.repo_url)
        cache_dir = self._bare_cache_dir(cleaned_url)

        shas_to_fetch = [verified_ref.commit_sha]
        if verified_ref.base_sha and verified_ref.base_sha != verified_ref.commit_sha:
            shas_to_fetch.append(verified_ref.base_sha)

        for sha in shas_to_fetch:
            if not _HEX40_RE.match(sha):
                raise RefVerificationError(
                    f"Verified commit SHA is invalid: {sha!r}",
                    trace_id=get_current_trace_id(),
                    error_reason="invalid_sha",
                )

        wt_parent = ensure_directory(self.worktree_root / "sessions").resolve()
        wt_dir = (wt_parent / session_id).resolve()
        if wt_dir.parent != wt_parent:
            raise RefVerificationError(
                f"Resolved worktree path {wt_dir} escaped sessions root {wt_parent}.",
                trace_id=get_current_trace_id(),
                error_reason="path_escape",
            )
        if wt_dir.exists():
            self.cleanup_worktree(wt_dir)

        env, secret_values = self._git_env_and_secrets()
        with start_span(
            "worktree_prepare",
            attributes={
                "session_id": session_id,
                "repo_url": cleaned_url,
                "commit_sha": verified_ref.commit_sha,
                "base_sha": verified_ref.base_sha,
            },
        ) as span:
            with _cache_flock(cache_dir):
                self._ensure_bare_cache_locked(cache_dir, env)
                for _pass in range(2):
                    rebuilt_any = False
                    for sha in shas_to_fetch:
                        if self._fetch_sha_locked(
                            cache_dir,
                            cleaned_url,
                            sha,
                            env=env,
                            secret_values=secret_values,
                            timeout=120.0,
                        ):
                            rebuilt_any = True
                    if not rebuilt_any:
                        break
                for sha in shas_to_fetch:
                    if not self._has_commit(cache_dir, sha, env):
                        raise RefVerificationError(
                            f"Required commit {sha} missing from bare cache after fetch "
                            f"for {_display_url(cleaned_url)!r}.",
                            trace_id=get_current_trace_id(),
                            error_reason="missing_object_after_fetch",
                        )

                wt_cmd = [
                    "git",
                    "--git-dir",
                    str(cache_dir),
                    "worktree",
                    "add",
                    "--detach",
                    str(wt_dir),
                    verified_ref.commit_sha,
                ]
                proc = subprocess.run(
                    wt_cmd,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=120.0,
                    env=env,
                )
                if proc.returncode != 0:
                    stderr = _sanitize_git_stderr(proc.stderr, secret_values)
                    if _is_recoverable_cache_error(stderr):
                        self._attempt_cache_recovery_locked(cache_dir, env)
                        for sha in shas_to_fetch:
                            self._fetch_sha_locked(
                                cache_dir,
                                cleaned_url,
                                sha,
                                env=env,
                                secret_values=secret_values,
                                timeout=120.0,
                            )
                        proc = subprocess.run(
                            wt_cmd,
                            check=False,
                            capture_output=True,
                            text=True,
                            timeout=120.0,
                            env=env,
                        )
                if proc.returncode != 0:
                    stderr = _sanitize_git_stderr(proc.stderr, secret_values)
                    reason = _classify_git_error(stderr)
                    span.set_attribute("exit_code", proc.returncode)
                    span.set_error("RefVerificationError", reason)
                    raise RefVerificationError(
                        f"Failed to materialize detached worktree for {verified_ref.commit_sha} "
                        f"(exit {proc.returncode}, reason={reason})"
                        + (f" | stderr: {stderr}" if stderr else ""),
                        trace_id=get_current_trace_id(),
                        error_reason=reason,
                    )
                span.set_attribute("exit_code", 0)

        if verified_ref.base_sha and verified_ref.base_sha != verified_ref.commit_sha:
            write_pinned_diff(wt_dir, verified_ref.base_sha, verified_ref.commit_sha, env)

        if not writable:
            write_bits = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
            for root, dirs, files in os.walk(wt_dir, topdown=False):
                root_path = Path(root)
                for fname in files:
                    fpath = root_path / fname
                    if not fpath.is_symlink():
                        fpath.chmod(fpath.stat().st_mode & ~write_bits)
                for dname in dirs:
                    dpath = root_path / dname
                    if not dpath.is_symlink():
                        dpath.chmod(dpath.stat().st_mode & ~write_bits)
            wt_dir.chmod(wt_dir.stat().st_mode & ~write_bits)

        return verified_ref.model_copy(update={"local_worktree_path": str(wt_dir)})

    def materialize_readonly_worktree(
        self,
        verified_ref: VerifiedRepoRef,
        *,
        session_id: str,
    ) -> VerifiedRepoRef:
        return self.materialize_worktree(verified_ref, session_id=session_id, writable=False)

    def cleanup_worktree(self, worktree_path: str | Path | None) -> None:
        if worktree_path is None:
            return
        wt_dir = Path(worktree_path).resolve()
        expected_parent = (self.worktree_root / "sessions").resolve()
        if wt_dir.parent != expected_parent:
            raise RefVerificationError(
                f"Refusing to delete path {wt_dir} outside sessions root {expected_parent}.",
                trace_id=get_current_trace_id(),
                error_reason="path_escape",
            )
        if not wt_dir.exists():
            return

        wt_dir.chmod(wt_dir.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
        for root, dirs, files in os.walk(wt_dir, topdown=True):
            root_path = Path(root)
            for dname in dirs:
                dpath = root_path / dname
                if not dpath.is_symlink():
                    dpath.chmod(dpath.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
            for fname in files:
                fpath = root_path / fname
                if not fpath.is_symlink():
                    fpath.chmod(fpath.stat().st_mode | stat.S_IWUSR | stat.S_IRUSR)

        shutil.rmtree(wt_dir, ignore_errors=False)

        bare_cache_root = self.worktree_root / ".bare-cache"
        if bare_cache_root.exists():
            env = self._git_env()
            for cache_repo in bare_cache_root.glob("*.git"):
                with _cache_flock(cache_repo):
                    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                        subprocess.run(
                            ["git", "--git-dir", str(cache_repo), "worktree", "prune"],
                            check=False,
                            capture_output=True,
                            timeout=15.0,
                            env=env,
                        )
