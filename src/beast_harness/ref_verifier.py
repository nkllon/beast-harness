"""Published git ref verifier and ephemeral detached worktree manager."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import stat
import subprocess
import threading
from pathlib import Path
from urllib.parse import urlsplit

from beast_harness.secrets import ChainedSecretProvider, ensure_chained_secret_provider
from beast_harness.types import (
    RefVerificationError,
    SecretProvider,
    VerifiedRepoRef,
    ensure_directory,
)

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")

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
    return cleaned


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

    def _git_env(self) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "OP_SERVICE_ACCOUNT_TOKEN",
                "OP_SERVICE_ACCOUNT_TOKEN_FILE",
                "BEAST_HARNESS_MCP_AUTH_TOKEN",
                "BEAST_HARNESS_MCP_AUTH_TOKEN_FILE",
            }
        }
        env["GIT_TERMINAL_PROMPT"] = "0"
        gh_token: str | None = None
        if self._secrets is not None and self._secrets.has_secret("GITHUB_TOKEN"):
            gh_token = self._secrets.get_secret("GITHUB_TOKEN")
        if not gh_token:
            gh_token = env.get("GITHUB_TOKEN", "").strip() or None
        if gh_token and "GIT_CONFIG_COUNT" not in env:
            basic = base64.b64encode(f"x-access-token:{gh_token}".encode()).decode("ascii")
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
        return env

    def _bare_cache_dir(self, repo_url: str) -> Path:
        slug = hashlib.sha256(repo_url.encode("utf-8")).hexdigest()[:20]
        cache_dir = ensure_directory(self.worktree_root / ".bare-cache") / f"{slug}.git"
        with _lock_for_cache(cache_dir):
            if not cache_dir.exists():
                subprocess.run(
                    ["git", "init", "--bare", "--", str(cache_dir)],
                    check=True,
                    capture_output=True,
                    text=True,
                    env=self._git_env(),
                )
        return cache_dir

    def _has_commit(self, cache_dir: Path, sha: str) -> bool:
        proc = subprocess.run(
            ["git", "--git-dir", str(cache_dir), "cat-file", "-e", f"{sha}^{{commit}}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10.0,
            env=self._git_env(),
        )
        return proc.returncode == 0

    def _ls_remote(self, cleaned_url: str) -> tuple[dict[str, str], set[str]]:
        try:
            proc = subprocess.run(
                ["git", "ls-remote", "--", cleaned_url],
                check=True,
                capture_output=True,
                text=True,
                timeout=30.0,
                env=self._git_env(),
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise RefVerificationError(
                f"Failed to query remote refs for {cleaned_url!r}: {exc}"
            ) from exc

        refs_map: dict[str, str] = {}
        advertised_shas: set[str] = set()
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                sha, refname = parts[0].lower(), parts[1]
                refs_map[refname] = sha
                advertised_shas.add(sha)
        return refs_map, advertised_shas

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
            with _lock_for_cache(cache_dir):
                fetch = subprocess.run(
                    [
                        "git",
                        "--git-dir",
                        str(cache_dir),
                        "fetch",
                        "--depth=1",
                        "--",
                        cleaned_url,
                        target_sha,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=90.0,
                    env=self._git_env(),
                )
            if fetch.returncode == 0:
                return target_sha
            raise RefVerificationError(
                f"Commit {target_sha} is not published or reachable on remote {cleaned_url!r}."
            )

        raise RefVerificationError(
            f"Reference {cleaned_ref!r} was not found on remote {cleaned_url!r}."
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
            raise RefVerificationError(f"Unsafe session_id for worktree path: {session_id!r}")

        cleaned_url = _validate_safe_repo_url(verified_ref.repo_url)
        cache_dir = self._bare_cache_dir(cleaned_url)

        shas_to_fetch = [verified_ref.commit_sha]
        if verified_ref.base_sha and verified_ref.base_sha != verified_ref.commit_sha:
            shas_to_fetch.append(verified_ref.base_sha)

        for sha in shas_to_fetch:
            if not _HEX40_RE.match(sha):
                raise RefVerificationError(f"Verified commit SHA is invalid: {sha!r}")

        wt_parent = ensure_directory(self.worktree_root / "sessions").resolve()
        wt_dir = (wt_parent / session_id).resolve()
        if wt_dir.parent != wt_parent:
            raise RefVerificationError(
                f"Resolved worktree path {wt_dir} escaped sessions root {wt_parent}."
            )
        if wt_dir.exists():
            self.cleanup_worktree(wt_dir)

        with _lock_for_cache(cache_dir):
            for sha in shas_to_fetch:
                if self._has_commit(cache_dir, sha):
                    continue
                try:
                    subprocess.run(
                        [
                            "git",
                            "--git-dir",
                            str(cache_dir),
                            "fetch",
                            "--depth=1",
                            "--",
                            cleaned_url,
                            sha,
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                        timeout=120.0,
                        env=self._git_env(),
                    )
                except subprocess.SubprocessError as exc:
                    raise RefVerificationError(
                        f"Failed to fetch published commit {sha}: {exc}"
                    ) from exc

            try:
                subprocess.run(
                    [
                        "git",
                        "--git-dir",
                        str(cache_dir),
                        "worktree",
                        "add",
                        "--detach",
                        str(wt_dir),
                        verified_ref.commit_sha,
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=120.0,
                    env=self._git_env(),
                )
            except subprocess.SubprocessError as exc:
                raise RefVerificationError(
                    f"Failed to materialize detached worktree for {verified_ref.commit_sha}: {exc}"
                ) from exc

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
                f"Refusing to delete path {wt_dir} outside sessions root {expected_parent}."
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
            for cache_repo in bare_cache_root.glob("*.git"):
                with _lock_for_cache(cache_repo):
                    subprocess.run(
                        ["git", "--git-dir", str(cache_repo), "worktree", "prune"],
                        check=False,
                        capture_output=True,
                        env=self._git_env(),
                    )
