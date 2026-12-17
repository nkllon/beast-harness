"""beast-peer forwards an MCP config's op:// credential reference to the proxy safely.

The ref is non-secret, but it decides which secret the proxy fetches and the URL decides
where the bearer goes, so the two must come from the same config entry.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "ops" / "agent-guidance" / "beast_peer.py"
_spec = importlib.util.spec_from_file_location("beast_peer_proxy_env", CLI)
assert _spec and _spec.loader
beast_peer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(beast_peer)

REF = "op://vault/item/credential"
URL = "http://100.64.0.1:8127/mcp"
GEMINI, CLAUDE, KIRO = beast_peer.MCP_CONFIG_PATHS


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for name in ("BEAST_HARNESS_TOKEN_REF", "BEAST_HARNESS_TOKEN", "BEAST_HARNESS_URL"):
        monkeypatch.delenv(name, raising=False)
    return home


def _write(home: Path, raw: str, content: object) -> Path:
    path = home / raw.removeprefix("~/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def _entry(ref: object = REF, url: object = URL) -> dict:
    env = {"BEAST_HARNESS_TOKEN_REF": ref}
    if url is not None:
        env["BEAST_HARNESS_URL"] = url
    return {"mcpServers": {"beast-harness": {"command": "proxy", "env": env}}}


def test_forwards_ref_and_url_from_one_entry(home: Path) -> None:
    _write(home, CLAUDE, _entry())
    env = beast_peer._proxy_env()
    assert env is not None
    assert env["BEAST_HARNESS_TOKEN_REF"] == REF
    assert env["BEAST_HARNESS_URL"] == URL
    assert env["HOME"] == str(home)  # otherwise the hook's own environment


@pytest.mark.parametrize("name", ["BEAST_HARNESS_TOKEN_REF", "BEAST_HARNESS_TOKEN"])
def test_shell_credential_wins(home: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _write(home, CLAUDE, _entry())
    monkeypatch.setenv(name, "set-in-shell")
    assert beast_peer._proxy_env() is None


def test_never_pairs_config_ref_with_a_different_shell_url(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(home, CLAUDE, _entry())
    monkeypatch.setenv("BEAST_HARNESS_URL", "http://127.0.0.1:9/mcp")
    assert beast_peer._proxy_env() is None


def test_shell_url_without_config_url_is_not_paired(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(home, CLAUDE, _entry(url=None))
    monkeypatch.setenv("BEAST_HARNESS_URL", "http://127.0.0.1:9/mcp")
    assert beast_peer._proxy_env() is None


def test_matching_shell_url_is_fine(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(home, CLAUDE, _entry())
    monkeypatch.setenv("BEAST_HARNESS_URL", URL)
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_URL"] == URL


def test_blank_shell_url_with_no_config_url_leaves_proxy_default(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(home, CLAUDE, _entry(url=None))
    monkeypatch.setenv("BEAST_HARNESS_URL", "   ")
    env = beast_peer._proxy_env()
    assert env is not None and "BEAST_HARNESS_URL" not in env


@pytest.mark.parametrize(
    "content",
    [
        {"mcpServers": ["beast-harness"]},
        {"mcpServers": "beast-harness"},
        {"mcpServers": {"beast-harness": ["env"]}},
        {"mcpServers": {"beast-harness": {"env": "x"}}},
        ["not", "a", "dict"],
        "{not json",
        "[" * 100_000,
        _entry(ref="vault/item/credential"),
        _entry(ref="op://"),
        _entry(ref="op://vault/item"),
        _entry(ref=7),
        _entry(url="file:///etc/passwd"),
        _entry(url=["http://x"]),
        _entry(ref="op://vault/item/cred\u0000ential"),
        _entry(url="http://h\u0000ost/mcp"),
        _entry(url="http://host/mc p"),
        _entry(ref="op://vault/item/cred\nential"),
        _entry(ref="op://vault/item/cred\ud800"),
        _entry(url="http://host/mcp\ud800"),
    ],
)
def test_malformed_first_config_falls_through_to_the_next(home: Path, content: object) -> None:
    _write(home, GEMINI, content)
    _write(home, KIRO, _entry(ref="op://vault/kiro/credential"))
    env = beast_peer._proxy_env()
    assert env is not None
    assert env["BEAST_HARNESS_TOKEN_REF"] == "op://vault/kiro/credential"
    subprocess.run([sys.executable, "-c", "0"], env=env, check=True)  # Popen accepts it


def test_first_valid_config_wins(home: Path) -> None:
    _write(home, GEMINI, _entry(ref="op://vault/gemini/credential"))
    _write(home, CLAUDE, _entry(ref="op://vault/claude/credential"))
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_TOKEN_REF"] == "op://vault/gemini/credential"


def test_no_config_means_inherit(home: Path) -> None:
    assert beast_peer._proxy_env() is None


def test_fifo_config_does_not_block(home: Path) -> None:
    fifo = home / ".claude.json"
    os.mkfifo(fifo)
    _write(home, KIRO, _entry())
    env = beast_peer._proxy_env()  # would hang forever on a blocking open
    assert env is not None and env["BEAST_HARNESS_TOKEN_REF"] == REF


def test_oversized_config_is_skipped(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(beast_peer, "MCP_CONFIG_READ_LIMIT", 64)
    _write(home, CLAUDE, _entry())
    assert beast_peer._proxy_env() is None


def test_proxy_env_never_carries_a_bearer_from_config(home: Path) -> None:
    entry = _entry()
    entry["mcpServers"]["beast-harness"]["env"]["BEAST_HARNESS_TOKEN"] = "bearer-in-config"
    entry["mcpServers"]["beast-harness"]["env"]["OP_SERVICE_ACCOUNT_TOKEN"] = "sa-in-config"
    _write(home, CLAUDE, entry)
    env = beast_peer._proxy_env()
    assert env is not None
    assert "bearer-in-config" not in env.values()
    assert "sa-in-config" not in env.values()


def test_invalid_utf8_config_falls_through(home: Path) -> None:
    (home / ".gemini" / "config").mkdir(parents=True)
    (home / ".gemini" / "config" / "mcp_config.json").write_bytes(b"\xff\xfe{")
    _write(home, KIRO, _entry())
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_TOKEN_REF"] == REF


def test_symlinked_config_is_followed(home: Path, tmp_path: Path) -> None:
    real = tmp_path / "dotfiles" / "claude.json"
    real.parent.mkdir()
    real.write_text(json.dumps(_entry()))
    (home / ".claude.json").symlink_to(real)
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_TOKEN_REF"] == REF


def test_symlink_to_fifo_does_not_block(home: Path, tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    (home / ".claude.json").symlink_to(fifo)
    _write(home, KIRO, _entry())
    env = beast_peer._proxy_env()  # a blocking open would hang here
    assert env is not None and env["BEAST_HARNESS_TOKEN_REF"] == REF


def test_vault_and_item_names_may_contain_spaces(home: Path) -> None:
    _write(home, CLAUDE, _entry(ref="op://My Vault/Beast Harness/credential"))
    env = beast_peer._proxy_env()
    assert env is not None
    assert env["BEAST_HARNESS_TOKEN_REF"] == "op://My Vault/Beast Harness/credential"


def test_blank_shell_url_takes_config_url(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(home, CLAUDE, _entry())
    monkeypatch.setenv("BEAST_HARNESS_URL", "  ")
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_URL"] == URL


def test_shell_url_equal_after_strip_is_fine(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(home, CLAUDE, _entry())
    monkeypatch.setenv("BEAST_HARNESS_URL", f"  {URL}  ")
    env = beast_peer._proxy_env()
    assert env is not None and env["BEAST_HARNESS_URL"] == URL


def test_proxy_env_is_accepted_by_popen(home: Path) -> None:
    """Whatever _proxy_env returns must be a valid Popen env (no NUL, all str)."""
    _write(home, CLAUDE, _entry())
    env = beast_peer._proxy_env()
    assert env is not None
    out = subprocess.run(
        [sys.executable, "-c", "import os; print(os.environ['BEAST_HARNESS_TOKEN_REF'])"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == REF
