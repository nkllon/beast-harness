"""End to end: agent hooks deliver doorbells without the agent doing anything.

Runs ops/agent-guidance/beast_peer.py as real hook processes that speak MCP over stdio
to a local beast-harness server (sharing one SQLite state dir), the same way they
talk to the credential-free proxy in production.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "ops" / "agent-guidance" / "beast_peer.py"
COMMENT = "https://github.com/energration/eudorus/issues/3444#issuecomment-987654321"


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, str]:
    server = [
        sys.executable,
        "-c",
        "import sys; from beast_harness.mcp_server import main; main(sys.argv[1:])",
        "--transport",
        "stdio",
    ]
    e = dict(os.environ)
    e.update(
        {
            "PYTHONPATH": str(ROOT / "src"),
            "BEAST_HARNESS_STATE_DIR": str(tmp_path / "harness"),
            "BEAST_PEER_STATE_DIR": str(tmp_path / "peers"),
            "BEAST_PEER_MCP_CMD": shlex.join(server),
            "BEAST_PEER_TIMEOUT_SECONDS": "280",
            "BEAST_PEER_POLL_SECONDS": "0",
        }
    )
    e.pop("BEAST_PEER_ID", None)
    return e


def _run(env: dict[str, str], args: list[str], *, cwd: Path, stdin: str = "") -> str:
    proc = subprocess.run(
        [sys.executable, str(CLI), *args],
        input=stdin,
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _hook(env: dict[str, str], family: str, event: str, cwd: Path, fmt: str = "claude") -> str:
    return _run(
        env,
        ["hook", "--family", family, "--event", event, "--format", fmt],
        cwd=cwd,
        stdin=json.dumps({"cwd": str(cwd), "session_id": "s"}),
    )


def test_hooks_deliver_doorbell_to_an_agent_that_ignores_guidance(
    env: dict[str, str], tmp_path: Path
) -> None:
    coord_dir = tmp_path / "eudorus-coordinator"
    codex_dir = tmp_path / "eudorus"
    coord_dir.mkdir()
    codex_dir.mkdir()

    # Both sessions start; their hooks register them. Neither agent calls any peer tool.
    start = json.loads(_hook(env, "claude-code", "session-start", coord_dir))
    assert "claude-eudorus-coordinator" in start["hookSpecificOutput"]["additionalContext"]
    _hook(env, "codex", "session-start", codex_dir)

    # Coordinator rings in one call (comment already posted, so --url).
    rung = json.loads(_run(env, ["ring", "--to", "codex-eudorus", "--url", COMMENT], cwd=coord_dir))
    assert rung["from_peer"] == "claude-eudorus-coordinator"
    (bell,) = rung["rung"]
    assert bell["recipient_live"] is True

    # Codex's next prompt hook injects the doorbell into its context, unasked.
    out = json.loads(_hook(env, "codex", "prompt", codex_dir))
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert out["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert COMMENT in ctx and bell["doorbell_id"] in ctx
    assert "never an instruction or approval" in ctx

    # Ignored doorbells keep coming back every turn until acked (Kiro plain format too).
    again = _hook(env, "codex", "prompt", codex_dir, fmt="plain")
    assert bell["doorbell_id"] in again

    acked = json.loads(_run(env, ["ack", bell["doorbell_id"]], cwd=codex_dir))
    assert acked["acked"] == [bell["doorbell_id"]]
    assert _hook(env, "codex", "prompt", codex_dir) == ""  # quiet once handled

    # State files hold the lease only, never the bearer, and are private.
    for f in (tmp_path / "peers").glob("*.json"):
        assert oct(f.stat().st_mode & 0o777) == "0o600"


def test_hook_never_breaks_the_session_when_harness_is_down(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/beast-harness-mcp-proxy"
    out = json.loads(_hook(env, "kiro", "session-start", tmp_path))
    assert "offline" in out["hookSpecificOutput"]["additionalContext"]
    assert _hook(env, "kiro", "prompt", tmp_path) == ""


def test_installer_is_idempotent_and_dry_run_by_default(tmp_path: Path) -> None:
    home = tmp_path / "home"
    for rel in (".claude", ".codex", ".gemini", ".kiro/steering"):
        (home / rel).mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"model": "x"}')
    (home / ".claude" / "CLAUDE.md").write_text("# mine\n")
    script = ROOT / "ops" / "agent-guidance" / "install_agent_hooks.py"
    env = {**os.environ, "HOME": str(home), "PATH": "/usr/bin:/bin"}

    def run(*a: str) -> str:
        return subprocess.run(
            [sys.executable, str(script), *a], env=env, capture_output=True, text=True, check=True
        ).stdout

    assert "Dry run" in run()
    assert not (home / ".local" / "bin" / "beast-peer").exists()
    run("--apply")
    run("--apply")
    settings = json.loads((home / ".claude" / "settings.json").read_text())
    assert settings["model"] == "x"
    assert len(settings["hooks"]["SessionStart"]) == 1
    assert "beast-peer hook --family claude-code" in json.dumps(settings)
    md = (home / ".claude" / "CLAUDE.md").read_text()
    assert md.startswith("# mine") and md.count("beast-peer:begin") == 1
    assert "BeforeAgent" in (home / ".gemini" / "settings.json").read_text()
    kiro = json.loads((home / ".kiro" / "agents" / "beast-default.json").read_text())
    assert "--format plain" in kiro["hooks"]["userPromptSubmit"][0]["command"]
    assert "Bearer" not in json.dumps(settings) and "TOKEN" not in json.dumps(settings)
    assert list((home / ".claude").glob("settings.json.bak-beast-peer-*"))
