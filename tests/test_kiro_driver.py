"""Unit and substrate-routing tests for KiroCliDriver."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from beast_harness.capability_graph import parse_and_validate_capability_ttl
from beast_harness.drivers.kiro_driver import KiroCliDriver
from beast_harness.ledger import SessionLedger
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.secrets import EnvSecretProvider, OnePasswordSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.types import (
    BH_NS,
    DiscoveryQuery,
    ExecutionPosture,
    HarnessError,
    RunState,
)


def _write_fake_kiro(tmp_path: Path) -> Path:
    script = tmp_path / "fake_kiro.py"
    script.write_text(
        """\
import json
import os
import sys
import time

args = sys.argv[1:]
mode_env = os.environ.get("FAKE_KIRO_BEHAVIOR", "ok")
capture_path = os.environ.get("FAKE_KIRO_CAPTURE")
if capture_path:
    with open(capture_path, "a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "argv": args,
                    "cwd": os.getcwd(),
                    "kiro_api_key": os.environ.get("KIRO_API_KEY"),
                    "xdg_data_home": os.environ.get("XDG_DATA_HOME"),
                    "xdg_config_home": os.environ.get("XDG_CONFIG_HOME"),
                    "xdg_cache_home": os.environ.get("XDG_CACHE_HOME"),
                }
            )
            + "\\n"
        )

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

emit({"type": "runStarted", "data": {"payloadSchema": "acp", "engine": "v3"}})
session_id = "sess_fake_kiro_1234"
if "--resume-id" in args:
    idx = args.index("--resume-id")
    session_id = args[idx + 1]
emit({"type": "sandboxStatus", "data": {"sessionId": session_id, "status": "disabled"}})

if mode_env == "sleep":
    time.sleep(30)
    sys.exit(0)

if mode_env == "slow_ok":
    time.sleep(0.4)

emit(
    {
        "type": "sessionUpdate",
        "data": {
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "tc_1",
                "title": "Read File",
                "kind": "read",
            },
        },
    }
)
emit(
    {
        "type": "sessionUpdate",
        "data": {
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc_1",
                "title": "Read File",
                "status": "completed",
            },
        },
    }
)
emit(
    {
        "type": "sessionUpdate",
        "data": {
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "KIRO_CHUNK"},
            },
        },
    }
)
emit(
    {
        "type": "metadata",
        "data": {
            "sessionId": session_id,
            "turnDurationMs": 120,
            "meteringUsage": [{"value": 0.05, "unit": "credit"}],
        },
    }
)

if mode_env == "error":
    emit(
        {
            "type": "runFinished",
            "data": {
                "sessionId": session_id,
                "status": "failed",
                "error": {"message": "synthetic kiro failure"},
            },
        }
    )
    sys.exit(1)

reply_text = "FOLLOWUP_OK" if "--resume-id" in args else "INITIAL_OK"
emit(
    {
        "type": "runFinished",
        "data": {
            "sessionId": session_id,
            "status": "success",
            "stopReason": "end_turn",
            "finalText": reply_text,
            "finalTextTruncated": False,
        },
    }
)
""",
        encoding="utf-8",
    )
    return script


def test_kiro_capability_ttl_shacl_valid(tmp_path: Path) -> None:
    drv = KiroCliDriver(secrets=EnvSecretProvider({}), state_root=tmp_path / "kiro")
    ttls = drv.announce_capabilities_ttl()
    assert len(ttls) == 1
    eps = parse_and_validate_capability_ttl(ttls[0], alive=True)
    assert len(eps) == 1
    ep = eps[0]
    assert ep.endpoint_id == "kiro-cli"
    assert ep.driver_id == "kiro-cli"
    assert ep.default_posture == ExecutionPosture.OBSERVE_ONLY
    assert set(ep.supported_postures) == {
        ExecutionPosture.OBSERVE_ONLY,
        ExecutionPosture.PROPOSE_DIFF,
    }
    assert f"{BH_NS}LocalDetachedWorktree" in ep.capabilities
    assert f"{BH_NS}ReadOnlyPolicyHook" in ep.capabilities
    assert f"{BH_NS}FollowUpRunQueue" in ep.capabilities
    assert f"{BH_NS}ThinkingEffortControl" in ep.capabilities
    assert f"{BH_NS}VerifiableToolAuditStream" in ep.capabilities
    assert ep.models[0].model_family == "kiro"
    assert ep.models[0].model_identifier == "auto"
    assert ep.models[0].context_window_tokens == 1000000
    assert {"model", "reasoning_effort", "mode", "agent", "background", "turn_timeout_seconds"} <= (
        set(ep.facets.keys())
    )


def test_kiro_is_available_truth_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    kiro_exe = fake_bin / "kiro-cli"
    kiro_exe.write_text("#!/bin/sh\necho kiro-cli 3.8.2\n", encoding="utf-8")
    kiro_exe.chmod(0o755)
    op_exe = fake_bin / "op"
    op_exe.write_text("#!/bin/sh\necho op\n", encoding="utf-8")
    op_exe.chmod(0o755)

    # Missing binary -> False
    drv_missing = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_test"}),
        state_root=tmp_path / "k1",
        base_env={"PATH": str(tmp_path / "empty")},
    )
    assert drv_missing.is_available() is False

    # Binary present, no secret, allow_cli_login=False -> False
    drv_no_secret = KiroCliDriver(
        secrets=EnvSecretProvider({}),
        state_root=tmp_path / "k2",
        base_env={"PATH": str(fake_bin)},
        allow_cli_login=False,
    )
    assert drv_no_secret.is_available() is False

    # Binary present, EnvSecretProvider has KIRO_API_KEY -> True
    drv_env_secret = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_test"}),
        state_root=tmp_path / "k3",
        base_env={"PATH": str(fake_bin)},
    )
    assert drv_env_secret.is_available() is True

    # Binary present, OnePasswordSecretProvider has KIRO_API_KEY ref + token -> True
    monkeypatch.setenv("PATH", str(fake_bin))
    op_provider = OnePasswordSecretProvider(
        {"KIRO_API_KEY": "op://energration/item123/password"},
        service_account_token="ops_test_token",
        op_binary=str(op_exe),
    )
    drv_op = KiroCliDriver(
        secrets=op_provider,
        state_root=tmp_path / "k4",
        base_env={"PATH": str(fake_bin)},
    )
    assert drv_op.is_available() is True

    # Binary present, no secret, allow_cli_login=True -> True
    drv_login = KiroCliDriver(
        secrets=EnvSecretProvider({}),
        state_root=tmp_path / "k5",
        base_env={"PATH": str(fake_bin)},
        allow_cli_login=True,
    )
    assert drv_login.is_available() is True


@pytest.mark.asyncio
async def test_kiro_driver_async_lifecycle_followup_and_flags(tmp_path: Path) -> None:
    fake_script = _write_fake_kiro(tmp_path)
    capture_file = tmp_path / "captures.jsonl"
    state_root = tmp_path / "kiro_state"

    drv = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_live_test"}),
        state_root=state_root,
        cli_cmd=[sys.executable, str(fake_script)],
        base_env={
            "PATH": str(Path(sys.executable).parent),
            "FAKE_KIRO_CAPTURE": str(capture_file),
            "FAKE_KIRO_BEHAVIOR": "slow_ok",
        },
    )
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "worktrees"),
        drivers=[drv],
    )

    # Route by excluding openai & anthropic
    rec = await substrate.start(
        prompt="Inspect this module.",
        selection=DiscoveryQuery(exclude_model_families=("openai", "anthropic")),
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={
            "model": "amazon-ergo",
            "reasoning_effort": "high",
            "mode": "default",
            "agent": "semantic_reviewer",
            "background": True,
        },
    )
    assert rec.endpoint_id == "kiro-cli"
    assert rec.status == RunState.RUNNING

    # Reject follow-up while active run is still executing
    with pytest.raises(HarnessError, match="still executing"):
        await substrate.send(session_id=rec.session_id, prompt="Premature follow-up")

    # Wait for completion
    done = await substrate.wait(rec.session_id, timeout_seconds=10.0)
    assert done.status == RunState.FINISHED
    assert done.answer == "INITIAL_OK"
    assert done.audit_digest is not None
    assert any(ev.get("type") == "tool_call" for ev in done.audit_events)
    assert any(ev.get("type") == "tool_call_update" for ev in done.audit_events)

    # Follow-up after completion passes real Kiro sessionId to --resume-id
    fu = await substrate.send(
        session_id=done.session_id,
        prompt="Follow-up question",
        facets={"background": False},
    )
    assert fu.status == RunState.FINISHED
    assert fu.answer == "FOLLOWUP_OK"

    captures: list[dict[str, Any]] = [
        json.loads(line) for line in capture_file.read_text(encoding="utf-8").splitlines()
    ]
    assert len(captures) == 2

    first = captures[0]
    assert first["kiro_api_key"] == "ksk_live_test"
    assert first["xdg_data_home"] == str(state_root / "xdg_data")
    assert first["xdg_config_home"] == str(state_root / "xdg_config")
    assert first["xdg_cache_home"] == str(state_root / "xdg_cache")
    assert "--trust-tools=fs_read,grep,glob" in first["argv"]
    assert "--model" in first["argv"] and "amazon-ergo" in first["argv"]
    assert "--effort" in first["argv"] and "high" in first["argv"]
    assert "--mode" in first["argv"] and "default" in first["argv"]
    assert "--agent" in first["argv"] and "semantic_reviewer" in first["argv"]
    assert "--resume-id" not in first["argv"]

    second = captures[1]
    assert "--resume-id" in second["argv"]
    resume_idx = second["argv"].index("--resume-id")
    assert second["argv"][resume_idx + 1] == "sess_fake_kiro_1234"


@pytest.mark.asyncio
async def test_kiro_driver_propose_diff_and_cancel(tmp_path: Path) -> None:
    fake_script = _write_fake_kiro(tmp_path)
    capture_file = tmp_path / "propose_capture.jsonl"

    drv_write = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_write_test"}),
        state_root=tmp_path / "kiro_write",
        cli_cmd=[sys.executable, str(fake_script)],
        base_env={
            "PATH": str(Path(sys.executable).parent),
            "FAKE_KIRO_CAPTURE": str(capture_file),
            "FAKE_KIRO_BEHAVIOR": "ok",
        },
    )
    substrate_write = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "write.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt_write"),
        drivers=[drv_write],
    )
    done = await substrate_write.start(
        prompt="Propose a patch.",
        posture=ExecutionPosture.PROPOSE_DIFF,
        facets={"background": False},
    )
    assert done.status == RunState.FINISHED
    cap = json.loads(capture_file.read_text(encoding="utf-8").strip())
    assert "--trust-tools=fs_read,fs_write,grep,glob" in cap["argv"]

    # Cancel a sleeping subprocess
    drv_sleep = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_sleep_test"}),
        state_root=tmp_path / "kiro_sleep",
        cli_cmd=[sys.executable, str(fake_script)],
        base_env={
            "PATH": str(Path(sys.executable).parent),
            "FAKE_KIRO_BEHAVIOR": "sleep",
        },
    )
    substrate_sleep = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sleep.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt_sleep"),
        drivers=[drv_sleep],
    )
    running = await substrate_sleep.start(prompt="Long task", facets={"background": True})
    assert running.status == RunState.RUNNING
    cancelled = await substrate_sleep.cancel(running.session_id)
    assert cancelled.status == RunState.CANCELLED


def test_kiro_driver_seeds_privacy_opt_out_settings(tmp_path: Path) -> None:
    state_root = tmp_path / "kiro_privacy"
    drv = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_privacy_test"}),
        state_root=state_root,
        base_env={"PATH": "/usr/bin"},
    )
    env = drv._build_env()
    assert env["HOME"] == str(state_root / "home")
    cli_json = state_root / "home" / ".kiro" / "settings" / "cli.json"
    assert cli_json.is_file()
    settings = json.loads(cli_json.read_text(encoding="utf-8"))
    assert settings["codeWhisperer.shareCodeWhispererContentWithAWS"] is False
    assert settings["telemetry.enabled"] is False

    # Preserve unrelated keys in isolated state_root/home while never touching caller's host HOME
    custom_home = tmp_path / "custom_home"
    custom_home.mkdir()
    custom_state = tmp_path / "kiro_custom"
    iso_settings_dir = custom_state / "home" / ".kiro" / "settings"
    iso_settings_dir.mkdir(parents=True)
    iso_cli_json = iso_settings_dir / "cli.json"
    iso_cli_json.write_text(
        json.dumps({"chat.historyMode": "session", "telemetry.enabled": True}),
        encoding="utf-8",
    )
    drv_custom = KiroCliDriver(
        secrets=EnvSecretProvider({"KIRO_API_KEY": "ksk_privacy_test"}),
        state_root=custom_state,
        base_env={"PATH": "/usr/bin", "HOME": str(custom_home)},
    )
    env_custom = drv_custom._build_env()
    assert env_custom["HOME"] == str(custom_state / "home")
    assert not (custom_home / ".kiro").exists()
    merged = json.loads(iso_cli_json.read_text(encoding="utf-8"))
    assert merged["chat.historyMode"] == "session"
    assert merged["codeWhisperer.shareCodeWhispererContentWithAWS"] is False
    assert merged["telemetry.enabled"] is False


# --- ObserveOnly: no shell, so the harness supplies the pinned diff -------------------------


def _git(repo: Path, *args: str) -> str:
    import subprocess

    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(repo),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
        },
    ).stdout.strip()


@pytest.mark.asyncio
async def test_pinned_diff_written_before_lock_is_named_in_prompt(tmp_path: Path) -> None:
    import stat as stat_mod

    from beast_harness import ref_verifier
    from beast_harness.drivers import kiro_driver

    repo = tmp_path / "wt"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "a.txt").write_text("one\ntwo\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "head")
    head = _git(repo, "rev-parse", "HEAD")

    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(repo)}
    assert ref_verifier.write_pinned_diff(repo, base, head, env)
    diff_path = repo / ref_verifier.PINNED_DIFF_RELPATH
    assert "+two" in diff_path.read_text(encoding="utf-8")
    assert _git(repo, "status", "--porcelain") == "", "artifact is excluded from git status"

    # Lock the worktree read-only, as ObserveOnly does: the note still works.
    write_bits = stat_mod.S_IWUSR | stat_mod.S_IWGRP | stat_mod.S_IWOTH
    for p in (diff_path, diff_path.parent, repo):
        p.chmod(p.stat().st_mode & ~write_bits)
    try:
        note = await kiro_driver._pinned_diff_note(str(repo), base, head)
    finally:
        for p in (repo, diff_path.parent, diff_path):
            p.chmod(p.stat().st_mode | stat_mod.S_IWUSR)
    assert kiro_driver._PINNED_DIFF_RELPATH in note
    assert "a.txt" in note
    assert f"{base}..{head}" in note


@pytest.mark.asyncio
async def test_missing_pinned_diff_degrades_to_guidance(tmp_path: Path) -> None:
    from beast_harness import ref_verifier
    from beast_harness.drivers import kiro_driver

    assert not ref_verifier.write_pinned_diff(tmp_path, "a" * 40, "b" * 40, dict(os.environ))
    note = await kiro_driver._pinned_diff_note(str(tmp_path), "a" * 40, "b" * 40)
    assert "PINNED DIFF UNAVAILABLE" in note


def test_observe_guardrail_names_the_tools_and_the_missing_shell() -> None:
    from beast_harness.drivers import kiro_driver

    guard = kiro_driver._OBSERVE_GUARDRAIL
    for tool in kiro_driver._OBSERVE_TRUST_TOOLS.split(","):
        assert tool in guard
    assert "not available" in guard and "execute_bash" in guard
