"""The isolated Claude transport uses SDK internals; run it against the real, pinned SDK (#22)."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import types
from pathlib import Path

import pytest

from beast_harness.drivers import claude_driver
from beast_harness.types import HarnessError


async def _allow(*_args):
    raise AssertionError("not called")


async def test_isolated_transport_starts_a_process_with_the_pinned_sdk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import claude_agent_sdk as cas

    monkeypatch.setenv("AMBIENT_SECRET", "must-not-leak")
    dump = tmp_path / "child.json"
    cli = tmp_path / "claude"
    cli.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"json.dump({{'argv': sys.argv, 'env': dict(os.environ)}}, open({str(dump)!r}, 'w'))\n"
        "print(json.dumps({'type': 'ready'}), flush=True)\n"
        "sys.stdin.read()\n"
    )
    cli.chmod(0o755)

    transport = claude_driver._build_isolated_claude_transport(
        "",
        cas.ClaudeAgentOptions(cli_path=str(cli), cwd=str(tmp_path), can_use_tool=_allow),
        base_env={"PATH": "/usr/bin:/bin", "ANTHROPIC_AUTH_TOKEN": "must-not-leak"},
    )
    await transport.connect()
    received = []
    try:
        async with asyncio.timeout(30):
            async for message in transport.read_messages():
                received.append(message)
                break
    finally:
        await transport.force_close()

    assert received == [{"type": "ready"}]
    child = json.loads(dump.read_text())
    assert "--permission-prompt-tool=stdio" in child["argv"]
    assert "AMBIENT_SECRET" not in child["env"]
    assert "ANTHROPIC_AUTH_TOKEN" not in child["env"]


def _patch_modules(monkeypatch: pytest.MonkeyPatch, modules: dict[str, types.ModuleType]) -> None:
    def fake_import(name: str):
        if name in modules:
            return modules[name]
        raise ModuleNotFoundError(f"No module named {name!r}", name=name)

    monkeypatch.setattr(importlib, "import_module", fake_import)


def test_validator_is_found_where_older_sdks_keep_it(monkeypatch: pytest.MonkeyPatch) -> None:
    older = types.ModuleType("claude_agent_sdk.types")
    older._configure_can_use_tool = lambda options: options
    _patch_modules(monkeypatch, {"claude_agent_sdk.types": older})
    assert claude_driver._sdk_configure_can_use_tool() is older._configure_can_use_tool


def test_missing_validator_refuses_to_start(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_modules(
        monkeypatch, {"claude_agent_sdk.types": types.ModuleType("claude_agent_sdk.types")}
    )
    with pytest.raises(HarnessError, match="cannot be enforced"):
        claude_driver._sdk_configure_can_use_tool()


def test_a_broken_sdk_dependency_is_not_mistaken_for_an_old_layout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_dependency(name: str):
        raise ModuleNotFoundError("No module named 'anyio'", name="anyio")

    monkeypatch.setattr(importlib, "import_module", missing_dependency)
    with pytest.raises(ModuleNotFoundError, match="anyio"):
        claude_driver._sdk_configure_can_use_tool()
