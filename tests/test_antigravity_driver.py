"""Async lifecycle, persistence, and cancellation tests for AntigravitySdkDriver."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from beast_harness.capability_graph import parse_and_validate_capability_ttl
from beast_harness.drivers.antigravity_driver import AntigravitySdkDriver
from beast_harness.ledger import SessionLedger
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate
from beast_harness.types import ExecutionPosture, HarnessError, RunState


def test_antigravity_capability_ttl_shacl_and_default_model(tmp_path: Path) -> None:
    drv = AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "test_key"}),
        state_root=tmp_path / "agy",
    )
    eps = parse_and_validate_capability_ttl(drv.announce_capabilities_ttl()[0], alive=True)
    assert len(eps) == 1
    ep = eps[0]
    assert ep.endpoint_id == "antigravity-sdk"
    assert ep.models[0].model_family == "google"
    assert ep.models[0].model_identifier == "gemini-3.8-flash"
    assert {"background", "turn_timeout_seconds", "model", "thinking_effort"} <= set(
        ep.facets.keys()
    )

    cfg = drv.build_local_agent_config(
        workspace_path=None,
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={"thinking_effort": "medium"},
        api_key="sk-gem-test",
    )
    assert cfg.models is not None and len(cfg.models) >= 1
    assert cfg.models[0].name == "gemini-3.8-flash"
    assert cfg.api_key == "sk-gem-test"


@pytest.mark.asyncio
async def test_antigravity_async_lifecycle_followup_structured_and_cancel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from google import antigravity as agy

    captured_configs: list[Any] = []
    cancel_calls = {"count": 0}
    mode = {"behavior": "slow_ok"}

    class _FakeResponse:
        def __init__(self, *, text_val: str, structured_val: dict[str, Any] | None) -> None:
            self._text = text_val
            self._structured = structured_val
            self._cancelled = asyncio.Event()

        async def text(self) -> str:
            if mode["behavior"] == "sleep":
                await asyncio.sleep(30)
            elif mode["behavior"] == "slow_ok":
                await asyncio.sleep(0.15)
            return self._text

        async def structured_output(self) -> dict[str, Any] | None:
            return self._structured

        async def cancel(self) -> None:
            cancel_calls["count"] += 1
            self._cancelled.set()

    class _FakeAgent:
        def __init__(self, *, config: Any) -> None:
            self._config = config
            captured_configs.append(config)
            self.conversation_id = config.conversation_id or "11111111-2222-3333-4444-555555555555"

        async def __aenter__(self) -> _FakeAgent:
            return self

        async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            return None

        async def chat(self, prompt: str) -> _FakeResponse:
            if self._config.conversation_id:
                return _FakeResponse(text_val="AGY_FOLLOWUP_OK", structured_val=None)
            return _FakeResponse(
                text_val="AGY_INITIAL_OK",
                structured_val={"summary": "clean", "blocking": False},
            )

    monkeypatch.setattr(agy, "Agent", _FakeAgent)

    state_root = tmp_path / "agy_state"
    drv = AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "test_gemini_key"}),
        state_root=state_root,
    )
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "worktrees"),
        drivers=[drv],
    )

    rec = await substrate.start(
        prompt="Review this module.",
        target_endpoint_id="antigravity-sdk",
        posture=ExecutionPosture.OBSERVE_ONLY,
        facets={
            "background": True,
            "structured_output_schema": {
                "title": "AgyVerdict",
                "type": "object",
                "properties": {
                    "summary": {"type": "string"},
                    "blocking": {"type": "boolean"},
                },
                "required": ["summary", "blocking"],
            },
        },
    )
    assert rec.status == RunState.RUNNING

    # Reject follow-up while active run is executing
    with pytest.raises(HarnessError, match="still executing"):
        await substrate.send(session_id=rec.session_id, prompt="Too early")

    done = await substrate.wait(rec.session_id, timeout_seconds=5.0)
    assert done.status == RunState.FINISHED
    assert done.answer == "AGY_INITIAL_OK"
    assert done.structured_output == {"summary": "clean", "blocking": False}

    # Initial config must have absolute app_data_dir under state_root and unset default model
    first_cfg = captured_configs[0]
    assert first_cfg.app_data_dir == str((state_root / "app_data").resolve())
    assert first_cfg.conversation_id is None
    assert first_cfg.model is None

    # Follow-up must reuse real captured conversation_id and same save_dir
    fu = await substrate.send(
        session_id=done.session_id,
        prompt="Follow-up question",
        facets={"background": False},
    )
    assert fu.status == RunState.FINISHED
    assert fu.answer == "AGY_FOLLOWUP_OK"
    second_cfg = captured_configs[1]
    assert second_cfg.conversation_id == "11111111-2222-3333-4444-555555555555"
    assert second_cfg.save_dir == first_cfg.save_dir

    # Cancel a sleeping turn
    mode["behavior"] = "sleep"
    sleeping = await substrate.start(
        prompt="Long task",
        target_endpoint_id="antigravity-sdk",
        facets={"background": True},
    )
    await asyncio.sleep(0.05)
    cancelled = await substrate.cancel(sleeping.session_id)
    assert cancelled.status == RunState.CANCELLED
    assert cancel_calls["count"] >= 1
