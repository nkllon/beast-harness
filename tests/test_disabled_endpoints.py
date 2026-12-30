from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from beast_harness.capability_graph import parse_and_validate_capability_ttl
from beast_harness.drivers.antigravity_driver import AntigravitySdkDriver
from beast_harness.ledger import SessionLedger
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.secrets import EnvSecretProvider
from beast_harness.substrate import HarnessSubstrate, parse_disabled_endpoints
from beast_harness.telemetry import render_prometheus_metrics
from beast_harness.types import (
    DiscoveryQuery,
    EndpointDescriptor,
    ExecutionPosture,
    NoMatchingEndpointError,
)

REMOTE_ID = "remote-reviewer"


def _driver(tmp_path: Path) -> AntigravitySdkDriver:
    return AntigravitySdkDriver(
        secrets=EnvSecretProvider({"GEMINI_API_KEY": "test_gemini_key"}),
        state_root=tmp_path / "agy",
    )


def _substrate(tmp_path: Path, raw: str, **extra: Any) -> HarnessSubstrate:
    return HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "worktrees"),
        drivers=[_driver(tmp_path)],
        disabled_endpoints=parse_disabled_endpoints(raw),
        **extra,
    )


class _FakePeerDriver:
    driver_id = "beast-peer"

    def __init__(self, template: EndpointDescriptor) -> None:
        self._endpoint = template.model_copy(update={"endpoint_id": REMOTE_ID, "alive": True})

    def is_available(self) -> bool:
        return True

    def announce_capabilities_ttl(self) -> list[str]:
        return []

    async def discover_live_peer_endpoints(self) -> list[EndpointDescriptor]:
        return [self._endpoint]


def _template(tmp_path: Path) -> EndpointDescriptor:
    ttl = _driver(tmp_path).announce_capabilities_ttl()[0]
    return parse_and_validate_capability_ttl(ttl, alive=True)[0]


@pytest.mark.parametrize(
    ("raw", "disabled", "unknown"),
    [
        ("antigravity-sdk:cap", ["antigravity-sdk"], []),
        ("antigravity_sdk:cap", [], ["antigravity_sdk"]),
        ("Antigravity-SDK", ["antigravity-sdk"], []),
        ("  ANTIGRAVITY-sdk  : cap ", ["antigravity-sdk"], []),
        ("antigravity-sdk:cap reached, back in January", ["antigravity-sdk"], []),
        ("antigravity-sdk:cap, kiro_cli:x", ["antigravity-sdk"], ["kiro_cli"]),
        ("antigravity_sdk, antigravity-sdk", ["antigravity-sdk"], ["antigravity_sdk"]),
    ],
)
def test_disabled_and_unknown_are_reported_apart(
    tmp_path: Path, raw: str, disabled: list[str], unknown: list[str]
) -> None:
    sub = _substrate(tmp_path, raw)
    assert sorted(sub.disabled_endpoints) == disabled
    assert sorted(sub.unknown_disabled_endpoints) == unknown


def test_comma_in_reason_stays_one_entry() -> None:
    parsed = parse_disabled_endpoints("antigravity-sdk:cap reached, back in January")
    assert parsed == {"antigravity-sdk": "cap reached, back in January"}


@pytest.mark.asyncio
async def test_typo_is_not_reported_off_and_reviewer_stays_on(tmp_path: Path) -> None:
    sub = _substrate(tmp_path, "antigravity_sdk:cap")
    eps = await sub.discover(DiscoveryQuery(only_alive=False))
    agy = next(ep for ep in eps if ep.endpoint_id == "antigravity-sdk")
    assert agy.disabled_reason is None
    assert "antigravity-sdk" not in sub.disabled_endpoints


def test_unknown_names_are_logged_as_error_and_counted(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="beast_harness.substrate"):
        _substrate(tmp_path, "antigravity-sdk:cap, antigravity_sdk")
    assert any(
        r.levelno == logging.ERROR and "antigravity_sdk" in r.getMessage() for r in caplog.records
    )
    assert "beast_harness_unknown_disabled_endpoints 1" in render_prometheus_metrics()
    _substrate(tmp_path, "antigravity-sdk")
    assert "beast_harness_unknown_disabled_endpoints 0" in render_prometheus_metrics()


@pytest.mark.asyncio
async def test_disabled_remote_peer_is_not_chosen_automatically(tmp_path: Path) -> None:
    peer = _FakePeerDriver(_template(tmp_path))
    open_sub = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "a.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        beast_peer_driver=peer,  # type: ignore[arg-type]
    )
    assert [e.endpoint_id for e in await open_sub.discover()] == [REMOTE_ID]

    sub = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "b.db"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        beast_peer_driver=peer,  # type: ignore[arg-type]
        disabled_endpoints=parse_disabled_endpoints(f"{REMOTE_ID}:cap"),
    )
    assert await sub.discover() == []
    with pytest.raises(NoMatchingEndpointError):
        await sub.start(prompt="Review.", posture=ExecutionPosture.OBSERVE_ONLY)


@pytest.mark.asyncio
async def test_disabled_local_endpoint_not_chosen_with_only_alive_false(tmp_path: Path) -> None:
    sub = _substrate(tmp_path, "antigravity-sdk:cap")
    with pytest.raises(NoMatchingEndpointError):
        await sub.start(
            prompt="Review.",
            selection=DiscoveryQuery(only_alive=False),
            posture=ExecutionPosture.OBSERVE_ONLY,
        )
