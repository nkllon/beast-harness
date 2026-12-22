"""Tests for per-conversation peer addresses, passive inbox reads, and TTL expiry (#21)."""

from __future__ import annotations

import importlib.util
import re
import sqlite3
from pathlib import Path

import pytest

from beast_harness.peers import PeerError, PeerRegistry

_CLI_PATH = Path(__file__).resolve().parents[1] / "ops" / "agent-guidance" / "beast_peer.py"


def _load_cli():
    spec = importlib.util.spec_from_file_location("beast_peer_cli_3515", _CLI_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_per_conversation_peer_id_distinct_and_stable(tmp_path: Path, monkeypatch) -> None:
    cli = _load_cli()
    monkeypatch.delenv("BEAST_PEER_ID", raising=False)
    cwd = str(tmp_path / "eudorus")
    Path(cwd).mkdir()

    pid_a = cli.default_peer_id("claude-code", cwd, "conv-11111111")
    pid_b = cli.default_peer_id("claude-code", cwd, "conv-22222222")
    pid_a_resumed = cli.default_peer_id("claude-code", cwd, "conv-11111111")
    pid_legacy = cli.default_peer_id("claude-code", cwd, "")

    assert pid_a != pid_b
    assert pid_a == pid_a_resumed
    assert pid_a != pid_legacy
    wb_pattern = re.compile(r"^[a-z]+-[A-Za-z0-9._-]+-[0-9a-f]{8}$")
    assert wb_pattern.fullmatch(pid_a)
    assert wb_pattern.fullmatch(pid_b)
    assert wb_pattern.fullmatch(pid_legacy)


def test_passive_inbox_read_does_not_refresh_or_revive_expired_lease(tmp_path: Path) -> None:
    now = [1_000_000.0]
    reg = PeerRegistry(tmp_path / "peers.db", clock=lambda: now[0])

    sender = reg.register(peer_id="claude-eudorus-aaaaaaaa", family="claude-code", ttl_seconds=600)
    target = reg.register(
        peer_id="antigravity-eudorus-bbbbbbbb",
        family="antigravity",
        ttl_seconds=300,
        conversation_id="conv-bbbb-1234",
    )
    reg.notify(
        from_peer=sender["peer_id"],
        from_lease_id=sender["lease_id"],
        to_peer=target["peer_id"],
        url="https://github.com/energration/eudorus/issues/3515#issuecomment-1",
    )

    # Advance 100s (still live), passive read must NOT bump expires_at
    now[0] += 100.0
    passive = reg.inbox(
        peer_id=target["peer_id"], lease_id=target["lease_id"], refresh_lease=False
    )
    assert passive["lease_refreshed"] is False
    assert passive["expires_at"] == target["expires_at"]
    assert len(passive["doorbells"]) == 1

    # Advance past TTL (expired): passive read still succeeds without reviving the peer
    now[0] += 250.0
    assert all(p["peer_id"] != target["peer_id"] for p in reg.live_peers())
    expired_read = reg.inbox(
        peer_id=target["peer_id"], lease_id=target["lease_id"], refresh_lease=False
    )
    assert expired_read["lease_refreshed"] is False
    assert len(expired_read["doorbells"]) == 1
    assert all(p["peer_id"] != target["peer_id"] for p in reg.live_peers())

    # Active heartbeat read on an expired lease still fails closed
    with pytest.raises(PeerError, match="expired"):
        reg.inbox(peer_id=target["peer_id"], lease_id=target["lease_id"], refresh_lease=True)


def test_self_successor_rejected_and_conversation_metadata_exposed(tmp_path: Path) -> None:
    reg = PeerRegistry(tmp_path / "peers.db")
    with pytest.raises(PeerError, match="own successor"):
        reg.register(
            peer_id="claude-eudorus-11111111",
            family="claude-code",
            successor_peer_id="claude-eudorus-11111111",
        )
    res = reg.register(
        peer_id="claude-eudorus-11111111",
        family="claude-code",
        conversation_id="conv-xyz-1234",
        successor_peer_id="claude-eudorus-22222222",
    )
    assert res["conversation_id"] == "conv-xyz-1234"
    assert res["successor_peer_id"] == "claude-eudorus-22222222"
    live = reg.live_peers()
    assert live[0]["conversation_id"] == "conv-xyz-1234"
    assert live[0]["successor_peer_id"] == "claude-eudorus-22222222"


def test_unread_ttl_expiry_chain_and_prometheus_metrics(tmp_path: Path) -> None:
    now = [2_000_000.0]
    woken: list[str] = []
    reg = PeerRegistry(tmp_path / "peers.db", clock=lambda: now[0])
    reg.add_doorbell_listener(woken.append)

    sender = reg.register(peer_id="claude-sender-11111111", family="claude-code", ttl_seconds=3600)
    succ = reg.register(peer_id="agy-succ-22222222", family="antigravity", ttl_seconds=3600)
    target = reg.register(
        peer_id="agy-orig-33333333",
        family="antigravity",
        ttl_seconds=300,
        successor_peer_id=succ["peer_id"],
    )

    bell = reg.notify(
        from_peer=sender["peer_id"],
        from_lease_id=sender["lease_id"],
        to_peer=target["peer_id"],
        url="https://github.com/energration/eudorus/issues/3515#issuecomment-42",
    )
    did = bell["doorbell_id"]
    woken.clear()

    # Before TTL: nothing expires
    now[0] += 899.0
    assert reg.expire_unread_doorbells(unread_ttl_seconds=900) == []

    # Step 1: DeclaredSuccessor
    now[0] += 2.0
    step1 = reg.expire_unread_doorbells(unread_ttl_seconds=900)
    assert len(step1) == 1
    assert step1[0]["doorbell_id"] == did
    assert step1[0]["step"] == 1
    assert step1[0]["disposition"] == "DeclaredSuccessor"
    assert step1[0]["new_target"] == succ["peer_id"]
    assert woken == [succ["peer_id"]]

    # Step 2: ReturnToSender after another TTL
    woken.clear()
    now[0] += 901.0
    step2 = reg.expire_unread_doorbells(unread_ttl_seconds=900)
    assert len(step2) == 1
    assert step2[0]["step"] == 2
    assert step2[0]["disposition"] == "ReturnToSender"
    assert step2[0]["new_target"] == sender["peer_id"]
    assert woken == [sender["peer_id"]]

    # Step 3: LouBoard (terminal, new_target=None)
    woken.clear()
    now[0] += 901.0
    step3 = reg.expire_unread_doorbells(unread_ttl_seconds=900)
    assert len(step3) == 1
    assert step3[0]["step"] == 3
    assert step3[0]["disposition"] == "LouBoard"
    assert step3[0]["new_target"] is None
    assert woken == []

    # Terminal invariant: further sweeps are no-ops
    now[0] += 1800.0
    assert reg.expire_unread_doorbells(unread_ttl_seconds=900) == []

    metrics = "\n".join(reg.prometheus_lines())
    assert (
        'beast_harness_peer_doorbells_expired_total{disposition="DeclaredSuccessor"} 1' in metrics
    )
    assert 'beast_harness_peer_doorbells_expired_total{disposition="ReturnToSender"} 1' in metrics
    assert 'beast_harness_peer_doorbells_expired_total{disposition="LouBoard"} 1' in metrics
    assert "beast_harness_peer_doorbells_lou_board 1" in metrics


def test_legacy_sqlite_schema_migrates_cleanly(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        """
        CREATE TABLE harness_peers (
            peer_id TEXT PRIMARY KEY,
            family TEXT NOT NULL,
            label TEXT NOT NULL,
            lease_id TEXT NOT NULL,
            lease_generation INTEGER NOT NULL,
            ttl_seconds INTEGER NOT NULL,
            registered_at REAL NOT NULL,
            last_seen_at REAL NOT NULL,
            expires_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE harness_doorbells (
            doorbell_id TEXT PRIMARY KEY,
            to_peer TEXT NOT NULL,
            from_peer TEXT NOT NULL,
            from_family TEXT NOT NULL,
            from_lease_generation INTEGER NOT NULL,
            url TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at REAL NOT NULL,
            acked_at REAL
        )
        """
    )
    conn.commit()
    conn.close()

    reg = PeerRegistry(db)
    res = reg.register(
        peer_id="claude-migrated-12345678",
        family="claude-code",
        conversation_id="conv-migrated-1",
    )
    assert res["conversation_id"] == "conv-migrated-1"
