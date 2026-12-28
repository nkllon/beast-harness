"""Tests for per-conversation peer addresses, passive inbox reads, and TTL expiry (#21)."""

from __future__ import annotations

import importlib.util
import re
import sqlite3
from pathlib import Path

import pytest

from beast_harness.peers import (
    MAX_UNACKED_PER_PEER,
    DoorbellPolicy,
    PeerError,
    PeerRegistry,
    _parse_iso_duration_seconds,
    load_doorbell_policy_from_model,
)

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


def test_a_conversation_keeps_its_id_in_every_directory(tmp_path: Path, monkeypatch) -> None:
    cli = _load_cli()
    monkeypatch.delenv("BEAST_PEER_ID", raising=False)
    main, worktree = tmp_path / "eudorus", tmp_path / "eudorus" / ".worktrees" / "fix"
    worktree.mkdir(parents=True)
    ids = {cli.default_peer_id("claude-code", str(d), "conv-1") for d in (main, worktree)}
    assert len(ids) == 1
    assert ids != {cli.default_peer_id("codex", str(main), "conv-1")}  # one family per id
    # Without a conversation id the directory still decides.
    assert cli.default_peer_id("codex", str(main)) != cli.default_peer_id("codex", str(worktree))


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

    # Omitting successor preserves it; passing "" explicitly clears it
    preserved = reg.register(peer_id="claude-eudorus-11111111", family="claude-code")
    assert preserved["successor_peer_id"] == "claude-eudorus-22222222"
    cleared = reg.register(
        peer_id="claude-eudorus-11111111", family="claude-code", successor_peer_id=""
    )
    assert cleared["successor_peer_id"] == ""


def test_unread_ttl_expiry_chain_and_prometheus_metrics(tmp_path: Path) -> None:
    now = [2_000_000.0]
    woken: list[str] = []
    policy = DoorbellPolicy(
        unread_ttl_seconds=900,
        disposition_order=("DeclaredSuccessor", "ReturnToSender", "LouBoard"),
        source="model",
    )
    reg = PeerRegistry(
        tmp_path / "peers.db", clock=lambda: now[0], policy_loader=lambda: policy
    )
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
    assert reg.expire_unread_doorbells() == []

    # Step 1: DeclaredSuccessor
    now[0] += 2.0
    step1 = reg.expire_unread_doorbells()
    assert len(step1) == 1
    assert step1[0]["doorbell_id"] == did
    assert step1[0]["step"] == 1
    assert step1[0]["disposition"] == "DeclaredSuccessor"
    assert step1[0]["new_target"] == succ["peer_id"]
    assert step1[0]["policy_source"] == "model"
    assert woken == [succ["peer_id"]]

    # Step 2: ReturnToSender after another TTL
    woken.clear()
    now[0] += 901.0
    step2 = reg.expire_unread_doorbells()
    assert len(step2) == 1
    assert step2[0]["step"] == 2
    assert step2[0]["disposition"] == "ReturnToSender"
    assert step2[0]["new_target"] == sender["peer_id"]
    assert woken == [sender["peer_id"]]

    # Step 3: LouBoard (terminal, new_target=None)
    woken.clear()
    now[0] += 901.0
    step3 = reg.expire_unread_doorbells()
    assert len(step3) == 1
    assert step3[0]["step"] == 3
    assert step3[0]["disposition"] == "LouBoard"
    assert step3[0]["new_target"] is None
    assert woken == []

    # Terminal invariant: further sweeps are no-ops
    now[0] += 1800.0
    assert reg.expire_unread_doorbells() == []

    metrics = "\n".join(reg.prometheus_lines())
    assert (
        'beast_harness_peer_doorbells_expired_total{disposition="DeclaredSuccessor"} 1' in metrics
    )
    assert 'beast_harness_peer_doorbells_expired_total{disposition="ReturnToSender"} 1' in metrics
    assert 'beast_harness_peer_doorbells_expired_total{disposition="LouBoard"} 1' in metrics
    assert "beast_harness_peer_doorbells_lou_board 1" in metrics
    assert 'beast_harness_peer_doorbell_policy_source{source="model"} 1' in metrics


def test_expiry_monotonic_never_routes_backward_to_senders_successor(tmp_path: Path) -> None:
    """Codex P2 #1: ReturnToSender (step 2) must advance to LouBoard (3), never step 1."""
    now = [3_000_000.0]
    policy = DoorbellPolicy(900, ("DeclaredSuccessor", "ReturnToSender", "LouBoard"), "fallback")
    reg = PeerRegistry(
        tmp_path / "peers.db", clock=lambda: now[0], policy_loader=lambda: policy
    )

    sender_succ = reg.register(
        peer_id="claude-ssucc-11111111", family="claude-code", ttl_seconds=3600
    )
    sender = reg.register(
        peer_id="claude-sender-22222222",
        family="claude-code",
        ttl_seconds=3600,
        successor_peer_id=sender_succ["peer_id"],
    )
    target = reg.register(peer_id="agy-nosucc-33333333", family="antigravity", ttl_seconds=300)

    reg.notify(
        from_peer=sender["peer_id"],
        from_lease_id=sender["lease_id"],
        to_peer=target["peer_id"],
        url="https://github.com/energration/eudorus/issues/3515#issuecomment-77",
    )

    # Target has no successor -> step 2 ReturnToSender
    now[0] += 901.0
    ev1 = reg.expire_unread_doorbells()
    assert len(ev1) == 1 and ev1[0]["step"] == 2 and ev1[0]["disposition"] == "ReturnToSender"

    # Sender has a live successor, but step 2 already ran -> must go to terminal LouBoard (step 3)
    now[0] += 901.0
    ev2 = reg.expire_unread_doorbells()
    assert len(ev2) == 1 and ev2[0]["step"] == 3 and ev2[0]["disposition"] == "LouBoard"
    assert ev2[0]["new_target"] is None
    reg.record_expiry_sweep_outcome("ok")
    reg.record_expiry_sweep_error()
    metrics = "\n".join(reg.prometheus_lines())
    assert 'beast_harness_peer_doorbell_policy_source{source="fallback"} 1' in metrics
    assert "beast_harness_peer_doorbell_policy_fallback_total 2" in metrics
    assert "beast_harness_peer_doorbell_expiry_sweep_errors_total 1" in metrics
    assert 'beast_harness_peer_expiry_sweeps_total{outcome="ok"} 1' in metrics
    assert 'beast_harness_peer_expiry_sweeps_total{outcome="error"} 1' in metrics
    assert "beast_harness_peer_expiry_sweep_last_success_timestamp_seconds 3001802.0" in metrics


def test_iso_duration_parser_and_policy_fallback() -> None:
    assert _parse_iso_duration_seconds("PT15M") == 900
    assert _parse_iso_duration_seconds("PT1H30M5S") == 5405
    with pytest.raises(PeerError):
        _parse_iso_duration_seconds("invalid")
    pol = load_doorbell_policy_from_model(timeout_seconds=0.1)
    assert pol.unread_ttl_seconds == 900
    assert pol.disposition_order == ("DeclaredSuccessor", "ReturnToSender", "LouBoard")
    assert pol.source == "fallback"


def test_expiry_respects_destination_inbox_capacity_cap(tmp_path: Path) -> None:
    """Codex P2 #2: rerouting never exceeds MAX_UNACKED_PER_PEER (100); falls through."""
    now = [4_000_000.0]
    policy = DoorbellPolicy(900, ("DeclaredSuccessor", "ReturnToSender", "LouBoard"), "model")
    reg = PeerRegistry(
        tmp_path / "peers.db", clock=lambda: now[0], policy_loader=lambda: policy
    )

    filler = reg.register(peer_id="codex-filler-11111111", family="codex", ttl_seconds=3600)
    sender = reg.register(peer_id="claude-sender-22222222", family="claude-code", ttl_seconds=300)
    succ = reg.register(peer_id="agy-full-33333333", family="antigravity", ttl_seconds=3600)
    target = reg.register(
        peer_id="agy-orig-44444444",
        family="antigravity",
        ttl_seconds=300,
        successor_peer_id=succ["peer_id"],
    )

    reg.notify(
        from_peer=sender["peer_id"],
        from_lease_id=sender["lease_id"],
        to_peer=target["peer_id"],
        url="https://github.com/energration/eudorus/issues/3515#issuecomment-9999",
    )

    # Advance 850s, then fill successor's inbox with 100 fresh (non-expired) bells
    now[0] += 850.0
    for i in range(MAX_UNACKED_PER_PEER):
        reg.notify(
            from_peer=filler["peer_id"],
            from_lease_id=filler["lease_id"],
            to_peer=succ["peer_id"],
            url=f"https://github.com/energration/eudorus/issues/3515#issuecomment-{1000 + i}",
        )

    # Advance 51s: target's bell is now 901s old (expired), successor has 100 fresh bells,
    # and sender's 300s lease expired -> must fall straight to LouBoard without overfilling succ
    now[0] += 51.0
    events = reg.expire_unread_doorbells()
    assert len(events) == 1
    assert events[0]["previous_target"] == target["peer_id"]
    assert events[0]["step"] == 3
    assert events[0]["disposition"] == "LouBoard"
    assert events[0]["new_target"] is None
    assert reg.inbox(peer_id=succ["peer_id"], lease_id=succ["lease_id"])["unacked_doorbells"] == 100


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
