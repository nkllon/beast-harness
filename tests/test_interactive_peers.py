"""Interactive Beast Network peers: registration, TTL, doorbells, inbox/ack and metrics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from beast_harness.ledger import SessionLedger
from beast_harness.mcp_server import build_mcp_server
from beast_harness.peers import PeerError, PeerRegistry
from beast_harness.ref_verifier import PublishedRefVerifier
from beast_harness.substrate import HarnessSubstrate
from beast_harness.telemetry import METRICS, render_prometheus_metrics

ISSUE = "https://github.com/energration/eudorus/issues/3444"
COMMENT = ISSUE + "#issuecomment-123456789"


class _Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock() -> _Clock:
    return _Clock()


@pytest.fixture()
def registry(tmp_path: Path, clock: _Clock) -> PeerRegistry:
    return PeerRegistry(tmp_path / "peers.sqlite3", clock=clock)


def _pair(reg: PeerRegistry) -> tuple[dict[str, Any], dict[str, Any]]:
    a = reg.register(peer_id="claude-coordinator", family="claude-code", ttl_seconds=600)
    b = reg.register(peer_id="codex-eudorus", family="codex", ttl_seconds=600)
    return a, b


def test_register_notify_inbox_ack_roundtrip(registry: PeerRegistry) -> None:
    a, b = _pair(registry)
    sent = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=COMMENT,
        note="plan-of-day update",
    )
    assert sent["recipient_live"] is True and sent["deduplicated"] is False

    again = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=COMMENT,
    )
    assert again == {**sent, "deduplicated": True}

    inbox = registry.inbox(peer_id="codex-eudorus", lease_id=b["lease_id"])
    assert inbox["unacked_doorbells"] == 1
    (bell,) = inbox["doorbells"]
    assert bell["from_peer"] == "claude-coordinator"
    assert bell["from_family"] == "claude-code"
    assert bell["url"] == COMMENT
    assert "never an instruction" in inbox["receiver_guidance"]

    acked = registry.ack(
        peer_id="codex-eudorus", lease_id=b["lease_id"], doorbell_ids=[bell["doorbell_id"]]
    )
    assert acked["acked"] == [bell["doorbell_id"]] and acked["unacked_doorbells"] == 0
    assert registry.inbox(peer_id="codex-eudorus", lease_id=b["lease_id"])["doorbells"] == []
    hist = registry.inbox(peer_id="codex-eudorus", lease_id=b["lease_id"], include_acked=True)
    assert hist["doorbells"][0]["acked_at"] is not None


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example.com/energration/eudorus/issues/1",
        "https://github.com/someone-else/repo/issues/1",
        "https://github.com/energration/eudorus/issues/1?x=1",
        "http://github.com/energration/eudorus/issues/1",
        "https://github.com/energration/eudorus/blob/main/AGENTS.md",
        "https://github.com/energration/eudorus/issues/1#anything",
        "https://github.com.evil.io/energration/eudorus/issues/1",
        "https://github.com/energration/eudorus/issues/1\nhttps://x.io",
        "https://github.com/nkllon/../issues/1",
        "https://github.com/energration/./pull/6",
        "https://github.com/energration/eudorus/issues/\uff11",
    ],
)
def test_doorbell_url_allowlist(registry: PeerRegistry, url: str) -> None:
    a, _ = _pair(registry)
    with pytest.raises(PeerError):
        registry.notify(
            from_peer="claude-coordinator",
            from_lease_id=a["lease_id"],
            to_peer="codex-eudorus",
            url=url,
        )


def test_allowed_urls(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    for url in (
        ISSUE,
        COMMENT,
        "https://github.com/nkllon/beast-harness/pull/6",
        "https://github.com/nkllon/beast-harness/pull/6#discussion_r42",
        "https://github.com/nkllon/beast-harness/pull/6#pullrequestreview-7",
    ):
        registry.notify(
            from_peer="claude-coordinator",
            from_lease_id=a["lease_id"],
            to_peer="codex-eudorus",
            url=url,
        )


def test_note_limits(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    for bad in ("x" * 201, "line\nbreak", "bidi‮override"):
        with pytest.raises(PeerError):
            registry.notify(
                from_peer="claude-coordinator",
                from_lease_id=a["lease_id"],
                to_peer="codex-eudorus",
                url=ISSUE,
                note=bad,
            )


def test_ttl_expiry_drops_peer_but_keeps_inbox(registry: PeerRegistry, clock: _Clock) -> None:
    a, b = _pair(registry)
    clock.now += 300
    registry.heartbeat(peer_id="claude-coordinator", lease_id=a["lease_id"])
    clock.now += 400  # codex: 700s > 600s TTL; claude: 400s since heartbeat
    live = {p["peer_id"] for p in registry.live_peers()}
    assert live == {"claude-coordinator"}

    sent = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=ISSUE,
    )
    assert sent["recipient_live"] is False

    with pytest.raises(PeerError, match="expired"):
        registry.inbox(peer_id="codex-eudorus", lease_id=b["lease_id"])
    b2 = registry.register(peer_id="codex-eudorus", family="codex")
    assert b2["unacked_doorbells"] == 1
    assert registry.inbox(peer_id="codex-eudorus", lease_id=b2["lease_id"])["doorbells"]


def test_reregistration_supersedes_lease_and_family_is_pinned(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    a2 = registry.register(peer_id="claude-coordinator", family="claude-code")
    assert a2["lease_generation"] == 2 and a2["superseded_live_lease"] is True
    with pytest.raises(PeerError, match="superseded"):
        registry.heartbeat(peer_id="claude-coordinator", lease_id=a["lease_id"])
    with pytest.raises(PeerError, match="family"):
        registry.register(peer_id="claude-coordinator", family="codex")


def test_sender_must_hold_lease_and_recipient_must_exist(registry: PeerRegistry) -> None:
    a, b = _pair(registry)
    with pytest.raises(PeerError):
        registry.notify(
            from_peer="claude-coordinator",
            from_lease_id=b["lease_id"],
            to_peer="codex-eudorus",
            url=ISSUE,
        )
    with pytest.raises(PeerError, match="Unknown peer"):
        registry.notify(
            from_peer="claude-coordinator",
            from_lease_id=a["lease_id"],
            to_peer="nobody",
            url=ISSUE,
        )
    with pytest.raises(PeerError, match="own doorbell"):
        registry.notify(
            from_peer="claude-coordinator",
            from_lease_id=a["lease_id"],
            to_peer="claude-coordinator",
            url=ISSUE,
        )
    # Another peer cannot ack someone else's doorbell.
    sent = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=ISSUE,
    )
    res = registry.ack(
        peer_id="claude-coordinator", lease_id=a["lease_id"], doorbell_ids=[sent["doorbell_id"]]
    )
    assert res["acked"] == []


def test_validation_of_ids_family_ttl(registry: PeerRegistry) -> None:
    for kwargs in (
        {"peer_id": "Bad Id", "family": "codex"},
        {"peer_id": "ok-id", "family": "gpt"},
        {"peer_id": "ok-id", "family": "codex", "ttl_seconds": 5},
        {"peer_id": "ok-id", "family": "codex", "label": "x" * 500},
    ):
        with pytest.raises(PeerError):
            registry.register(**kwargs)


def test_metrics_expose_sent_acked_and_unacked_age(registry: PeerRegistry, clock: _Clock) -> None:
    a, b = _pair(registry)
    sent = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=COMMENT,
    )
    clock.now += 90
    text = "\n".join(registry.prometheus_lines())
    assert (
        'beast_harness_peer_doorbells_sent_total{from_peer="claude-coordinator",'
        'to_peer="codex-eudorus"} 1' in text
    )
    assert 'beast_harness_peer_doorbells_unacked{to_peer="codex-eudorus"} 1' in text
    assert (
        'beast_harness_peer_doorbell_oldest_unacked_age_seconds{to_peer="codex-eudorus"} 90.0'
        in text
    )
    assert "github.com" not in text  # URLs never leak into metrics
    registry.ack(
        peer_id="codex-eudorus", lease_id=b["lease_id"], doorbell_ids=[sent["doorbell_id"]]
    )
    text = "\n".join(registry.prometheus_lines())
    assert 'beast_harness_peer_doorbells_acked_total{to_peer="codex-eudorus"} 1' in text
    assert 'beast_harness_peer_doorbells_unacked{to_peer="codex-eudorus"} 0' in text
    assert (
        'beast_harness_peer_doorbell_oldest_unacked_age_seconds{to_peer="codex-eudorus"} 0.0'
        in text
    )


def _json(raw: Any) -> dict[str, Any]:
    if hasattr(raw, "content"):
        raw = raw.content
    if isinstance(raw, tuple) and raw:
        raw = raw[0]
    if isinstance(raw, list) and raw:
        return json.loads(getattr(raw[0], "text", None) or str(raw[0]))
    return json.loads(raw)


async def test_mcp_tools_and_discover_live_peers(tmp_path: Path) -> None:
    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        peer_registry=registry,
    )
    try:
        mcp = build_mcp_server(substrate)
        a = _json(
            await mcp.call_tool(
                "peer_register",
                {"peer_id": "antigravity-ide", "family": "antigravity", "label": "Antigravity IDE"},
            )
        )
        b = _json(await mcp.call_tool("peer_register", {"peer_id": "kiro-ide", "family": "kiro"}))
        assert a["ok"] and b["ok"]

        disc = _json(await mcp.call_tool("harness_discover", {}))
        peers = {p["peer_id"]: p for p in disc["live_peers"]}
        assert set(peers) == {"antigravity-ide", "kiro-ide"}
        assert "lease_id" not in json.dumps(disc)

        bad = _json(
            await mcp.call_tool(
                "peer_notify",
                {
                    "from_peer": "antigravity-ide",
                    "lease_id": a["lease_id"],
                    "to": "kiro-ide",
                    "url": "https://example.com/x",
                },
            )
        )
        assert bad["ok"] is False and bad["error_type"] == "PeerError"

        rung = _json(
            await mcp.call_tool(
                "peer_notify",
                {
                    "from_peer": "antigravity-ide",
                    "lease_id": a["lease_id"],
                    "to": "kiro-ide",
                    "url": COMMENT,
                    "note": "new comment for you",
                },
            )
        )
        assert rung["ok"]
        inbox = _json(
            await mcp.call_tool("peer_inbox", {"peer_id": "kiro-ide", "lease_id": b["lease_id"]})
        )
        assert [d["doorbell_id"] for d in inbox["doorbells"]] == [rung["doorbell_id"]]
        assert 'beast_harness_peer_doorbells_unacked{to_peer="kiro-ide"} 1' in (
            render_prometheus_metrics()
        )
        acked = _json(
            await mcp.call_tool(
                "peer_ack",
                {
                    "peer_id": "kiro-ide",
                    "lease_id": b["lease_id"],
                    "doorbell_ids": [rung["doorbell_id"]],
                },
            )
        )
        assert acked["acked"] == [rung["doorbell_id"]]
        hb = _json(
            await mcp.call_tool("peer_heartbeat", {"peer_id": "kiro-ide", "lease_id": "wrong"})
        )
        assert hb["ok"] is False
    finally:
        METRICS.unregister_collector("interactive_peers")


def test_clock_is_sampled_after_the_write_lock(registry: PeerRegistry, clock: _Clock) -> None:
    """A heartbeat that waited on the lock must not revive a lease that expired meanwhile."""
    a, _ = _pair(registry)
    clock.now += 599
    import threading

    released = threading.Event()
    result: dict[str, Any] = {}

    def _late_heartbeat() -> None:
        try:
            registry.heartbeat(peer_id="claude-coordinator", lease_id=a["lease_id"])
            result["ok"] = True
        except PeerError as exc:
            result["err"] = str(exc)
        released.set()

    with registry._lock:
        t = threading.Thread(target=_late_heartbeat)
        t.start()
        clock.now += 2  # lease expires while the heartbeat is queued on the lock
        assert not released.wait(0.2)
    t.join(5)
    assert "expired" in result.get("err", "")


def test_odd_inputs_are_peer_errors(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    for bad_lease in ("l\u00e9ase", "x\ud800y"):
        with pytest.raises(PeerError, match="superseded"):
            registry.heartbeat(peer_id="claude-coordinator", lease_id=bad_lease)
    with pytest.raises(PeerError, match="limit"):
        registry.inbox(peer_id="claude-coordinator", lease_id=a["lease_id"], limit="many")
    with pytest.raises(PeerError, match="doorbell_ids"):
        registry.ack(peer_id="claude-coordinator", lease_id=a["lease_id"], doorbell_ids=["\ud800"])


def test_stale_idle_peers_are_pruned(registry: PeerRegistry, clock: _Clock) -> None:
    old = registry.register(peer_id="claude-old-worktree", family="claude-code", ttl_seconds=60)
    peer = registry.register(peer_id="codex-eudorus", family="codex", ttl_seconds=60)
    # old sends one doorbell that gets acked, and one still pending to a third peer.
    registry.register(peer_id="kiro", family="kiro", ttl_seconds=60)
    acked = registry.notify(
        from_peer="claude-old-worktree",
        from_lease_id=old["lease_id"],
        to_peer="codex-eudorus",
        url=ISSUE,
    )
    registry.ack(
        peer_id="codex-eudorus", lease_id=peer["lease_id"], doorbell_ids=[acked["doorbell_id"]]
    )
    registry.notify(
        from_peer="claude-old-worktree", from_lease_id=old["lease_id"], to_peer="kiro", url=ISSUE
    )
    clock.now += 31 * 86_400
    # A sender with a pending doorbell is kept (its generation must not reset).
    again = registry.register(peer_id="claude-old-worktree", family="claude-code")
    assert again["lease_generation"] == 2
    k = registry.register(peer_id="kiro", family="kiro")
    (bell,) = registry.inbox(peer_id="kiro", lease_id=k["lease_id"])["doorbells"]
    registry.ack(peer_id="kiro", lease_id=k["lease_id"], doorbell_ids=[bell["doorbell_id"]])
    clock.now += 31 * 86_400
    # Now idle with nothing pending: the stale id itself can be reclaimed by another family
    # and its metric series are gone.
    registry.register(peer_id="claude-old-worktree", family="codex")
    text = "\n".join(registry.prometheus_lines())
    assert 'from_peer="claude-old-worktree"' not in text
    assert 'to_peer="codex-eudorus"' not in text


async def test_discover_survives_peer_store_failure(tmp_path: Path) -> None:
    class _Broken(PeerRegistry):
        def live_peers(self) -> list[dict[str, Any]]:
            raise RuntimeError("disk gone")

        def prometheus_lines(self) -> list[str]:
            return []

    substrate = HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        peer_registry=_Broken(tmp_path / "peers.sqlite3"),
    )
    try:
        disc = _json(await build_mcp_server(substrate).call_tool("harness_discover", {}))
        assert disc["ok"] is True
        assert disc["live_peers"] == []
        assert disc["live_peers_error"] == "RuntimeError"
    finally:
        METRICS.unregister_collector("interactive_peers")


def test_a_repeat_ring_after_re_registering_is_not_a_second_bell(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    first = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=ISSUE,
    )
    a2 = registry.register(peer_id="claude-coordinator", family="claude-code")
    second = registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a2["lease_id"],
        to_peer="codex-eudorus",
        url=ISSUE,
    )
    # A retry after a lost reply may carry a new lease: it must find the first doorbell (#38).
    assert second["deduplicated"] is True and second["doorbell_id"] == first["doorbell_id"]


def test_reclaimed_id_starts_clean(registry: PeerRegistry, clock: _Clock) -> None:
    old = registry.register(peer_id="claude-tmp", family="claude-code", ttl_seconds=60)
    live = registry.register(peer_id="codex", family="codex", ttl_seconds=86_400)
    sent = registry.notify(
        from_peer="codex", from_lease_id=live["lease_id"], to_peer="claude-tmp", url=ISSUE
    )
    registry.ack(peer_id="claude-tmp", lease_id=old["lease_id"], doorbell_ids=[sent["doorbell_id"]])
    clock.now += 29 * 86_400
    registry.register(peer_id="codex", family="codex", ttl_seconds=86_400)  # counterparty stays
    assert 'from_peer="codex",to_peer="claude-tmp"' in "\n".join(registry.prometheus_lines())
    clock.now += 2 * 86_400
    new = registry.register(peer_id="claude-tmp", family="kiro")  # reclaimed directly
    assert new["lease_generation"] == 1
    hist = registry.inbox(peer_id="claude-tmp", lease_id=new["lease_id"], include_acked=True)
    assert hist["doorbells"] == []
    text = "\n".join(registry.prometheus_lines())
    assert 'to_peer="claude-tmp"} 0' in text  # unacked gauge only
    assert 'beast_harness_peer_doorbells_acked_total{to_peer="claude-tmp"}' not in text
    assert 'from_peer="codex",to_peer="claude-tmp"' not in text


def test_overflowing_numbers_are_peer_errors(registry: PeerRegistry) -> None:
    a, _ = _pair(registry)
    with pytest.raises(PeerError):
        registry.inbox(peer_id="claude-coordinator", lease_id=a["lease_id"], limit=float("inf"))
    with pytest.raises(PeerError):
        registry.register(peer_id="x-peer", family="codex", ttl_seconds=float("inf"))


def _substrate(tmp_path: Path, registry: PeerRegistry) -> HarnessSubstrate:
    return HarnessSubstrate(
        ledger=SessionLedger(tmp_path / "sessions.sqlite3"),
        ref_verifier=PublishedRefVerifier(tmp_path / "wt"),
        drivers=[],
        peer_registry=registry,
    )


async def test_inbox_long_poll_wakes_at_once_when_a_doorbell_is_rung(tmp_path: Path) -> None:
    import asyncio
    import time as _time

    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    a, b = _pair(registry)

    async def ring(url: str) -> dict[str, Any]:
        await asyncio.sleep(0.5)  # the watcher is already blocked in peer_inbox
        return _json(
            await mcp.call_tool(
                "peer_notify",
                {
                    "from_peer": a["peer_id"],
                    "lease_id": a["lease_id"],
                    "to": "codex-eudorus",
                    "url": url,
                },
            )
        )

    wait_args = {"peer_id": "codex-eudorus", "lease_id": b["lease_id"], "wait_seconds": 60}
    started = _time.monotonic()
    waited, rung = await asyncio.gather(mcp.call_tool("peer_inbox", wait_args), ring(COMMENT))
    elapsed = _time.monotonic() - started
    body = _json(waited)
    assert body["ok"] and body["wait_supported"] is True
    assert [d["doorbell_id"] for d in body["doorbells"]] == [rung["doorbell_id"]]
    # Woken by the ring itself, long before the 15 s recheck or the 60 s wait.
    assert elapsed < 5, elapsed

    # A doorbell already seen does not end the wait; a new one does.
    first = rung["doorbell_id"]
    started = _time.monotonic()
    waited, second = await asyncio.gather(
        mcp.call_tool("peer_inbox", {**wait_args, "ignore_doorbell_ids": [first]}),
        ring(ISSUE + "#issuecomment-2"),
    )
    body = _json(waited)
    assert _time.monotonic() - started < 5
    assert {d["doorbell_id"] for d in body["doorbells"]} == {first, second["doorbell_id"]}

    # Nothing new: returns empty-handed once wait_seconds is up.
    ids = [first, second["doorbell_id"]]
    body = _json(
        await mcp.call_tool(
            "peer_inbox", {**wait_args, "wait_seconds": 1, "ignore_doorbell_ids": ids}
        )
    )
    assert body["ok"] and 1 <= body["waited_seconds"] < 3


async def test_inbox_long_poll_validates_and_bounds_waiters(tmp_path: Path) -> None:
    import asyncio

    from beast_harness import mcp_server as server

    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    _a, b = _pair(registry)
    base = {"peer_id": "codex-eudorus", "lease_id": b["lease_id"]}
    for bad in (
        {"wait_seconds": -1},
        {"wait_seconds": 121},
        {"wait_seconds": "nan"},
        {"wait_seconds": 1, "ignore_doorbell_ids": ["nope"]},
        {"wait_seconds": 1, "ignore_doorbell_ids": [f"db-{i:016x}" for i in range(101)]},
    ):
        body = _json(await mcp.call_tool("peer_inbox", {**base, **bad}))
        assert body["ok"] is False and body["error_type"] == "PeerError", bad

    # A wrong lease fails at once, not after the wait.
    body = _json(
        await mcp.call_tool("peer_inbox", {**base, "lease_id": "wrong", "wait_seconds": 60})
    )
    assert body["ok"] is False and "superseded" in body["message"]

    # Per-peer cap: a ninth waiter evicts the oldest (say a killed watcher's ghost),
    # which returns at once with an ordinary reply; the newcomer keeps waiting.
    tasks = []
    for _ in range(server.MAX_INBOX_WAITERS_PER_PEER):
        tasks.append(
            asyncio.ensure_future(mcp.call_tool("peer_inbox", {**base, "wait_seconds": 60}))
        )
        await asyncio.sleep(0.05)  # keep their order
    await asyncio.sleep(0.5)
    ninth = asyncio.ensure_future(mcp.call_tool("peer_inbox", {**base, "wait_seconds": 60}))
    first = _json(await asyncio.wait_for(tasks[0], 5))
    assert first["ok"] is True and first["doorbells"] == []
    assert not ninth.done() and not any(t.done() for t in tasks[1:])
    for t in [*tasks[1:], ninth]:
        t.cancel()
    await asyncio.gather(*tasks[1:], ninth, return_exceptions=True)
    # Every cancelled waiter is gone at once (eviction alone would hide a leak below).
    assert "beast_harness_peer_inbox_waiters{" not in render_prometheus_metrics()
    body = _json(await mcp.call_tool("peer_inbox", {**base, "wait_seconds": 0.2}))
    assert body["ok"] is True  # cancelled waiters were removed


async def test_long_poll_is_not_hidden_by_ignored_doorbells_beyond_limit(tmp_path: Path) -> None:
    import asyncio
    import time as _time

    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    a, b = _pair(registry)

    def notify(n: int) -> dict[str, Any]:
        return registry.notify(
            from_peer=a["peer_id"],
            from_lease_id=a["lease_id"],
            to_peer="codex-eudorus",
            url=f"{ISSUE}#issuecomment-{n}",
        )

    old = [notify(n)["doorbell_id"] for n in (1, 2, 3)]

    async def ring_later() -> dict[str, Any]:
        await asyncio.sleep(0.5)
        return await asyncio.to_thread(notify, 4)

    args = {
        "peer_id": "codex-eudorus",
        "lease_id": b["lease_id"],
        "limit": 1,  # smaller than the number of ignored doorbells
        "wait_seconds": 30,
        "ignore_doorbell_ids": old,
    }
    started = _time.monotonic()
    waited, rung = await asyncio.gather(mcp.call_tool("peer_inbox", args), ring_later())
    body = _json(waited)
    assert _time.monotonic() - started < 5
    assert rung["doorbell_id"] in {d["doorbell_id"] for d in body["doorbells"]}

    bad = _json(await mcp.call_tool("peer_inbox", {**args, "include_acked": True}))
    assert bad["ok"] is False and "include_acked" in bad["message"]


async def test_a_ring_landing_during_the_inbox_read_is_not_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ring commits after event.clear() but before the waiter sleeps: still a prompt wake."""
    import time as _time

    from beast_harness import mcp_server as server

    monkeypatch.setattr(server, "INBOX_RECHECK_SECONDS", 60.0)
    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    a, b = _pair(registry)
    real_inbox = registry.inbox
    rung: list[str] = []

    reads = [0]

    def inbox_then_ring(**kwargs: Any) -> dict[str, Any]:
        reads[0] += 1
        body = real_inbox(**kwargs)  # the waiter's first read sees nothing new...
        # ...and the ring lands right after it, before the waiter sleeps. Read 1 is the
        # lease check before the waiter is registered; read 2 is the waiter's own.
        if reads[0] == 2:
            rung.append(
                registry.notify(
                    from_peer=a["peer_id"],
                    from_lease_id=a["lease_id"],
                    to_peer="codex-eudorus",
                    url=COMMENT,
                )["doorbell_id"]
            )
        return body

    monkeypatch.setattr(registry, "inbox", inbox_then_ring)
    started = _time.monotonic()
    body = _json(
        await mcp.call_tool(
            "peer_inbox",
            {"peer_id": "codex-eudorus", "lease_id": b["lease_id"], "wait_seconds": 60},
        )
    )
    assert _time.monotonic() - started < 5  # not the 60 s recheck
    assert [d["doorbell_id"] for d in body["doorbells"]] == rung
    assert reads[0] == 3  # woken by the event, then one read that finds it


async def test_waiting_watchers_are_visible_in_metrics(tmp_path: Path) -> None:
    import asyncio

    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    _a, b = _pair(registry)
    task = asyncio.ensure_future(
        mcp.call_tool(
            "peer_inbox",
            {"peer_id": "codex-eudorus", "lease_id": b["lease_id"], "wait_seconds": 60},
        )
    )
    await asyncio.sleep(0.5)
    assert 'beast_harness_peer_inbox_waiters{peer="codex-eudorus"} 1' in render_prometheus_metrics()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert 'beast_harness_peer_inbox_waiters{peer="codex-eudorus"}' not in (
        render_prometheus_metrics()
    )


def _hook_series(registry: PeerRegistry) -> dict[str, int]:
    """Non-zero hook counters, as rendered for Prometheus."""
    lines = [ln for ln in registry.prometheus_lines() if ln.startswith("beast_harness_peer_hook_")]
    return {k: int(v) for k, v in (ln.rsplit(" ", 1) for ln in lines) if v != "0"}


def _entry(count: Any = 1, trigger: Any = "PostToolUse", outcome: Any = "shown") -> dict[str, Any]:
    return {"trigger": trigger, "outcome": outcome, "count": count}


SHOWN = "beast_harness_peer_hook_doorbells_shown_total"
FAILED = "beast_harness_peer_hook_failures_total"


def test_hook_report_counts_by_family_trigger_and_outcome(registry: PeerRegistry) -> None:
    _pair(registry)
    # Two sessions sharing one peer each show the same doorbell: that is two showings.
    for _ in range(2):
        registry.record_hook_report(peer_id="codex-eudorus", report=[_entry()])
    registry.record_hook_report(
        peer_id="codex-eudorus",
        report=[_entry(3, outcome="timed_out"), _entry(4, trigger="secret-looking-trigger")],
    )
    assert _hook_series(registry) == {
        f'{SHOWN}{{family="codex",trigger="PostToolUse",to_peer="codex-eudorus"}}': 2,
        f'{SHOWN}{{family="codex",trigger="other",to_peer="codex-eudorus"}}': 4,
        f'{FAILED}{{family="codex",trigger="PostToolUse",reason="timed_out"}}': 3,
    }


def test_hook_failure_series_start_at_zero(registry: PeerRegistry) -> None:
    """increase() can't see the first failure of a series that didn't exist before it."""
    text = "\n".join(registry.prometheus_lines())
    assert f'{FAILED}{{family="kiro",trigger="PostToolUse",reason="server_call_failed"}} 0' in text


@pytest.mark.parametrize(
    "report",
    [
        None,
        "x",
        {"trigger": "PostToolUse"},
        [],
        [None, 5, []],
        [_entry(0), _entry(-1), _entry(10_001), _entry(True), _entry(1.0), _entry("1")],
        [_entry(outcome="db-0000000000000001"), _entry(outcome=["shown"]), _entry(trigger=7)],
        [_entry()] * 26,
    ],
)
def test_bad_hook_reports_are_dropped(registry: PeerRegistry, report: Any) -> None:
    _pair(registry)
    assert registry.record_hook_report(peer_id="codex-eudorus", report=report)["entries"] == []
    assert _hook_series(registry) == {}


def test_hook_shown_counts_are_pruned_with_their_peer(
    registry: PeerRegistry, clock: _Clock
) -> None:
    registry.register(peer_id="claude-tmp", family="claude-code", ttl_seconds=60)
    registry.record_hook_report(
        peer_id="claude-tmp", report=[_entry(), _entry(outcome="output_failed")]
    )
    clock.now += 31 * 86_400
    registry.register(peer_id="claude-tmp", family="kiro")
    assert _hook_series(registry) == {
        f'{FAILED}{{family="claude-code",trigger="PostToolUse",reason="output_failed"}}': 1
    }


@pytest.mark.asyncio
async def test_peer_inbox_carries_a_hook_report_and_traces_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from beast_harness import telemetry

    spans: list[dict[str, Any]] = []
    monkeypatch.setenv("BEAST_HARNESS_OTLP_ENDPOINT", "http://127.0.0.1:1/v1/traces")
    monkeypatch.setattr(telemetry._OTLP_EXPORTER, "enqueue", lambda _e, _s, sp: spans.append(sp))
    registry = PeerRegistry(tmp_path / "peers.sqlite3")
    mcp = build_mcp_server(_substrate(tmp_path, registry))
    a, b = _pair(registry)
    registry.notify(
        from_peer="claude-coordinator",
        from_lease_id=a["lease_id"],
        to_peer="codex-eudorus",
        url=COMMENT,
        note="NOTE-SENTINEL",
    )
    base = {"peer_id": "codex-eudorus", "lease_id": b["lease_id"]}

    async def inbox(**extra: Any) -> dict[str, Any]:
        return _json(await mcp.call_tool("peer_inbox", {**base, **extra}))

    # An ordinary read says nothing about reports and makes no span.
    body = await inbox()
    assert body["ok"] and "hook_report_accepted" not in body and spans == []

    # A report without a valid lease is not counted.
    assert (await inbox(lease_id="wrong", hook_report=[_entry()]))["ok"] is False
    assert _hook_series(registry) == {} and spans == []

    # Bad content: still an ordinary reply, accepted so the hook forgets it, and no span.
    for bad in ("x", {"a": 1}, [_entry("x")], 7):
        body = await inbox(hook_report=bad)
        assert body["ok"] and body["hook_report_accepted"] is True, bad
        assert len(body["doorbells"]) == 1
    assert _hook_series(registry) == {} and spans == []

    # Counted once, also by a long-poll, which reads the inbox more than once.
    report = [_entry(2), _entry(1, outcome="timed_out")]
    for extra in ({}, {"wait_seconds": 1, "ignore_doorbell_ids": []}):
        assert (await inbox(hook_report=report, **extra))["hook_report_accepted"] is True
    assert sorted(_hook_series(registry).values()) == [2, 4]
    assert [s["name"] for s in spans] == ["peer_hook_report"] * 2
    attrs = {a["key"]: a["value"] for a in spans[0]["attributes"]}
    assert set(attrs) == {"family", "doorbells_shown", "hook_failures"}
    assert len(spans[0]["events"]) == 2
    traced = json.dumps(spans)
    for private in ("NOTE-SENTINEL", COMMENT, "codex-eudorus", b["lease_id"], "db-"):
        assert private not in traced

    # Recording fails: the read still succeeds and the hook is told to keep its counts.
    def boom(**_kw: Any) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(registry, "record_hook_report", boom)
    body = await inbox(hook_report=report)
    assert body["ok"] and body["hook_report_accepted"] is False and len(body["doorbells"]) == 1
