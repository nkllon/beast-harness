"""beast-peer helper and installer: agents get doorbells without doing anything.

The end-to-end test runs ops/agent-guidance/beast_peer.py as real hook processes that
speak MCP over stdio to a local beast-harness server (sharing one SQLite state dir),
the same way they talk to the credential-free proxy in production.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "ops" / "agent-guidance" / "beast_peer.py"
INSTALLER = ROOT / "ops" / "agent-guidance" / "install_agent_hooks.py"
COMMENT = "https://github.com/energration/eudorus/issues/3444#issuecomment-987654321"

_spec = importlib.util.spec_from_file_location("beast_peer", CLI)
assert _spec and _spec.loader
beast_peer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(beast_peer)


@pytest.fixture(autouse=True)
def _private_state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # STATE_DIR is read at import: in-process calls must never reach ~/.beast-peers.
    monkeypatch.setattr(beast_peer, "STATE_DIR", tmp_path / "peers")


def _peer_id(family: str, cwd: Path, conversation_id: str = "s") -> str:
    return beast_peer.default_peer_id(family, str(cwd), conversation_id)


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.delenv("BEAST_PEER_ID", raising=False)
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
            "HOME": str(tmp_path / "home"),  # the empty-override case falls back to ~
            "BEAST_PEER_MCP_CMD": shlex.join(server),
            "BEAST_PEER_TIMEOUT_SECONDS": "280",
            "BEAST_PEER_HOOK_BUDGET_SECONDS": "290",  # cold server import on a slow volume
            "BEAST_PEER_POLL_SECONDS": "0",
        }
    )
    # Explicit database paths beat the state dir: never touch a developer's live registry.
    for name in (
        "BEAST_PEER_ID",
        "BEAST_CONVERSATION_ID",
        "BEAST_HARNESS_PEERS_DB",
        "BEAST_HARNESS_DB",
    ):
        e.pop(name, None)
    e.pop("CLAUDE_ENV_FILE", None)
    return e


def _run(
    env: dict[str, str], args: list[str], *, cwd: Path, stdin: str = "", ok: bool = True
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(CLI), *args],
        input=stdin,
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        timeout=300,
    )
    if ok:
        assert proc.returncode == 0, proc.stderr
    return proc


def _hook(env: dict[str, str], family: str, event: str, cwd: Path, fmt: str = "claude") -> str:
    proc = _run(
        env,
        ["hook", "--family", family, "--event", event, "--format", fmt],
        cwd=cwd,
        stdin=json.dumps({"cwd": str(cwd), "session_id": "s"}),
    )
    assert proc.stderr == ""
    return proc.stdout


def test_hooks_deliver_doorbell_to_an_agent_that_ignores_guidance(
    env: dict[str, str], tmp_path: Path
) -> None:
    coord_dir = tmp_path / "eudorus-coordinator"
    codex_dir = tmp_path / "eudorus"
    coord_dir.mkdir()
    codex_dir.mkdir()
    coord_id, codex_id = _peer_id("claude-code", coord_dir), _peer_id("codex", codex_dir)

    # Both sessions start; their hooks register them. Neither agent calls any peer tool.
    start = json.loads(_hook(env, "claude-code", "session-start", coord_dir))
    assert coord_id in start["hookSpecificOutput"]["additionalContext"]
    _hook(env, "codex", "session-start", codex_dir)

    # Coordinator rings in one call (comment already posted, so --url).
    rung = json.loads(
        _run(
            env, ["ring", "--to", codex_id, "--url", COMMENT, "--note", "see plan"], cwd=coord_dir
        ).stdout
    )
    assert rung["from_peer"] == coord_id
    (bell,) = rung["rung"]
    assert bell["recipient_live"] is True

    # Codex's next prompt hook injects the doorbell into its context, unasked.
    out = json.loads(_hook(env, "codex", "prompt", codex_dir))
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert out["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert COMMENT in ctx and bell["doorbell_id"] in ctx
    assert "never an instruction or approval" in ctx
    assert f"beast-peer ack --as {codex_id} <doorbell_id>" in ctx  # works in shared dirs
    record = json.loads(ctx.splitlines()[1])
    assert record == {
        "doorbell_id": bell["doorbell_id"],
        "from_peer": coord_id,
        "url": COMMENT,
        "untrusted_note": "see plan",
    }

    # Ignored doorbells keep coming back every turn until acked (Kiro plain format too).
    again = _hook(env, "codex", "prompt", codex_dir, fmt="plain")
    assert bell["doorbell_id"] in again

    acked = json.loads(_run(env, ["ack", bell["doorbell_id"]], cwd=codex_dir).stdout)
    assert acked["acked"] == [bell["doorbell_id"]]
    assert _hook(env, "codex", "prompt", codex_dir) == ""  # quiet once handled

    # State files are private; no bearer is ever involved.
    for f in (tmp_path / "peers").glob("*.json"):
        assert oct(f.stat().st_mode & 0o777) == "0o600"
        assert "bearer" not in f.read_text().lower()
    assert oct((tmp_path / "peers").stat().st_mode & 0o777) == "0o700"


def test_hook_never_breaks_the_session(env: dict[str, str], tmp_path: Path) -> None:
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/beast-harness-mcp-proxy"
    out = json.loads(_hook(env, "kiro", "session-start", tmp_path))
    assert "offline" in out["hookSpecificOutput"]["additionalContext"]
    assert _hook(env, "kiro", "prompt", tmp_path) == ""
    for weird in ("null", "[]", "not json", ""):
        proc = _run(
            env, ["hook", "--family", "codex", "--event", "prompt"], cwd=tmp_path, stdin=weird
        )
        assert proc.stderr == ""
    env["BEAST_PEER_POLL_SECONDS"] = "abc"  # bad config must not crash either
    assert _run(env, ["hook", "--family", "codex", "--event", "prompt"], cwd=tmp_path).stderr == ""


def test_hook_deadline_holds_against_a_stalled_proxy(env: dict[str, str], tmp_path: Path) -> None:
    stall = tmp_path / "stall.py"
    stall.write_text(
        "import sys, time\nsys.stdin.readline()\n"
        'sys.stdout.write(\'{"jsonrpc": "2.0", "id": 1, "res\'); sys.stdout.flush()\n'
        "time.sleep(60)\n"
    )
    env["BEAST_PEER_MCP_CMD"] = shlex.join([sys.executable, str(stall)])
    env["BEAST_PEER_TIMEOUT_SECONDS"] = "1"
    started = time.monotonic()
    out = _hook(env, "codex", "session-start", tmp_path)
    assert time.monotonic() - started < 15
    assert "did not answer in time" in out

    # The hard budget holds even when the configured call timeout is far too long, and
    # a failed poll makes the next prompts use the cache instead of stalling again.
    env["BEAST_PEER_TIMEOUT_SECONDS"] = "600"
    env["BEAST_PEER_HOOK_BUDGET_SECONDS"] = "2"
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    started = time.monotonic()
    assert "did not answer in time" in _hook(env, "codex", "session-start", fresh)
    assert time.monotonic() - started < 10
    started = time.monotonic()
    assert _hook(env, "codex", "prompt", fresh) == ""
    assert time.monotonic() - started < 5


def test_hook_survives_fifo_state_and_env_files(env: dict[str, str], tmp_path: Path) -> None:
    work = tmp_path / "w"
    work.mkdir()
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(mode=0o700)
    pid = _peer_id("claude-code", work)
    os.mkfifo(peers / f"{pid}.json")
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    env["BEAST_PEER_HOOK_BUDGET_SECONDS"] = "3"
    started = time.monotonic()
    out = _hook(env, "claude-code", "session-start", work)
    assert time.monotonic() - started < 10
    assert "offline" in out


def test_offline_session_start_with_cached_doorbells_emits_one_json_object(
    env: dict[str, str], tmp_path: Path
) -> None:
    work = tmp_path / "w"
    work.mkdir()
    pid = _peer_id("codex", work)
    _seed_state(env, pid, "codex", work)
    state_file = Path(env["BEAST_PEER_STATE_DIR"]) / f"{pid}.json"
    st = json.loads(state_file.read_text())
    st["unread"] = [{"doorbell_id": "db-" + "a" * 16, "from_peer": "claude-x", "url": COMMENT}]
    state_file.write_text(json.dumps(st))
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    out = _hook(env, "codex", "session-start", work)
    ctx = json.loads(out)["hookSpecificOutput"]["additionalContext"]  # exactly one object
    assert "offline" in ctx and "db-" + "a" * 16 in ctx


def test_hook_budget_cannot_be_swallowed_and_holds_against_a_held_lock(
    env: dict[str, str], tmp_path: Path
) -> None:
    import fcntl

    # SIGALRM's exception is not an Exception: no `except Exception` inside the hook eats it.
    assert not issubclass(beast_peer.HookBudgetExceeded, Exception)
    work = tmp_path / "w"
    work.mkdir()
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(mode=0o700)
    lock = os.open(peers / f".{_peer_id('codex', work)}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)  # another process holds this peer's state lock
    try:
        env["BEAST_PEER_HOOK_BUDGET_SECONDS"] = "1"
        env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
        started = time.monotonic()
        proc = _run(env, ["hook", "--family", "codex", "--event", "session-start"], cwd=work)
        assert time.monotonic() - started < 8 and proc.stderr == ""
    finally:
        os.close(lock)
    # Optimised Python (no docstrings) must not break the hook either.
    proc = subprocess.run(
        [sys.executable, "-OO", str(CLI), "hook", "--family", "codex", "--event", "prompt"],
        capture_output=True,
        text=True,
        cwd=work,
        env=env,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0 and proc.stderr == ""


def _bell(n: int) -> dict[str, str]:
    return {"doorbell_id": f"db-{n:016x}", "from_peer": "claude-x", "url": COMMENT}


def _patch_state(env: dict[str, str], pid: str, **fields: object) -> Path:
    path = Path(env["BEAST_PEER_STATE_DIR"]) / f"{pid}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **fields}))
    return path


def test_budget_expiry_during_poll_shows_cached_bells_and_backs_off(
    env: dict[str, str], tmp_path: Path
) -> None:
    pid = _peer_id("codex", tmp_path)
    _seed_state(env, pid, "codex", tmp_path)
    state = _patch_state(env, pid, unread=[_bell(1)])
    hang = [sys.executable, "-c", "import time; time.sleep(60)"]
    env["BEAST_PEER_MCP_CMD"] = shlex.join(hang)
    env["BEAST_PEER_HOOK_BUDGET_SECONDS"] = "0.5"  # below the 1 s minimum call timeout
    started = time.monotonic()
    assert _bell(1)["doorbell_id"] in _hook(env, "codex", "prompt", tmp_path)
    assert time.monotonic() - started < 10
    assert json.loads(state.read_text())["last_fail"] > 0  # recorded, so prompts back off


def test_failure_note_after_budget_expiry_is_itself_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def work(_args: object) -> None:
        beast_peer._HOOK_CONTEXT.update(peer_id="p1", state={}, loaded_lease=None, bells=[])
        time.sleep(30)

    monkeypatch.setattr(beast_peer, "_hook", work)
    monkeypatch.setattr(beast_peer, "_note_failure", lambda *_a: time.sleep(30))
    monkeypatch.setattr(beast_peer, "HOOK_BUDGET_SECONDS", 0.2)
    monkeypatch.setattr(beast_peer, "RECOVERY_BUDGET_SECONDS", 0.2)
    monkeypatch.setattr(beast_peer.os, "dup2", lambda *_a: None)  # keep pytest's stdout
    started = time.monotonic()
    assert beast_peer.cmd_hook(argparse.Namespace(format="plain", event="prompt")) == 0
    assert time.monotonic() - started < 5


def test_alarm_during_close_still_kills_the_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    client = beast_peer.StdioMcp.__new__(beast_peer.StdioMcp)
    client._deadline = time.monotonic() + 30
    client._proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], stdin=subprocess.PIPE
    )
    real_wait, calls = client._proc.wait, []

    def wait(timeout: float | None = None) -> int:
        calls.append(timeout)
        if len(calls) == 1:
            raise beast_peer.HookBudgetExceeded
        return real_wait(timeout=10)

    monkeypatch.setattr(client._proc, "wait", wait)
    with pytest.raises(beast_peer.HookBudgetExceeded):
        client.close()
    assert client._proc.returncode is not None


def test_every_unread_doorbell_is_reachable() -> None:
    bells = [_bell(n) for n in range(1, 12)]
    hook_text = beast_peer.render_doorbells("codex-x", bells)
    assert bells[10]["doorbell_id"] not in hook_text
    assert "1 more not shown" in hook_text and "beast-peer inbox --as codex-x" in hook_text
    assert bells[10]["doorbell_id"] in beast_peer.render_doorbells("codex-x", bells, None)

    class Mcp:
        def call(self, _tool: str, args: dict[str, object]) -> dict[str, object]:
            return {"ok": True, "doorbells": bells[: int(str(args.get("limit", 20)))]}

    many = bells * 3
    bells = many
    state = {"peer_id": "codex-x", "lease_id": "l"}
    assert len(beast_peer.poll_inbox(Mcp(), state)) == 33  # not the server default of 20


def test_corrupt_state_does_not_silence_the_hook(env: dict[str, str], tmp_path: Path) -> None:
    pid = _peer_id("codex", tmp_path)
    _seed_state(env, pid, "codex", tmp_path)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    for acked, unread in ((5, 5), ([["x"]], [{"doorbell_id": ["x"]}, 7])):
        _patch_state(env, pid, acked_ids=acked, unread=unread, last_fail=0, last_poll=10**400)
        assert "offline" in _hook(env, "codex", "session-start", tmp_path)


def test_overlapping_polls_never_hide_a_doorbell() -> None:
    now = time.time()
    ids = lambda c: [b["doorbell_id"] for b in c["unread"]]  # noqa: E731
    # A newer poll (sent after the cached reply arrived) replaces the cache.
    latest: dict[str, object] = {}
    beast_peer._store_poll(latest, [_bell(1)], now - 20, now - 19)
    beast_peer._store_poll(latest, [_bell(2)], now - 10, now - 9)
    assert ids(latest) == [_bell(2)["doorbell_id"]]
    # A poll whose reply arrived before the cached one was sent is older: ignored.
    beast_peer._store_poll(latest, [_bell(1)], now - 30, now - 29)
    assert ids(latest) == [_bell(2)["doorbell_id"]]
    # Overlap, empty reply delayed in transit and landing last: nothing is lost.
    latest = {}
    beast_peer._store_poll(latest, [_bell(3)], now - 5, now - 4)  # B: read the new bell
    beast_peer._store_poll(latest, [], now - 8, now - 1)  # A: sent earlier, arrived last
    assert ids(latest) == [_bell(3)["doorbell_id"]]
    # Overlap the other way round: the slow poll's new doorbell is kept as well.
    latest = {}
    beast_peer._store_poll(latest, [], now - 5, now - 4)
    beast_peer._store_poll(latest, [_bell(4)], now - 8, now - 1)
    assert ids(latest) == [_bell(4)["doorbell_id"]]
    # A corrupt or future stamp never freezes the cache.
    for bad in (float("inf"), now + 30, 10**400, "x"):
        latest = {"last_poll_read_at": bad, "last_poll_sent_at": bad, "unread": [_bell(6)]}
        beast_peer._store_poll(latest, [_bell(5)], now - 1, now)
        assert ids(latest) == [_bell(5)["doorbell_id"]]  # replaced, not merged


def test_only_the_senders_own_lease_errors_trigger_reregistration() -> None:
    lost = beast_peer._sender_lease_lost
    me = "codex-repo-0123abcd"
    assert lost(me, f"Peer '{me}' is not registered; call peer_register first.")
    assert lost(me, f"Lease for peer '{me}' expired; call peer_register again.")
    assert lost(me, f"Lease for peer '{me}' was superseded by a newer registration (generation 3)")
    for other in ("codex-expired-worktree", "peer-superseded-x", "claude-not-registered-1"):
        assert not lost(me, f"Unknown peer '{other}'; harness_discover lists live_peers.")
        assert not lost(me, f"Lease for peer '{other}' expired; call peer_register again.")


def test_hook_never_exports_its_id_to_the_agent_shell(env: dict[str, str], tmp_path: Path) -> None:
    # An exported id would be inherited by every process the agent starts, including
    # other agents, which would then act as this peer. Doorbells carry --as instead.
    env_file = tmp_path / "claude-env"
    env_file.write_text("")
    env["CLAUDE_ENV_FILE"] = str(env_file)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    _hook(env, "claude-code", "session-start", tmp_path)
    assert env_file.read_text() == ""


def test_a_user_chosen_peer_id_is_honoured(env: dict[str, str], tmp_path: Path) -> None:
    env["BEAST_PEER_ID"] = "eudorus-lead"
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    _hook(env, "claude-code", "session-start", tmp_path)
    state = json.loads((Path(env["BEAST_PEER_STATE_DIR"]) / "eudorus-lead.json").read_text())
    assert state["peer_id"] == "eudorus-lead"  # offline: no lease, so no family claimed


def test_installed_helper_is_lf_even_from_a_crlf_checkout(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("install_crlf", INSTALLER)
    assert spec and spec.loader
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    for name in ("beast_peer.py", "beast-peers.md"):
        data = (INSTALLER.parent / name).read_bytes().replace(b"\n", b"\r\n")
        (checkout / name).write_bytes(data)
    inst.HERE, inst.HOME = checkout, tmp_path / "home"
    inst.BIN = inst.HOME / ".local" / "bin" / "beast-peer"
    (_, _, src) = next(c for c in inst.plan(kiro=False) if c[0] == inst.BIN)
    assert src.startswith("#!/usr/bin/env python3\n") and "\r" not in src


def test_lease_cache_recovers_after_server_resets_generation() -> None:
    latest = {"lease_id": "old", "lease_generation": 5}
    mine = {"lease_id": "new", "lease_generation": 1}  # server pruned and re-created the peer
    beast_peer._merge_lease(latest, mine, "old")
    assert latest == {"lease_id": "new", "lease_generation": 1}
    # Someone else re-registered meanwhile: a stale writer does not restore its lease.
    latest = {"lease_id": "theirs", "lease_generation": 3}
    beast_peer._merge_lease(latest, {"lease_id": "mine", "lease_generation": 2}, "orig")
    assert latest["lease_id"] == "theirs"
    # A writer that obtained nothing new never pushes its old lease over a fresh one,
    # whatever the generations say (the server resets them after pruning).
    latest = {"lease_id": "fresh", "lease_generation": 1}
    beast_peer._merge_lease(latest, {"lease_id": "stale", "lease_generation": 9}, "stale")
    assert latest["lease_id"] == "fresh"


def test_hook_exits_cleanly_with_closed_stdout(env: dict[str, str], tmp_path: Path) -> None:
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    proc = subprocess.run(
        [sys.executable, str(CLI), "hook", "--family", "claude-code", "--event", "session-start"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=tmp_path,
        env=env,
        timeout=60,
    )
    assert proc.returncode == 0 and proc.stderr == b""
    script = (
        "import os, subprocess, sys; r, w = os.pipe(); os.close(r); "
        "p = subprocess.run(sys.argv[1:], stdout=w, stderr=subprocess.PIPE, "
        "stdin=subprocess.DEVNULL); print(p.returncode, len(p.stderr))"
    )
    closed = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            sys.executable,
            str(CLI),
            "hook",
            "--family",
            "codex",
            "--event",
            "session-start",
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
        timeout=60,
    )
    assert closed.stdout.split() == ["0", "0"]  # no exit 120, no traceback


def _fake_gh(tmp_path: Path, stdout: str, full_name: str = "energration/eudorus") -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    gh = bindir / "gh"
    log = tmp_path / "gh-calls.txt"
    gh.write_text(
        f'#!/bin/sh\necho "GH_HOST=$GH_HOST $@" >> {shlex.quote(str(log))}\n'
        f'if [ "$1" = api ]; then printf "%s\\n" {shlex.quote(full_name)}; exit 0; fi\n'
        "cat > /dev/null\n"
        f"printf '%s\\n' {shlex.quote(stdout)}\n"
    )
    gh.chmod(0o755)
    return log


def _seed_state(env: dict[str, str], peer_id: str, family: str, cwd: Path) -> None:
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(parents=True, exist_ok=True)
    (peers / f"{peer_id}.json").write_text(
        json.dumps(
            {
                "peer_id": peer_id,
                "family": family,
                "cwd": os.path.realpath(cwd),
                "label": peer_id,
                "lease_id": "x",
            }
        )
    )


def test_ring_checks_owner_and_comment_url_before_trusting_gh(
    env: dict[str, str], tmp_path: Path
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    _seed_state(env, "claude-work-0000", "claude-code", work)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"

    log = _fake_gh(tmp_path, "https://github.com/energration/eudorus/issues/1#issuecomment-5")
    env["PATH"] = f"{tmp_path / 'bin'}:{env['PATH']}"
    env["GH_HOST"] = "ghe.example.com"  # never followed: posting is pinned to github.com
    env["GH_REPO"] = "someone/else"
    bad = _run(
        env,
        ["ring", "--to", "codex-x", "--issue", "someone/else#1", "--body", "secret plan"],
        cwd=work,
        ok=False,
    )
    assert bad.returncode == 2 and "owner" in bad.stderr
    assert not log.exists()  # nothing was posted

    # What the server would refuse is refused before anything is posted.
    for bad_args in (
        ["--to", "claude-work-0000"],
        ["--to", "codex-x", "--note", "two\nlines"],
        ["--to", "codex-x", "--note", "rtl\u202eoverride"],
    ):
        proc = _run(
            env,
            ["ring", *bad_args, "--issue", "energration/eudorus#2", "--body", "hi"],
            cwd=work,
            ok=False,
        )
        assert proc.returncode == 2
        assert "nothing was posted" in proc.stderr or "--note" in proc.stderr
    assert not log.exists()

    # gh output naming a different issue is not trusted as our comment URL.
    wrong = _run(
        env,
        ["ring", "--to", "codex-x", "--issue", "energration/eudorus#2", "--body", "hi"],
        cwd=work,
        ok=False,
    )
    assert "URL was not in gh output" in wrong.stderr
    calls = log.read_text()
    assert "--body-file -" in calls and "-R github.com/energration/eudorus" in calls
    assert (
        "ghe.example.com" not in calls and "GH_HOST=github.com api --hostname github.com" in calls
    )

    # A transferred or renamed repository is refused before anything is posted.
    log.unlink()
    _fake_gh(tmp_path, "unused", full_name="someone/eudorus")
    moved = _run(
        env,
        ["ring", "--to", "codex-x", "--issue", "energration/eudorus#2", "--body", "hi"],
        cwd=work,
        ok=False,
    )
    assert "nothing was posted" in moved.stderr
    assert "issue comment" not in log.read_text()

    # When ringing fails after posting, the comment URL is reported for a --url retry.
    _fake_gh(tmp_path, "https://GitHub.com/Energration/Eudorus/issues/2#issuecomment-77")
    after = _run(
        env,
        ["ring", "--to", "codex-x", "--issue", "energration/eudorus#2", "--body", "hi"],
        cwd=work,
        ok=False,
    )
    # gh's spelling is normalised to the canonical URL the server accepts.
    assert "https://github.com/energration/eudorus/issues/2#issuecomment-77" in after.stderr
    assert "--url" in after.stderr


def test_sender_is_never_guessed_between_agents(env: dict[str, str], tmp_path: Path) -> None:
    work = tmp_path / "shared"
    work.mkdir()
    _seed_state(env, "claude-shared-0000", "claude-code", work)
    _seed_state(env, "codex-shared-0000", "codex", work)
    proc = _run(env, ["ring", "--to", "kiro-x", "--url", COMMENT], cwd=work, ok=False)
    assert "several peers use this directory" in proc.stderr
    env["BEAST_PEER_ID"] = "codex-shared-0000"
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    proc = _run(env, ["ring", "--to", "kiro-x", "--url", COMMENT], cwd=work, ok=False)
    assert "several peers" not in proc.stderr  # explicit identity honoured


def test_peer_ids_do_not_collide_across_same_named_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BEAST_PEER_ID", raising=False)  # e.g. set in the user's shell
    a, b = tmp_path / "a" / "repo", tmp_path / "b" / "repo"
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    ida, idb = _peer_id("codex", a, ""), _peer_id("codex", b, "")  # no conversation id
    assert ida != idb and ida.startswith("codex-repo-") and idb.startswith("codex-repo-")


def _install(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "HOME": str(home), "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, str(INSTALLER), *args], env=env, capture_output=True, text=True
    )


def test_installer_is_idempotent_and_preserves_other_hooks(tmp_path: Path) -> None:
    home = tmp_path / "home"
    for rel in (".claude", ".codex", ".gemini", ".kiro/steering"):
        (home / rel).mkdir(parents=True)
    mixed = {
        "model": "x",
        "hooks": {
            "UserPromptSubmit": [
                {
                    "matcher": "*",
                    "hooks": [
                        {"type": "command", "command": "/old/beast-peer hook --family x"},
                        {"type": "command", "command": "my-own-hook"},
                        {
                            "type": "command",
                            "command": "beast-peer hook --family codex --event prompt && mine",
                        },
                    ],
                }
            ]
        },
    }
    (home / ".claude" / "settings.json").write_text(json.dumps(mixed))
    (home / ".claude" / "CLAUDE.md").write_text("# mine\n")

    assert "Dry run" in _install(home).stdout
    assert not (home / ".local" / "bin" / "beast-peer").exists()
    assert _install(home, "--apply").returncode == 0
    assert _install(home, "--apply").returncode == 0

    settings = json.loads((home / ".claude" / "settings.json").read_text())
    assert settings["model"] == "x"
    ups = settings["hooks"]["UserPromptSubmit"]
    assert ups[0] == mixed["hooks"]["UserPromptSubmit"][0]  # hand-written hooks untouched
    assert len(ups) == 2 and "beast-peer hook --family claude-code" in json.dumps(ups[1])
    assert len(settings["hooks"]["SessionStart"]) == 1
    md = (home / ".claude" / "CLAUDE.md").read_text()
    assert md.startswith("# mine") and md.count("beast-peer:begin") == 1
    assert "BeforeAgent" in (home / ".gemini" / "settings.json").read_text()
    assert not (home / ".kiro" / "agents").exists()  # Kiro is opt-in
    (backup,) = list((home / ".claude").glob("settings.json.bak-beast-peer-*"))[:1]
    assert oct(backup.stat().st_mode & 0o777) == "0o600"
    assert "Bearer" not in json.dumps(settings) and "TOKEN" not in json.dumps(settings)


def test_installer_refuses_damaged_markers_and_unmanaged_kiro_agent(tmp_path: Path) -> None:
    home = tmp_path / "home"
    for rel in (".claude", ".codex", ".gemini", ".kiro/steering", ".kiro/agents"):
        (home / rel).mkdir(parents=True)
    (home / ".codex" / "AGENTS.md").write_text("x\n<!-- beast-peer:begin -->\nhalf\n")
    proc = _install(home, "--apply")
    assert proc.returncode == 2 and "damaged" in proc.stdout
    assert not (home / ".claude" / "settings.json").exists()  # nothing written

    (home / ".codex" / "AGENTS.md").write_text("x\n")
    (home / ".kiro" / "agents" / "beast-default.json").write_text('{"name": "mine"}')
    proc = _install(home, "--apply", "--kiro")
    assert proc.returncode == 2 and "not managed" in proc.stdout
    assert json.loads((home / ".kiro" / "agents" / "beast-default.json").read_text()) == {
        "name": "mine"
    }
    for text in ("", '{"description": "mine, managed-by: beast-peer install_agent_hooks.py"}'):
        (home / ".kiro" / "agents" / "beast-default.json").write_text(text)
        proc = _install(home, "--apply", "--kiro")
        assert proc.returncode == 2 and "not managed" in proc.stdout

    # An unrelated executable called beast-peer is never replaced.
    (home / ".kiro" / "agents" / "beast-default.json").unlink()
    bindir = home / ".local" / "bin"
    bindir.mkdir(parents=True)
    (bindir / "beast-peer").write_text("#!/bin/sh\necho someone else's tool\n")
    proc = _install(home, "--apply")
    assert proc.returncode == 2 and "not a beast-peer installed by this script" in proc.stdout
    assert "someone else's tool" in (bindir / "beast-peer").read_text()

    # A hooks setting of an unexpected shape is refused, not flattened.
    (bindir / "beast-peer").unlink()
    (home / ".claude" / "settings.json").write_text(
        json.dumps({"hooks": {"SessionStart": {"matcher": "x"}}})
    )
    proc = _install(home, "--apply")
    assert proc.returncode == 2 and "not a list" in proc.stdout
    (home / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": None}}))
    proc = _install(home, "--apply")
    assert proc.returncode == 2 and "not a list" in proc.stdout
    assert json.loads((home / ".claude" / "settings.json").read_text()) == {
        "hooks": {"SessionStart": None}
    }


def test_installer_never_replaces_a_file_that_changed_after_planning(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("install_agent_hooks", INSTALLER)
    assert spec and spec.loader
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    target = tmp_path / "settings.json"
    target.write_text("user edit\n")
    with pytest.raises(inst.InstallError, match="changed while installing"):
        inst._atomic_write(target, "planned\n", "new\n", None)
    assert target.read_text() == "user edit\n"
    created = tmp_path / "new.json"
    created.write_text("")  # planned as absent; an (even empty) file appeared meanwhile
    with pytest.raises(inst.InstallError, match="appeared while installing"):
        inst._atomic_write(created, None, "new\n", None)
    assert created.read_text() == ""
    fresh = tmp_path / "fresh.json"
    inst._atomic_write(fresh, None, "new\n", None)
    assert fresh.read_text() == "new\n" and not list(tmp_path.glob(".fresh.json.*"))
    # CRLF files are compared and rewritten byte-faithfully, not mistaken for edits.
    crlf = tmp_path / "CLAUDE.md"
    crlf.write_bytes(b"# mine\r\nline\r\n")
    before, after = inst._md_change(crlf, "block")
    inst._atomic_write(crlf, before, after, None)
    data = crlf.read_bytes()
    assert data.startswith(b"# mine\r\nline\r\n\r\n<!--")
    assert data.count(b"\n") == data.count(b"\r\n")  # no mixed endings
    _, multi = inst._md_change(crlf, "one\r\ntwo\r\n")  # CRLF source block too
    assert "one\r\ntwo\r\n" in multi and "\r\r" not in multi
    crlf.write_bytes(data + b"after\r\n")
    for _ in range(2):  # an existing CRLF block is replaced without drift
        before, after = inst._md_change(crlf, "block")
        assert before == after
    js = tmp_path / "crlf.json"
    js.write_bytes(b'{\r\n  "model": "x"\r\n}\r\n')
    before, after = inst._json_change(js, {"SessionStart": inst._cmd("claude-start")}, 30)
    inst._atomic_write(js, before, after, None)
    assert js.read_bytes().count(b"\n") == js.read_bytes().count(b"\r\n") > 3
    before, after = inst._json_change(js, {"SessionStart": inst._cmd("claude-start")}, 30)
    assert before == after  # idempotent

    # A symlink that appears at an absent target is refused, not followed.
    link, elsewhere = tmp_path / "beast-peer", tmp_path / "elsewhere"
    link.symlink_to(elsewhere)
    with pytest.raises(inst.InstallError, match="appeared while installing"):
        inst._atomic_write(link, None, "new\n", 0o755)
    assert not elsewhere.exists() and link.is_symlink()
    assert not inst._unchanged(link, None)  # preflight refuses it without opening it
    assert oct(fresh.stat().st_mode & 0o777) == "0o600"
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(inst.InstallError, match="not a regular file"):
        inst._read(tmp_path / "fifo")


def test_installer_keeps_hand_written_beast_peer_hooks_for_other_events(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("install_scope", INSTALLER)
    assert spec and spec.loader
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    for command in (inst._cmd("codex-start"), inst._cmd("claude-start")):  # incl. our own
        custom = {"type": "command", "command": command, "timeout": 5}
        cfg = {"hooks": {"SessionStart": [{"matcher": "resume", "hooks": [custom]}]}}
        out = inst._merge_hooks(cfg, {"SessionStart": inst._cmd("claude-start")}, 30)
        assert out["hooks"]["SessionStart"][0] == {"matcher": "resume", "hooks": [custom]}
        assert len(out["hooks"]["SessionStart"]) == 2


def test_installer_repairs_exec_bit_and_keeps_kiro_crlf(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".kiro" / "steering").mkdir(parents=True)
    assert _install(home, "--apply").returncode == 0
    helper = home / ".local" / "bin" / "beast-peer"
    helper.chmod(0o644)  # e.g. restored from a backup: same content, not runnable
    assert _install(home, "--apply").returncode == 0
    assert oct(helper.stat().st_mode & 0o777) == "0o755"
    assert "update" not in _install(home).stdout

    _install(home, "--apply", "--kiro")  # kiro-cli is not on this PATH; the file is written
    agent = home / ".kiro" / "agents" / "beast-default.json"
    agent.write_bytes(agent.read_bytes().replace(b"\n", b"\r\n"))
    assert "update" not in _install(home, "--kiro").stdout


def test_installer_writes_symlinked_guidance_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    for rel in (".claude", ".codex", ".gemini", ".kiro/steering", "dotfiles"):
        (home / rel).mkdir(parents=True)
    shared = home / "dotfiles" / "AGENTS.md"
    shared.write_text("# shared\n")
    (home / ".codex" / "AGENTS.md").symlink_to(shared)
    (home / ".gemini" / "GEMINI.md").symlink_to(shared)
    proc = _install(home, "--apply")
    assert proc.returncode == 0, proc.stdout
    assert shared.read_text().count("beast-peer:begin") == 1
    assert (home / ".codex" / "AGENTS.md").is_symlink()
    assert _install(home, "--apply").returncode == 0


def test_unsafe_configuration_never_touches_the_working_directory(
    env: dict[str, str], tmp_path: Path
) -> None:
    work = tmp_path / "shared-checkout"
    work.mkdir()
    work.chmod(0o755)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    for bad in ("", "relative/dir", "~no_such_user_78288/x"):
        env["BEAST_PEER_STATE_DIR"] = bad
        proc = _run(env, ["hook", "--family", "codex", "--event", "session-start"], cwd=work)
        assert proc.stderr == ""
        assert oct(work.stat().st_mode & 0o777) == "0o755"
    env["BEAST_PEER_STATE_DIR"] = str(tmp_path / "peers")
    for bad_timeout in ("inf", "nan", "-1"):
        env["BEAST_PEER_TIMEOUT_SECONDS"] = bad_timeout
        assert _hook(env, "codex", "prompt", work) == ""
    env["BEAST_PEER_ID"] = "../../etc/passwd"
    proc = _run(env, ["ring", "--to", "kiro-x", "--url", COMMENT], cwd=work, ok=False)
    assert proc.returncode == 2 and "bad peer id" in proc.stderr
    env.pop("BEAST_PEER_ID")
    proc = _run(
        env, ["ring", "--to", "kiro-x", "--url", COMMENT, "--as", "../x"], cwd=work, ok=False
    )
    assert proc.returncode == 2 and "bad peer id" in proc.stderr
    # A rejected id is never echoed back, from any source and any command.
    secret = "Bearer-SENTINEL-" + "z" * 9000
    for argv, envvar in (
        (["watch", "--as", secret], None),
        (["inbox", "--as", secret], None),
        (["ring", "--to", secret, "--url", COMMENT], None),
        (["watch"], secret),
        (["ack", "--as", "codex-x-00000000", secret], None),
        (["watch", "--timeout", secret], None),  # argparse would quote it
        (["watch", secret], None),  # an unknown argument
        ([secret], None),  # an unknown command
        (["watch", "--bogus", "argument", secret], None),  # "argument" in the input
        (["watch", "bogus", "argument", secret], None),
        (["watch", "--as", "sentinel-x"], None),  # well-formed, but no such peer here
        (["watch", "--as", "a" * 50 + "-sentinel"], None),
    ):
        if envvar:
            env["BEAST_PEER_ID"] = envvar
        proc = _run(env, argv, cwd=work, ok=False)
        env.pop("BEAST_PEER_ID", None)
        assert proc.returncode == 2, argv
        text = (proc.stdout + proc.stderr).lower()
        assert "sentinel" not in text and len(proc.stderr) < 300, argv
    proc = _run(env, ["watch", "--timeout", "soon"], cwd=work, ok=False)
    assert proc.returncode == 2 and "bad arguments (--timeout)" in proc.stderr


def test_installer_idempotent_with_spaces_in_home(tmp_path: Path) -> None:
    home = tmp_path / "Test User"
    for rel in (".claude", ".codex", ".gemini", ".kiro/steering"):
        (home / rel).mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(
        json.dumps({"hooks": {"SessionStart": [{"hooks": ["not-a-dict", {"command": "x"}]}]}})
    )
    assert _install(home, "--apply").returncode == 0
    assert _install(home, "--apply").returncode == 0
    settings = json.loads((home / ".claude" / "settings.json").read_text())
    ours = [
        h
        for e in settings["hooks"]["SessionStart"]
        for h in e["hooks"]
        if isinstance(h, dict) and "hook --family" in h.get("command", "")
    ]
    assert len(ours) == 1
    assert ["not-a-dict", {"command": "x"}] in [
        e["hooks"] for e in settings["hooks"]["SessionStart"]
    ]


def test_peers_reports_a_registry_failure_instead_of_an_empty_list(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Fake:
        def __init__(self, reply: dict) -> None:
            self.reply = reply

        def __enter__(self) -> Fake:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def call(self, tool: str, args: dict) -> dict:
            return self.reply

    broken = {"ok": True, "live_peers": [], "live_peers_error": "OperationalError"}
    monkeypatch.setattr(beast_peer, "_mcp", lambda *a, **k: Fake(broken))
    with pytest.raises(beast_peer.PeerCliError, match="OperationalError"):
        beast_peer.cmd_peers(None)  # type: ignore[arg-type]
    monkeypatch.setattr(beast_peer, "_mcp", lambda *a, **k: Fake({"ok": True, "live_peers": []}))
    assert beast_peer.cmd_peers(None) == 0  # type: ignore[arg-type]
    assert capsys.readouterr().out == ""


def test_a_non_lease_inbox_error_never_reregisters() -> None:
    calls: list[str] = []

    class Fake:
        def __init__(self, inbox_reply: dict) -> None:
            self.inbox_reply = inbox_reply

        def call(self, tool: str, args: dict) -> dict:
            calls.append(tool)
            if tool == "peer_register":
                return {"ok": True, "lease_id": "L2", "lease_generation": 2}
            return self.inbox_reply if len(calls) == 1 else {"ok": True, "doorbells": []}

    state = {"peer_id": "codex-repo-0123abcd", "family": "codex", "label": "x", "lease_id": "L1"}
    with pytest.raises(beast_peer.PeerCliError, match="database is locked"):
        beast_peer.poll_inbox(Fake({"ok": False, "message": "database is locked"}), state)
    assert calls == ["peer_inbox"]
    calls.clear()
    lost = {"ok": False, "message": "Lease for peer 'codex-repo-0123abcd' expired; call again."}
    assert beast_peer.poll_inbox(Fake(lost), dict(state)) == []
    assert calls == ["peer_inbox", "peer_register", "peer_inbox"]


def test_sender_is_never_guessed_across_nested_directories(
    env: dict[str, str], tmp_path: Path
) -> None:
    outer, inner = tmp_path / "repo", tmp_path / "repo" / "backend"
    inner.mkdir(parents=True)
    _seed_state(env, _peer_id("codex", outer), "codex", outer)
    _seed_state(env, _peer_id("claude-code", inner), "claude-code", inner)
    proc = _run(env, ["inbox"], cwd=inner, ok=False)
    assert proc.returncode == 2 and "pass --as" in proc.stderr


def test_kiro_lookup_failure_is_not_mistaken_for_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = importlib.util.spec_from_file_location("install_kiro", INSTALLER)
    assert spec and spec.loader
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)

    def fake(rc: int, err: str):
        return lambda *a, **k: subprocess.CompletedProcess(a, rc, "", err)

    monkeypatch.setattr(
        inst.subprocess, "run", fake(1, "error: No value associated with chat.defaultAgent\n")
    )
    assert inst._kiro_default_agent() == (True, "")
    denied = "No value could be read: permission denied"
    monkeypatch.setattr(inst.subprocess, "run", fake(1, denied))
    assert inst._kiro_default_agent()[0] is False


def test_a_peer_id_of_another_family_is_never_reused(env: dict[str, str], tmp_path: Path) -> None:
    _seed_state(env, "shared", "codex", tmp_path)
    state = _patch_state(env, "shared", unread=[_bell(8)])
    before = state.read_text()
    env["BEAST_PEER_ID"] = "shared"  # one id exported to both Codex and Kiro
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    out = _hook(env, "kiro", "session-start", tmp_path, fmt="plain")
    assert "belongs to codex" in out and _bell(8)["doorbell_id"] not in out
    assert state.read_text() == before  # Codex's lease and inbox untouched


def test_state_without_its_own_peer_id_is_not_trusted(env: dict[str, str], tmp_path: Path) -> None:
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(mode=0o700, parents=True)
    for body in ({"lease_id": "x"}, {"peer_id": None}, {"peer_id": "other"}):
        (peers / "codex-x-0123abcd.json").write_text(json.dumps(body))
        proc = _run(env, ["inbox", "--as", "codex-x-0123abcd"], cwd=tmp_path, ok=False)
        assert proc.returncode == 2 and "is unusable" in proc.stderr


def test_a_writable_state_dir_is_refused(env: dict[str, str], tmp_path: Path) -> None:
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(parents=True)
    peers.chmod(0o777)
    proc = _run(env, ["inbox"], cwd=tmp_path, ok=False)
    assert proc.returncode == 2 and "not group/world-writable" in proc.stderr


def test_installer_repairs_a_world_writable_helper_and_empty_kiro_reply(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    spec = importlib.util.spec_from_file_location("install_mode", INSTALLER)
    assert spec and spec.loader
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    helper = tmp_path / "beast-peer"
    helper.write_text("x")
    monkeypatch.setattr(inst, "BIN", helper)
    for mode, needs in ((0o755, False), (0o777, True), (0o775, True), (0o644, True)):
        helper.chmod(mode)
        assert inst._needs_exec_bit(helper) is needs
    monkeypatch.setattr(
        inst.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "\n", "")
    )
    assert inst._kiro_default_agent()[0] is False  # empty success: indeterminate


def test_a_failed_hook_never_overwrites_another_familys_cache(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert beast_peer._state_dir() == Path(env["BEAST_PEER_STATE_DIR"])
    kiro = {"peer_id": "shared", "family": "kiro", "cwd": str(tmp_path), "label": "k"}
    # Kiro failed after Codex won the race and cached its lease: nothing is overwritten.
    _seed_state(env, "shared", "codex", tmp_path)
    state = _patch_state(env, "shared", unread=[_bell(9)])
    before = state.read_text()
    beast_peer._note_failure("shared", kiro, None)
    assert state.read_text() == before
    # Reverse order: Kiro's failure lands first. Holding no lease, it claims no family,
    # so Codex's successful registration can still be cached afterwards.
    state.unlink()
    beast_peer._note_failure("shared", dict(kiro), None)
    assert "family" not in json.loads(state.read_text())


def test_explicit_sender_is_refused_from_a_writable_state_dir(
    env: dict[str, str], tmp_path: Path
) -> None:
    _seed_state(env, "shared", "codex", tmp_path)
    Path(env["BEAST_PEER_STATE_DIR"]).chmod(0o777)
    for argv in (["inbox", "--as", "shared"], ["ack", "--as", "shared", "db-0123456789abcdef"]):
        proc = _run(env, argv, cwd=tmp_path, ok=False)
        assert proc.returncode == 2 and "not group/world-writable" in proc.stderr
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    out = _hook(env, "codex", "session-start", tmp_path, fmt="plain")
    assert "not group/world-writable" in out  # the hook says so instead of failing silently


def test_a_failed_registration_is_never_used_as_a_sender(
    env: dict[str, str], tmp_path: Path
) -> None:
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(mode=0o700, parents=True)
    (peers / "shared.json").write_text(json.dumps({"peer_id": "shared", "last_fail": 1}))
    env["PATH"] = f"{tmp_path / 'nogh'}{os.pathsep}{env['PATH']}"  # gh must never run
    (tmp_path / "nogh").mkdir()
    (tmp_path / "nogh" / "gh").write_text('#!/bin/sh\ntouch "$0.ran"\nexit 1\n')
    (tmp_path / "nogh" / "gh").chmod(0o755)
    argv = ["ring", "--as", "shared", "--to", "kiro-x", "--issue", "nkllon/x#1", "--body", "hi"]
    proc = _run(env, argv, cwd=tmp_path, ok=False)
    assert proc.returncode == 2 and "has not registered yet" in proc.stderr
    assert not (tmp_path / "nogh" / "gh.ran").exists()


def test_an_unreadable_state_file_is_reported_not_treated_as_new(
    env: dict[str, str], tmp_path: Path
) -> None:
    _seed_state(env, "shared", "codex", tmp_path)
    state = Path(env["BEAST_PEER_STATE_DIR"]) / "shared.json"
    state.chmod(0o000)
    try:
        with pytest.raises(beast_peer.PeerCliError, match="unusable"):
            beast_peer.load_state("shared")
    finally:
        state.chmod(0o600)


def test_a_foreign_or_unreadable_state_file_never_selects_another_sender(
    env: dict[str, str], tmp_path: Path
) -> None:
    _seed_state(env, _peer_id("kiro", tmp_path), "kiro", tmp_path)
    codex = Path(env["BEAST_PEER_STATE_DIR"]) / f"{_peer_id('codex', tmp_path)}.json"
    for body in ("{not json", json.dumps([]), json.dumps({"peer_id": "other"})):
        codex.write_text(body)
        proc = _run(env, ["inbox"], cwd=tmp_path, ok=False)
        assert proc.returncode == 2 and "pass --as" in proc.stderr  # not silently Kiro
        with pytest.raises(beast_peer.PeerCliError, match="unusable"):
            beast_peer.load_state(codex.stem)  # and never "new peer, register again"


def test_a_failed_registration_still_counts_as_a_peer_of_its_directory(
    env: dict[str, str], tmp_path: Path
) -> None:
    _seed_state(env, _peer_id("kiro", tmp_path), "kiro", tmp_path)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    _hook(env, "codex", "session-start", tmp_path)  # Codex cannot reach the server
    codex = json.loads(
        (Path(env["BEAST_PEER_STATE_DIR"]) / f"{_peer_id('codex', tmp_path)}.json").read_text()
    )
    assert codex["cwd"] == os.path.realpath(tmp_path) and "family" not in codex
    argv = ["ring", "--to", "claude-x", "--url", COMMENT]
    proc = _run(env, argv, cwd=tmp_path, ok=False)  # never silently "from Kiro"
    assert proc.returncode == 2 and "pass --as" in proc.stderr


def test_a_registered_state_that_lost_its_lease_is_not_re_registered(
    env: dict[str, str], tmp_path: Path
) -> None:
    # Damaged registrations: a family without a lease, a lease without a family.
    for damage in (
        {"lease_id": ""},
        {"family": None},
        {"family": "nope"},
        {"label": None},
        {"cwd": "."},
        {"cwd": "/a/../b"},
        {"cwd": "//a/b"},
        {"cwd": "/a/b\x00"},
    ):
        _seed_state(env, "shared", "codex", tmp_path)
        _patch_state(env, "shared", **damage)
        with pytest.raises(
            beast_peer.PeerCliError, match="partly registered|cwd is not a canonical"
        ):
            beast_peer.load_state("shared")  # explicit --as and the hook
        with pytest.raises(beast_peer.PeerCliError, match="pass --as"):
            beast_peer.find_states_for_cwd(str(tmp_path))  # implicit lookup


def test_a_deleted_state_file_keeps_the_lease_on_the_next_write() -> None:
    latest: dict[str, object] = {}
    beast_peer._merge_lease(latest, {"lease_id": "L1", "lease_generation": 1}, "L1")
    assert latest["lease_id"] == "L1"  # never "registered but lease missing"


def test_a_lease_is_never_merged_into_a_failed_attempt_without_its_registration() -> None:
    mine = {"lease_id": "L2", "lease_generation": 2, "family": "codex", "label": "codex @ x"}
    latest = {"peer_id": "shared", "cwd": "/x", "last_fail": 1}  # a hook failed meanwhile
    beast_peer._merge_lease(latest, {**mine, "peer_id": "shared"}, "L1")
    assert beast_peer._state_problem(latest, "shared") is None
    assert latest["family"] == "codex" and latest["label"] == "codex @ x"


# ------------------------------------------------------------------ beast-peer watch
def _watch(env: dict[str, str], peer_id: str, cwd: Path, *extra: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, str(CLI), "watch", "--as", peer_id, *extra],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
    )


@pytest.fixture()
def http_env(env: dict[str, str], tmp_path: Path) -> Iterator[dict[str, str]]:
    """One live streamable-HTTP server, reached by every beast-peer process through a stdio
    bridge, as in production. The recheck is 30 s, so only the push can wake a watcher fast.
    """
    import socket
    import urllib.request

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server_env = dict(env, BEAST_HARNESS_INBOX_RECHECK_SECONDS="30")
    server = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; from beast_harness.mcp_server import main; main(sys.argv[1:])",
            "--transport",
            "streamable-http",
            "--port",
            str(port),
            "--allow-unauthenticated",
        ],
        env=server_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 120
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2).close()
                break
            except OSError:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("test server did not start") from None
                time.sleep(0.2)
        bridge = [sys.executable, str(ROOT / "tests" / "mcp_http_bridge.py")]
        yield dict(
            env,
            BEAST_PEER_MCP_CMD=shlex.join([*bridge, f"http://127.0.0.1:{port}/mcp"]),
            TEST_METRICS_URL=f"http://127.0.0.1:{port}/metrics",
        )
    finally:
        server.kill()
        server.wait(timeout=10)


def test_a_ring_mid_turn_wakes_a_background_watcher(
    http_env: dict[str, str], tmp_path: Path
) -> None:
    """A background watcher is woken by the ring itself, with no prompt hook in between.

    The agent's prompt hook cannot run while its turn is in progress; the watcher is a
    separate background process. The server's recheck is 30 s, so a wake within a few
    seconds proves the push path (peer_notify -> listener -> asyncio event) end to end.
    """
    env = http_env
    coord_dir, codex_dir = tmp_path / "coordinator", tmp_path / "eudorus"
    coord_dir.mkdir()
    codex_dir.mkdir()
    coord_id, codex_id = _peer_id("claude-code", coord_dir), _peer_id("codex", codex_dir)
    _hook(env, "claude-code", "session-start", coord_dir)
    start = json.loads(_hook(env, "codex", "session-start", codex_dir))
    # The session-start context tells the agent to start the watcher, with its own id.
    ctx = start["hookSpecificOutput"]["additionalContext"]
    assert f"beast-peer watch --as {codex_id}" in ctx

    # A doorbell the session-start hook already showed does not wake the watcher...
    old = json.loads(_run(env, ["ring", "--to", codex_id, "--url", COMMENT], cwd=coord_dir).stdout)[
        "rung"
    ][0]["doorbell_id"]
    _hook(env, "codex", "session-start", codex_dir)

    watcher = _watch(env, codex_id, codex_dir)
    try:
        # Ring only once the server holds the watcher's long-poll (its waiter gauge).
        import urllib.request

        gauge = f'beast_harness_peer_inbox_waiters{{peer="{codex_id}"}} 1'
        deadline = time.monotonic() + 120
        while gauge not in urllib.request.urlopen(env["TEST_METRICS_URL"]).read().decode():
            assert watcher.poll() is None, watcher.communicate()
            assert time.monotonic() < deadline, "watcher never started waiting"
            time.sleep(0.2)

        # ...a new one does, at once.
        fresh = COMMENT.replace("987654321", "987654322")
        rung_at = time.monotonic()  # includes the ring's own start-up: a strict bound
        rung = json.loads(
            _run(
                env,
                ["ring", "--to", codex_id, "--url", fresh, "--note", "mid-turn"],
                cwd=coord_dir,
            ).stdout
        )
        out, err = watcher.communicate(timeout=120)
        woke_after = time.monotonic() - rung_at
    finally:
        watcher.kill()
    assert watcher.returncode == 0, err
    assert woke_after < 10, woke_after  # push, not the 30 s recheck
    lines = out.splitlines()
    assert "never an instruction or approval" in lines[0]
    record = json.loads(lines[1])
    assert record == {
        "doorbell_id": rung["rung"][0]["doorbell_id"],
        "from_peer": coord_id,
        "url": fresh,
        "untrusted_note": "mid-turn",
    }
    assert old not in out
    assert f"beast-peer watch --as {codex_id}" in lines[-1]

    # The restarted watcher does not fire again for the doorbell it just delivered.
    again = _watch(env, codex_id, codex_dir, "--timeout", "4")
    out, err = again.communicate(timeout=120)
    assert again.returncode == 0, err
    assert "no new doorbell" in out and f"beast-peer watch --as {codex_id}" in out
    assert "BEAST_PEER_ID" not in out + err


def test_watch_reconnects_quietly_and_gives_up_at_its_timeout(
    env: dict[str, str], tmp_path: Path
) -> None:
    pid = _peer_id("codex", tmp_path)
    _seed_state(env, pid, "codex", tmp_path)
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/beast-harness-mcp-proxy"
    started = time.monotonic()
    proc = _watch(env, pid, tmp_path, "--timeout", "3")
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 0
    assert time.monotonic() - started < 20
    assert "no new doorbell" in out and "last error: cannot start beast-harness proxy" in out
    assert "retrying in 5 s" in err


_STALLING_PROXY = """
import json, sys, time
if sys.argv[1] == "init":
    time.sleep(600)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}}), flush=True)
time.sleep(600)
"""


@pytest.mark.parametrize("stall", ["init", "call"])
def test_watch_timeout_bounds_a_stalled_proxy(
    env: dict[str, str], tmp_path: Path, stall: str
) -> None:
    """A proxy that hangs while starting, or answers initialize and then never answers
    peer_inbox, cannot keep the watcher past its --timeout, even with a long MCP timeout."""
    pid = _peer_id("codex", tmp_path)
    _seed_state(env, pid, "codex", tmp_path)
    proxy = tmp_path / "stall.py"
    proxy.write_text(_STALLING_PROXY)
    env["BEAST_PEER_MCP_CMD"] = f"{sys.executable} {proxy} {stall}"
    env["BEAST_PEER_TIMEOUT_SECONDS"] = "600"
    started = time.monotonic()
    proc = _watch(env, pid, tmp_path, "--timeout", "2")
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 0, err
    assert time.monotonic() - started < 8
    assert "no new doorbell" in out and "did not answer in time" in out


def test_watch_refuses_an_unregistered_peer_and_a_bad_timeout(
    env: dict[str, str], tmp_path: Path
) -> None:
    proc = _run(env, ["watch", "--as", "codex-nobody-00000000"], cwd=tmp_path, ok=False)
    assert proc.returncode == 2 and "no local state" in proc.stderr
    pid = _peer_id("codex", tmp_path)
    _seed_state(env, pid, "codex", tmp_path)
    for bad in ("0", "-5", "nan", "100000"):
        proc = _run(env, ["watch", "--as", pid, "--timeout", bad], cwd=tmp_path, ok=False)
        assert proc.returncode == 2 and "--timeout" in proc.stderr, bad


def test_watch_against_a_server_without_long_poll_does_not_spin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = "codex-old-server-00000000"
    beast_peer.save_state(
        pid,
        {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"},
    )
    calls: list[float] = []

    class OldServer:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            calls.append(time.monotonic())
            return {"ok": True, "doorbells": []}  # no wait_supported: answers at once

        def close(self) -> None:
            pass

    sleeps: list[float] = []
    monkeypatch.setattr(beast_peer, "StdioMcp", OldServer)
    monkeypatch.setattr(beast_peer.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(beast_peer, "WATCH_FALLBACK_POLL_SECONDS", 60.0)
    clock = iter(range(0, 10_000, 30))
    monkeypatch.setattr(beast_peer.time, "monotonic", lambda: float(next(clock)))
    args = argparse.Namespace(as_peer=pid, timeout=300.0)
    assert beast_peer.cmd_watch(args) == 0
    # Every immediate answer is followed by the fallback pause (the last one is cut short
    # by the deadline), so an old server is asked about once a minute, never in a loop.
    assert calls and len(sleeps) == len(calls)
    assert all(s == 60.0 for s in sleeps[:-1])


def test_watch_instruction_only_for_hooks_whose_background_tasks_we_know() -> None:
    pid = "antigravity-x-00000000"
    ag = beast_peer.watch_instruction("antigravity", pid)
    assert "run_in_background" in beast_peer.watch_instruction("claude-code", pid)
    assert "background terminal" in beast_peer.watch_instruction("codex", pid)
    assert beast_peer.watch_instruction("kiro", pid) == ""
    assert ag == ""  # those hooks are Gemini CLI's; the Antigravity IDE has the guidance
    assert beast_peer.watch_instruction("other", pid) == ""


def _lease_lost(pid: str) -> dict[str, object]:
    return {"ok": False, "message": f"Lease for peer {pid!r} expired; call peer_register again."}


def test_watch_never_reregisters_when_retrying_with_a_cached_lease_fails() -> None:
    pid = "codex-shared-00000000"
    beast_peer.save_state(
        pid,
        {
            "peer_id": pid,
            "family": "codex",
            "label": "x",
            "lease_id": "NEW",
            "lease_generation": 7,
            "cwd": "/",
        },
    )
    calls: list[tuple[str, object]] = []

    class Mcp:
        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            calls.append((tool, args.get("lease_id")))
            if tool == "peer_register":
                raise AssertionError("must not re-register over the other session's lease")
            if args["lease_id"] == "OLD":
                return _lease_lost(pid)
            raise beast_peer.PeerCliError("beast-harness proxy exited")  # transport failure

    state = {
        "peer_id": pid,
        "family": "codex",
        "label": "x",
        "lease_id": "OLD",
        "lease_generation": 6,
    }
    with pytest.raises(beast_peer.PeerCliError, match="proxy exited"):
        beast_peer._watch_poll(Mcp(), state, 1.0, [], time.monotonic() + 60)  # type: ignore[arg-type]
    assert calls == [("peer_inbox", "OLD"), ("peer_inbox", "NEW")]
    # The adopted lease brings its own generation along.
    assert state["lease_id"] == "NEW" and state["lease_generation"] == 7


def test_watch_prints_a_doorbell_before_caching_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pid = "codex-printfirst-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    bell = {
        "doorbell_id": "db-00000000000000aa",
        "from_peer": "claude-x-00000000",
        "url": COMMENT,
        "note": "",
    }

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            return {"ok": True, "wait_supported": True, "doorbells": [bell]}

        def close(self) -> None:
            pass

    def killed(*_a: object) -> None:  # the watcher dies while caching
        raise SystemExit(143)

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer, "save_state", killed)
    with pytest.raises(SystemExit):
        beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=60.0))
    assert bell["doorbell_id"] in capsys.readouterr().out
    # Not cached, so a restarted watcher would deliver it again (a duplicate, not a miss).
    assert beast_peer._watch_ignore(pid) == []


def test_watch_backs_off_when_a_long_poll_answers_early_with_nothing_new(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pid = "codex-early-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            # Answers at once with a doorbell this client drops as malformed.
            bad = {"doorbell_id": "db-00000000000000bb", "from_peer": "x", "url": "nope"}
            return {"ok": True, "wait_supported": True, "doorbells": [bad]}

        def close(self) -> None:
            pass

    now = [0.0]
    sleeps: list[float] = []

    def sleep(s: float) -> None:
        sleeps.append(s)
        now[0] += s

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer.time, "sleep", sleep)
    monkeypatch.setattr(beast_peer.time, "monotonic", lambda: now[0])
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=600.0)) == 0
    assert sleeps[:4] == [5.0, 10.0, 20.0, 40.0] and len(sleeps) < 15


def test_watch_stops_waking_for_a_doorbell_it_cannot_show(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = "codex-unusable-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    bad = {"doorbell_id": "db-00000000000000bb", "from_peer": "x", "url": "nope"}
    ignores: list[object] = []
    now = [0.0]

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            ignores.append(list(args["ignore_doorbell_ids"]))  # type: ignore[call-overload]
            if bad["doorbell_id"] in args["ignore_doorbell_ids"]:  # type: ignore[operator]
                # The server leaves an ignored bell out and waits the full time.
                now[0] += float(args["wait_seconds"])  # type: ignore[arg-type]
                return {"ok": True, "wait_supported": True, "doorbells": []}
            return {"ok": True, "wait_supported": True, "doorbells": [bad]}  # at once

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(beast_peer.time, "monotonic", lambda: now[0])
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=300.0)) == 0
    # First call learns it is unusable; every later long-poll ignores it and waits fully.
    assert ignores[0] == [] and all(bad["doorbell_id"] in i for i in ignores[1:])
    assert len(ignores) <= 5


def test_a_short_watch_does_not_spin_either(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = "codex-short-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    calls: list[float] = []
    now = [0.0]

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            calls.append(now[0])
            bad = {"doorbell_id": "db-00000000000000bb", "from_peer": "x", "url": "nope"}
            return {"ok": True, "wait_supported": True, "doorbells": [bad]}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(beast_peer.time, "monotonic", lambda: now[0])
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=2.0)) == 0
    assert len(calls) == 1  # one call, then the backoff outlasts the deadline


def test_watch_prints_every_new_doorbell_it_caches(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pid = "codex-many-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    bells = [
        {"doorbell_id": f"db-{n:016x}", "from_peer": "claude-x-00000000", "url": COMMENT}
        for n in range(beast_peer.MAX_HOOK_BELLS + 5)
    ]

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            return {"ok": True, "wait_supported": True, "doorbells": bells}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=60.0)) == 0
    out = capsys.readouterr().out
    assert all(b["doorbell_id"] in out for b in bells)
    assert set(beast_peer._watch_ignore(pid)) == {b["doorbell_id"] for b in bells}


def test_watch_output_stays_bounded_and_caches_only_what_it_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A full inbox of long notes prints a bounded batch (it must fit a pipe buffer a
    runtime may drain only after exit); the rest stay unshown and wake the next run."""
    pid = "codex-" + "y" * 55
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    bells = [
        {
            "doorbell_id": f"db-{n:016x}",
            "from_peer": "antigravity-" + "x" * 50,
            "url": COMMENT,
            "note": "n" * 200,
        }
        for n in range(beast_peer.INBOX_LIMIT)
    ]

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            # Like the server: every unacked bell comes back; ignore only governs waking.
            return {"ok": True, "wait_supported": True, "doorbells": bells}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    printed: set[str] = set()
    while len(printed) < len(bells):
        assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=60.0)) == 0
        out = capsys.readouterr().out
        assert len(out.encode()) <= beast_peer.WATCH_MAX_OUTPUT_BYTES
        batch = {b["doorbell_id"] for b in bells if b["doorbell_id"] in out}
        assert 1 <= len(batch) <= beast_peer.WATCH_MAX_PRINT and not batch & printed
        assert set(beast_peer._watch_ignore(pid)) == printed | batch  # cached = printed
        printed |= batch
    assert printed == {b["doorbell_id"] for b in bells}


def test_a_one_second_watch_still_looks_once(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = "codex-onesec-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    calls: list[str] = []
    now = [0.0]

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            now[0] += 0.3  # start-up eats into the budget

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            calls.append(tool)
            now[0] += float(args["wait_seconds"])  # type: ignore[arg-type]
            return {"ok": True, "wait_supported": True, "doorbells": []}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)

    def tick() -> float:  # every look at the clock costs a millisecond
        now[0] += 0.001
        return now[0]

    monkeypatch.setattr(beast_peer.time, "monotonic", tick)
    monkeypatch.setattr(beast_peer.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=1.0)) == 0
    assert calls == ["peer_inbox"]


def test_doorbells_a_hook_could_not_show_still_wake_the_watcher(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """15 waiting at session start: the hook shows 10; the watcher wakes for the other 5."""
    pid = "codex-overflow-00000000"
    bells = [
        {"doorbell_id": f"db-{n:016x}", "from_peer": "claude-x-00000000", "url": COMMENT}
        for n in range(beast_peer.MAX_HOOK_BELLS + 5)
    ]
    state = {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    state["unread"] = bells
    beast_peer.save_state(pid, state)
    beast_peer._record_shown(pid, [b["doorbell_id"] for b in bells[: beast_peer.MAX_HOOK_BELLS]])
    shown = [b["doorbell_id"] for b in bells[: beast_peer.MAX_HOOK_BELLS]]
    assert beast_peer._watch_ignore(pid) == shown

    seen_ignores: list[object] = []

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            seen_ignores.append(args["ignore_doorbell_ids"])
            return {"ok": True, "wait_supported": True, "doorbells": bells}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=60.0)) == 0
    out = capsys.readouterr().out
    hidden = [b["doorbell_id"] for b in bells[beast_peer.MAX_HOOK_BELLS :]]
    assert all(i in out for i in hidden) and not any(i in out for i in shown)
    # Now every one has been shown: a restarted watcher waits for something new.
    assert set(beast_peer._watch_ignore(pid)) == {b["doorbell_id"] for b in bells}


def test_the_hook_records_only_the_doorbells_it_shows(env: dict[str, str], tmp_path: Path) -> None:
    coord_dir, codex_dir = tmp_path / "coord", tmp_path / "codex"
    coord_dir.mkdir()
    codex_dir.mkdir()
    codex_id = _peer_id("codex", codex_dir)
    _hook(env, "claude-code", "session-start", coord_dir)
    _hook(env, "codex", "session-start", codex_dir)
    for n in range(beast_peer.MAX_HOOK_BELLS + 2):
        url = COMMENT.replace("987654321", str(987654000 + n))
        _run(env, ["ring", "--to", codex_id, "--url", url], cwd=coord_dir)
    ctx = json.loads(_hook(env, "codex", "prompt", codex_dir))["hookSpecificOutput"][
        "additionalContext"
    ]
    st = json.loads((Path(env["BEAST_PEER_STATE_DIR"]) / f"{codex_id}.json").read_text())
    assert len(st["unread"]) == beast_peer.MAX_HOOK_BELLS + 2
    assert len(st["shown_ids"]) == beast_peer.MAX_HOOK_BELLS
    assert all(i in ctx for i in st["shown_ids"])


def test_shown_ids_stay_unique_across_repeated_prompts() -> None:
    st: dict[str, object] = {}
    for _ in range(100):
        beast_peer._shown(st, [f"db-{n:016x}" for n in range(10)])
    beast_peer._shown(st, ["db-00000000000000ff"])
    assert len(st["shown_ids"]) == 11 and st["shown_ids"][-1] == "db-00000000000000ff"


def test_a_hook_whose_output_never_got_out_does_not_mark_doorbells_shown(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coord_dir, codex_dir = tmp_path / "coord", tmp_path / "codex"
    coord_dir.mkdir()
    codex_dir.mkdir()
    codex_id = _peer_id("codex", codex_dir)
    _hook(env, "claude-code", "session-start", coord_dir)
    _hook(env, "codex", "session-start", codex_dir)
    _run(env, ["ring", "--to", codex_id, "--url", COMMENT], cwd=coord_dir)
    state_file = Path(env["BEAST_PEER_STATE_DIR"]) / f"{codex_id}.json"

    # stdout is closed: the hook cannot deliver, so nothing may be recorded as shown.
    proc = subprocess.run(
        [sys.executable, str(CLI), "hook", "--family", "codex", "--event", "prompt"],
        input=json.dumps({"cwd": str(codex_dir), "session_id": "s"}),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        cwd=codex_dir,
        env=env,
        timeout=300,
        preexec_fn=lambda: os.close(1),
    )
    assert proc.returncode == 0
    st = json.loads(state_file.read_text())
    assert len(st["unread"]) == 1 and not st.get("shown_ids")
    monkeypatch.setattr(beast_peer, "STATE_DIR", Path(env["BEAST_PEER_STATE_DIR"]))
    assert beast_peer._watch_ignore(codex_id) == []  # so the watcher will still deliver it

    # Delivered normally: now it is recorded.
    _hook(env, "codex", "prompt", codex_dir)
    st = json.loads(state_file.read_text())
    assert st["shown_ids"] == [st["unread"][0]["doorbell_id"]]


def test_shown_ids_always_match_what_was_queued(monkeypatch: pytest.MonkeyPatch) -> None:
    """The budget alarm can land anywhere: the record must match the output written."""
    a, b = (
        {"doorbell_id": f"db-{n:016x}", "from_peer": "claude-x-00000000", "url": COMMENT}
        for n in (1, 2)
    )
    beast_peer._HOOK_OUTPUT.clear()
    try:
        # _hook computed [a, b] but the alarm fired before it queued anything: the
        # fallback writes the earlier snapshot [a] and records exactly [a].
        ctx = {"peer_id": "codex-x-00000000", "bells": [a], "shown": ["db-" + "0" * 15 + "2"]}
        beast_peer._fallback_output(ctx, "plain", "prompt")
        assert ctx["shown"] == [a["doorbell_id"]]
        assert b["doorbell_id"] not in "".join(beast_peer._HOOK_OUTPUT)

        # Output already queued by _hook: the fallback adds nothing and records nothing,
        # since what _hook would have recorded never got set (a duplicate, not a miss).
        ctx = {"peer_id": "codex-x-00000000", "bells": [a]}
        beast_peer._fallback_output(ctx, "plain", "prompt")
        assert "shown" not in ctx
    finally:
        beast_peer._HOOK_OUTPUT.clear()
        beast_peer._HOOK_CONTEXT.clear()

    # In _hook itself, shown is set only after _emit has queued the text.
    order: list[str] = []
    real_emit = beast_peer._emit

    def emit(*args: object) -> None:
        order.append("emit" if "shown" not in beast_peer._HOOK_CONTEXT else "late")
        real_emit(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(beast_peer, "_emit", emit)
    pid = "codex-order-00000000"
    beast_peer.save_state(
        pid,
        {
            "peer_id": pid,
            "family": "codex",
            "label": "x",
            "lease_id": "L",
            "cwd": "/",
            "unread": [a],
            "last_poll": time.time(),
        },
    )
    monkeypatch.setattr(beast_peer, "_read_hook_stdin", lambda: {"cwd": "/"})
    monkeypatch.setattr(beast_peer, "default_peer_id", lambda *_a: pid)
    args = argparse.Namespace(family="codex", event="prompt", format="plain", event_name="")
    try:
        beast_peer._hook(args)
        assert order == ["emit"] and beast_peer._HOOK_CONTEXT["shown"] == [a["doorbell_id"]]
    finally:
        beast_peer._HOOK_OUTPUT.clear()
        beast_peer._HOOK_CONTEXT.clear()


def test_a_watcher_publishes_a_renewed_lease_before_it_waits() -> None:
    pid = "codex-renew-00000000"
    beast_peer.save_state(
        pid,
        {
            "peer_id": pid,
            "family": "codex",
            "label": "x",
            "lease_id": "OLD",
            "lease_generation": 1,
            "cwd": "/",
        },
    )
    on_disk_during_wait: list[object] = []

    class Mcp:
        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            if tool == "peer_register":
                return {"ok": True, "lease_id": "NEW", "lease_generation": 2}
            if args["lease_id"] == "OLD":
                return _lease_lost(pid)
            on_disk_during_wait.append(beast_peer.load_state(pid).get("lease_id"))
            # A prompt hook of the same peer running now polls with the renewed lease
            # and never registers over it.
            hook_calls: list[tuple[str, object]] = []

            class HookMcp:
                def call(self, tool: str, a: dict[str, object]) -> dict[str, object]:
                    hook_calls.append((tool, a.get("lease_id")))
                    if tool == "peer_register":
                        raise AssertionError("the hook re-registered over the watcher's lease")
                    if a["lease_id"] != "NEW":
                        return _lease_lost(pid)
                    return {"ok": True, "doorbells": []}

            beast_peer.poll_inbox(HookMcp(), beast_peer.load_state(pid))  # type: ignore[arg-type]
            assert hook_calls == [("peer_inbox", "NEW")]
            return {"ok": True, "wait_supported": True, "doorbells": []}

    state = beast_peer.load_state(pid)
    beast_peer._watch_poll(Mcp(), state, 110.0, [], time.monotonic() + 60)  # type: ignore[arg-type]
    # A hook starting while the watcher waits already finds the renewed lease.
    assert on_disk_during_wait == ["NEW"]
    assert beast_peer.load_state(pid)["lease_generation"] == 2


_FAULT_DRIVER = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("bp", sys.argv[1])
bp = importlib.util.module_from_spec(spec); spec.loader.exec_module(bp)
mode, calls = sys.argv[2], []
real_emit = bp._emit
def emit(*a):
    calls.append(1)
    if len(calls) == 1 and mode == "before":
        raise bp.HookBudgetExceeded("alarm before the output was queued")
    real_emit(*a)
    if len(calls) == 1 and mode == "after":
        raise bp.HookBudgetExceeded("alarm right after the output was queued")
bp._emit = emit
raise SystemExit(bp.main(["hook", "--family", "codex", "--event", "prompt", "--format", "plain"]))
"""


@pytest.mark.parametrize("mode", ["before", "after"])
def test_a_hook_alarm_around_emit_never_records_an_unwritten_doorbell(
    env: dict[str, str], tmp_path: Path, mode: str
) -> None:
    pid = _peer_id("codex", tmp_path)
    bells = [
        {"doorbell_id": f"db-{n:016x}", "from_peer": "claude-x-00000000", "url": COMMENT}
        for n in (1, 2)
    ]
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    peers.mkdir(parents=True, exist_ok=True)
    (peers / f"{pid}.json").write_text(
        json.dumps(
            {
                "peer_id": pid,
                "family": "codex",
                "label": "x",
                "lease_id": "L",
                "cwd": os.path.realpath(tmp_path),
                "unread": bells,
                "last_poll": time.time(),
            }
        )
    )
    env = dict(env, BEAST_PEER_POLL_SECONDS="600")  # use the cache: no server needed
    proc = subprocess.run(
        [sys.executable, "-c", _FAULT_DRIVER, str(CLI), mode],
        input=json.dumps({"cwd": str(tmp_path), "session_id": "s"}),
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    written = {b["doorbell_id"] for b in bells if b["doorbell_id"] in proc.stdout}
    st = json.loads((peers / f"{pid}.json").read_text())
    recorded = set(st.get("shown_ids") or [])
    assert written == {b["doorbell_id"] for b in bells}  # delivered either way
    assert recorded <= written  # never a record of something not written
    if mode == "before":
        assert recorded == written  # the fallback wrote them and recorded exactly them


def test_watch_diagnostics_never_echo_a_lease_or_bearer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pid = "codex-redact-00000000"
    lease = "LEASE-SENTINEL-1234567890"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": lease, "cwd": "/"}
    )

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            calls.append(tool)
            if len(calls) == 3:  # a broken pipe is a reconnect, not the watcher's end
                raise OSError(9, f"Bad file descriptor {lease}")
            if len(calls) % 2:  # a JSON-RPC error, as StdioMcp raises it
                raise beast_peer.PeerCliError(
                    f"MCP error: bad lease_id={lease} Authorization: Bearer TOKEN-SENTINEL"
                )
            # a tool-level refusal carrying the same text
            return {"ok": False, "message": f"refused {lease} sk-TOKEN-SENTINEL"}

        def close(self) -> None:
            pass

    now, calls = [0.0], []
    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(beast_peer.time, "monotonic", lambda: now[0])
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=30.0)) == 0
    out = capsys.readouterr()
    text = out.out + out.err
    assert "retrying" in out.err and "last error" in out.out
    assert len(calls) >= 2
    assert "returned an MCP error" in out.err and "refused the request" in out.err
    assert "lost the connection" in out.err and len(calls) >= 3
    assert lease not in text and "TOKEN-SENTINEL" not in text


def test_watch_hard_timeout_holds_under_lock_contention(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A reply arriving late in the grace period while another process holds the peer
    lock cannot keep the watcher past deadline + grace: the cache write gives way."""
    import threading

    pid = "codex-lockwait-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    started = time.monotonic()

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            time.sleep(max(0.0, started + 2.6 - time.monotonic()))
            return {"ok": True, "wait_supported": True, "doorbells": [_bell(7)]}

        def close(self) -> None:
            pass

    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with beast_peer._locked(pid):
            held.set()
            release.wait(30)

    t = threading.Thread(target=hold)
    t.start()
    try:
        assert held.wait(5)
        monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
        assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=1.0)) == 0
        elapsed = time.monotonic() - started
    finally:
        release.set()
        t.join()
    assert "db-0000000000000007" in capsys.readouterr().out  # printed, just not cached
    assert elapsed < 1.0 + beast_peer.WATCH_REPLY_GRACE_SECONDS + 0.5


def test_watch_still_wakes_when_another_session_of_its_peer_showed_the_ring(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """shown_ids is peer-wide: a ring another session's hook or watcher showed while this
    watcher waited still wakes this one (a duplicate, never a miss)."""
    pid = "codex-hookshown-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    bell = _bell(9)

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            beast_peer._record_shown(pid, [bell["doorbell_id"]])  # the other session
            return {"ok": True, "wait_supported": True, "doorbells": [bell]}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=300.0)) == 0
    assert bell["doorbell_id"] in capsys.readouterr().out


def test_watch_skips_its_cache_write_once_past_its_hard_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert beast_peer._lock_budget(time.monotonic() - 1) <= 0
    pid = "codex-expired-00000000"
    beast_peer.save_state(
        pid, {"peer_id": pid, "family": "codex", "label": "x", "lease_id": "L", "cwd": "/"}
    )
    locks: list[float] = []
    real = beast_peer._locked

    def spy(peer_id: str, timeout: float = beast_peer.LOCK_TIMEOUT_SECONDS):  # type: ignore[no-untyped-def]
        locks.append(timeout)
        return real(peer_id, timeout)

    class Mcp:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def extend(self, _s: float) -> None:
            pass

        def call(self, tool: str, args: dict[str, object]) -> dict[str, object]:
            time.sleep(1.0 + beast_peer.WATCH_REPLY_GRACE_SECONDS + 0.2)  # past the hard end
            return {"ok": True, "wait_supported": True, "doorbells": [_bell(5)]}

        def close(self) -> None:
            pass

    monkeypatch.setattr(beast_peer, "StdioMcp", Mcp)
    monkeypatch.setattr(beast_peer, "_locked", spy)
    assert beast_peer.cmd_watch(argparse.Namespace(as_peer=pid, timeout=1.0)) == 0
    assert all(t > 0 for t in locks) and not any(
        t == beast_peer.LOCK_TIMEOUT_SECONDS for t in locks
    )
    assert "db-0000000000000005" not in json.dumps(beast_peer.load_state(pid).get("shown_ids", []))


def test_watch_output_budget_holds_for_non_ascii_notes(tmp_path: Path) -> None:
    """200 astral-plane characters serialize to 2400 bytes as JSON: the byte budget,
    not the count, must bound the output, and one doorbell always fits."""
    bells = [
        {
            "doorbell_id": f"db-{n:016x}",
            "from_peer": "x" * 63,
            "url": COMMENT,
            "note": "\U0001f600" * 200,
        }
        for n in range(30)
    ]
    pid = "codex-" + "y" * 56
    text, shown = beast_peer._watch_output(pid, bells, f"beast-peer watch --as {pid}")
    budget = beast_peer.WATCH_MAX_OUTPUT_BYTES - beast_peer.WATCH_MAX_RETRY_BYTES
    assert len(text.encode()) + 1 <= budget
    assert 1 <= len(shown) < len(bells) and all(b["doorbell_id"] in text for b in shown)
    assert f"{len(bells) - len(shown)} more not shown" in text
    one, shown1 = beast_peer._watch_output(pid, bells[:1], "x")
    assert shown1 == bells[:1] and len(one.encode()) < beast_peer.WATCH_MAX_OUTPUT_BYTES


def test_watch_output_fits_an_undrained_pipe(tmp_path: Path) -> None:
    """End to end: a watcher whose stdout and stderr are pipes nobody reads until it exits
    still exits, with a full inbox of the largest notes and a proxy that keeps failing."""
    script = tmp_path / "drive.py"
    script.write_text(
        "import argparse, importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('bp', {str(CLI)!r})\n"
        "bp = importlib.util.module_from_spec(spec); spec.loader.exec_module(bp)\n"
        "pid = 'codex-pipe-00000000'\n"
        "bp.save_state(pid, {'peer_id': pid, 'family': 'codex', 'label': 'x',\n"
        "                    'lease_id': 'L', 'cwd': '/'})\n"
        "bells = [{'doorbell_id': f'db-{n:016x}', 'from_peer': 'x' * 63, 'url': sys.argv[1],\n"
        "          'note': '\\U0001f600' * 200} for n in range(100)]\n"
        "calls = []\n"
        "class Mcp:\n"
        "    def __init__(self, *a, **k): pass\n"
        "    def extend(self, s): pass\n"
        "    def close(self): pass\n"
        "    def call(self, tool, args):\n"
        "        calls.append(1)\n"
        "        if len(calls) < 40 or sys.argv[2] == 'never':\n"
        "            raise bp.PeerCliError('beast-harness proxy exited')\n"
        "        return {'ok': True, 'wait_supported': True, 'doorbells': bells}\n"
        "bp.StdioMcp = Mcp\n"
        "bp.time.sleep = lambda s: None\n"
        "timeout = 2.0 if sys.argv[2] == 'never' else 600.0\n"
        "sys.exit(bp.cmd_watch(argparse.Namespace(as_peer=pid, timeout=timeout)))\n"
    )
    env = {**os.environ, "BEAST_PEER_STATE_DIR": str(tmp_path / "state")}
    # A pipe we read only after exit: if the watcher wrote past the buffer, wait() would
    # hang and the timeout would fire.
    cases = [(False, None, "ring"), (True, None, "ring"), (True, "utf-16", "ring")]
    cases.append((True, "utf-16", "never"))  # the timeout path: retries, then gives up
    for merged, encoding, mode in cases:
        run_env = {**env, "PYTHONIOENCODING": encoding} if encoding else env
        proc = subprocess.Popen(
            [sys.executable, str(script), COMMENT, mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merged else subprocess.PIPE,
            env=run_env,
        )
        try:
            assert proc.wait(timeout=30) == 0
        finally:
            proc.kill()
        out = proc.stdout.read()  # type: ignore[union-attr]
        err = b"" if merged else proc.stderr.read()  # type: ignore[union-attr]
        # Both streams together stay under the lifetime budget (8 KiB): a merged pipe of
        # any default size is never filled.
        assert len(out) + len(err) <= beast_peer.WATCH_MAX_OUTPUT_BYTES
        assert (b"db-" in out) == (mode == "ring")
        assert (b"no new doorbell" in out) == (mode == "never")
        assert (out + err).count(b"retrying") == beast_peer.WATCH_MAX_RETRY_LINES
        assert b"quiet" in out + err


def test_ten_of_the_longest_retry_lines_fit_their_byte_budget() -> None:
    """The quiet notice rides on the 10th line: the byte cap must never drop it."""
    errors = [beast_peer.PeerCliError(t) for t in beast_peer._WATCH_SAFE_ERRORS] + [
        beast_peer.PeerCliError("cannot start beast-harness proxy: x"),
        beast_peer.PeerCliError("MCP error: x"),
        beast_peer.PeerCliError("unexpected peer_inbox reply"),
        beast_peer.PeerCliError("anything else"),
        OSError(9, "x"),
    ]
    worst = max(len(beast_peer._watch_diag(e)) for e in errors)
    most = beast_peer.WATCH_BACKOFF_SECONDS[1]
    line = f"beast-peer watch: {'x' * worst}; retrying in {most:.0f} s (further retries quiet)\n"
    assert beast_peer.WATCH_MAX_RETRY_LINES * len(line) <= beast_peer.WATCH_MAX_RETRY_BYTES


def test_an_unexpected_watcher_error_prints_only_its_type(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(_args: argparse.Namespace) -> int:
        raise KeyError("lease LEASE-SENTINEL")

    monkeypatch.setattr(beast_peer, "cmd_watch", boom)
    assert beast_peer.main(["watch", "--as", "codex-x-00000000"]) == 2
    err = capsys.readouterr().err
    assert "KeyError" in err and "SENTINEL" not in err


def test_kiro_hooks_file_surfaces_a_doorbell_after_a_tool_call(
    env: dict[str, str], tmp_path: Path
) -> None:
    """The installed ~/.kiro/hooks file, run the way Kiro runs it, shows a ring mid-task."""
    home = Path(env["HOME"])
    (home / ".kiro" / "steering").mkdir(parents=True)
    assert _install(home, "--apply", "--kiro-hooks").returncode == 0
    assert "update" not in _install(home, "--kiro-hooks").stdout  # idempotent
    doc = json.loads((home / ".kiro" / "hooks" / "beast-doorbells.json").read_text())
    assert doc["version"] == "v1"
    by_trigger = {h["trigger"]: h for h in doc["hooks"]}
    assert set(by_trigger) == {"SessionStart", "UserPromptSubmit", "PostToolUse"}
    assert "matcher" not in by_trigger["PostToolUse"]  # every tool call
    assert "TOKEN" not in json.dumps(doc) and "Bearer" not in json.dumps(doc)

    # The installed command re-checks the server at most every 20 s; no waiting in a test.
    throttle = "BEAST_PEER_POLL_SECONDS=20"
    assert throttle in by_trigger["PostToolUse"]["action"]["command"].split()

    def run_hook(trigger: str, extra: dict[str, Any] | None = None) -> str:
        payload = {
            "hook_event_name": trigger,
            "cwd": str(kiro_dir),
            "session_id": "s",
            **(extra or {}),
        }
        command = by_trigger[trigger]["action"]["command"]
        proc = subprocess.run(
            ["sh", "-c", command.replace(throttle, "BEAST_PEER_POLL_SECONDS=0")],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            cwd=kiro_dir,
            env=env,
            timeout=300,
        )
        assert proc.returncode == 0 and proc.stderr == "", proc.stderr
        return proc.stdout

    kiro_dir, coord_dir = tmp_path / "kiro-ws", tmp_path / "coordinator"
    kiro_dir.mkdir()
    coord_dir.mkdir()
    kiro_id = _peer_id("kiro", kiro_dir)
    assert kiro_id in run_hook("SessionStart")  # plain stdout, as Kiro adds it to context
    _hook(env, "claude-code", "session-start", coord_dir)
    rung = json.loads(_run(env, ["ring", "--to", kiro_id, "--url", COMMENT], cwd=coord_dir).stdout)
    bell = rung["rung"][0]["doorbell_id"]
    tool = {"tool_name": "execute_bash", "tool_input": {}, "tool_response": {}}
    out = json.loads(run_hook("PostToolUse", tool))
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert COMMENT in out["hookSpecificOutput"]["additionalContext"]
    assert bell in out["hookSpecificOutput"]["additionalContext"]
    assert run_hook("PostToolUse", tool) == ""  # once per session, not after every tool call
    assert bell in run_hook("UserPromptSubmit")  # the next prompt still shows it
    assert run_hook("PostToolUse", tool) == ""

    # A doorbell that arrives later in the same session is shown, alone, and once.
    url = COMMENT.replace("987654321", "987654322")
    rung = json.loads(_run(env, ["ring", "--to", kiro_id, "--url", url], cwd=coord_dir).stdout)
    later = rung["rung"][0]["doorbell_id"]
    out = run_hook("PostToolUse", tool)
    assert later in out and bell not in out
    assert run_hook("PostToolUse", tool) == ""
    _run(env, ["ack", "--as", kiro_id, bell, later], cwd=kiro_dir)
    assert run_hook("UserPromptSubmit") == ""  # quiet once acked


def _start(env: dict[str, str], cwd: Path, session: str, event: str = "session-start") -> str:
    args = ["hook", "--family", "claude-code", "--event", event]
    payload = json.dumps({"cwd": str(cwd), "session_id": session})
    return _run(env, args, cwd=cwd, stdin=payload).stdout


def test_three_chats_in_one_folder_and_one_that_moves(env: dict[str, str], tmp_path: Path) -> None:
    """beast-harness#41: a ring reaches only the chat it names, and follows it to a new folder."""
    env["BEAST_PEER_POLL_SECONDS"] = "0"
    folder, moved = tmp_path / "eudorus", tmp_path / "elsewhere"
    folder.mkdir()
    moved.mkdir()
    chats = {c: _peer_id("claude-code", folder, c) for c in ("one", "two", "three")}
    assert len(set(chats.values())) == 3
    for chat, pid in chats.items():
        assert pid in _start(env, folder, chat)
    rung = _run(
        env, ["ring", "--as", chats["one"], "--to", chats["two"], "--url", COMMENT], cwd=folder
    )
    bell = json.loads(rung.stdout)["rung"][0]["doorbell_id"]
    assert bell not in _start(env, folder, "one", "prompt")
    assert bell not in _start(env, folder, "three", "prompt")
    # The named chat changes folder, then restarts there: same address, ring still waiting.
    assert bell in _start(env, moved, "two", "prompt")
    out = _start(env, moved, "two")
    assert chats["two"] in out and bell in out


def test_a_move_between_polls_never_acts_as_the_chat_already_there(
    env: dict[str, str], tmp_path: Path
) -> None:
    """The prompt hook asks the server nothing within the poll interval; the move still counts."""
    env["BEAST_PEER_POLL_SECONDS"] = "600"
    first, second, empty = tmp_path / "first", tmp_path / "second", tmp_path / "empty"
    for folder in (first, second, empty):
        folder.mkdir()
    mover = _peer_id("claude-code", first, "mover")
    _start(env, first, "mover")
    _start(env, second, "resident")
    ring = ["ring", "--to", _peer_id("claude-code", second, "resident"), "--url", COMMENT]

    _start(env, empty, "mover", "prompt")
    assert json.loads(_run(env, ring, cwd=empty).stdout)["from_peer"] == mover

    _start(env, second, "mover", "prompt")
    refused = _run(env, ring, cwd=second, ok=False)
    assert refused.returncode != 0 and "pass --as" in refused.stderr


def _post_tool(env: dict[str, str], cwd: Path, session: str | None = "s") -> str:
    """One PostToolUse hook run; it must always exit 0 with a clean stderr."""
    payload = {"cwd": str(cwd)} | ({"session_id": session} if session else {})
    args = ["hook", "--family", "kiro", "--event", "prompt", "--event-name", "PostToolUse"]
    proc = _run(env, args, cwd=cwd, stdin=json.dumps(payload))
    assert proc.stderr == ""
    return proc.stdout


@pytest.fixture()
def kiro_waiting(env: dict[str, str], tmp_path: Path) -> tuple[dict[str, str], Path, str]:
    """A shared Kiro peer with one cached unread doorbell, and no server to ask."""
    pid = "kiro-shared-00000000"
    env["BEAST_PEER_ID"] = pid
    env["BEAST_PEER_MCP_CMD"] = "/nonexistent/proxy"
    _seed_state(env, pid, "kiro", tmp_path)
    Path(env["BEAST_PEER_STATE_DIR"]).chmod(0o700)
    _patch_state(env, pid, unread=[_bell(1)])
    return env, tmp_path, pid


def test_post_tool_shows_a_doorbell_once_to_each_session_sharing_a_peer(
    kiro_waiting: tuple[dict[str, str], Path, str],
) -> None:
    env, cwd, pid = kiro_waiting
    bell = _bell(1)["doorbell_id"]
    assert bell in _post_tool(env, cwd, "a")  # also when this call finds the server down
    assert _post_tool(env, cwd, "a") == ""
    assert bell in _post_tool(env, cwd, "b")
    assert _post_tool(env, cwd, "b") == "" and _post_tool(env, cwd, "a") == ""
    # No session id: the sessions can't be told apart, so repeat rather than hide it.
    assert bell in _post_tool(env, cwd, None) and bell in _post_tool(env, cwd, None)
    # More than one hook run can list: the rest follow, none is skipped.
    many = [_bell(n) for n in range(1, beast_peer.MAX_HOOK_BELLS + 3)]
    _patch_state(env, pid, unread=many)
    first, second = _post_tool(env, cwd, "c"), _post_tool(env, cwd, "c")
    assert all((b["doorbell_id"] in first) != (b["doorbell_id"] in second) for b in many)
    assert _post_tool(env, cwd, "c") == ""


@pytest.mark.parametrize(
    "damaged", [5, {"s": 5}, ["x"], [{"session": "s"}], [{"session": "s", "ids": [1]}]]
)
def test_a_damaged_post_tool_record_shows_the_doorbell_again(
    kiro_waiting: tuple[dict[str, str], Path, str], damaged: object
) -> None:
    env, cwd, pid = kiro_waiting
    _patch_state(env, pid, post_tool_shown=damaged)
    assert _bell(1)["doorbell_id"] in _post_tool(env, cwd)
    assert _post_tool(env, cwd) == ""  # and the record is repaired


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_an_unwritable_post_tool_record_repeats_the_doorbell(
    kiro_waiting: tuple[dict[str, str], Path, str],
) -> None:
    env, cwd, pid = kiro_waiting
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    (peers / f".{pid}.lock").touch(mode=0o600)
    peers.chmod(0o500)
    try:
        for _ in range(2):
            assert _bell(1)["doorbell_id"] in _post_tool(env, cwd)
    finally:
        peers.chmod(0o700)
    assert _bell(1)["doorbell_id"] in _post_tool(env, cwd)
    assert _post_tool(env, cwd) == ""


def test_post_tool_record_is_bounded_and_forgets_the_oldest_session() -> None:
    pid, bell = "kiro-bounded-00000000", _bell(1)["doorbell_id"]
    beast_peer.save_state(pid, {"peer_id": pid})
    for n in range(beast_peer.MAX_POST_TOOL_SESSIONS):
        beast_peer._record_shown(pid, [bell], f"s{n}")
    beast_peer._record_shown(pid, [bell], "s0")  # used again: no longer the oldest
    beast_peer._record_shown(pid, [bell], "new")
    sessions = beast_peer._post_tool_shown(beast_peer.load_state(pid))
    assert len(sessions) == beast_peer.MAX_POST_TOOL_SESSIONS
    assert "s1" not in sessions and {"s0", "new"} <= set(sessions)


def test_installed_post_tool_command_exits_quickly_with_the_server_down(
    env: dict[str, str], tmp_path: Path
) -> None:
    home = Path(env["HOME"])
    assert _install(home, "--apply", "--kiro-hooks").returncode == 0
    doc = json.loads((home / ".kiro" / "hooks" / "beast-doorbells.json").read_text())
    (command,) = [h["action"]["command"] for h in doc["hooks"] if h["trigger"] == "PostToolUse"]
    env.pop("BEAST_PEER_HOOK_BUDGET_SECONDS")  # the installed budget, not the tests' long one
    env["BEAST_PEER_TIMEOUT_SECONDS"] = "2"
    proxies = {
        "missing": "/nonexistent/proxy",
        "exits": shlex.join([sys.executable, "-c", "raise SystemExit(1)"]),
        "hangs": shlex.join([sys.executable, "-c", "import time; time.sleep(60)"]),
    }
    for name, proxy in proxies.items():
        work = tmp_path / name
        work.mkdir()
        env["BEAST_PEER_MCP_CMD"] = proxy
        for limit in (15, 5):  # the second call backs off without trying the server
            started = time.monotonic()
            proc = subprocess.run(
                ["sh", "-c", command],
                input=json.dumps({"cwd": str(work), "session_id": "s"}),
                capture_output=True,
                text=True,
                cwd=work,
                env=env,
                timeout=60,
            )
            assert time.monotonic() - started < limit, name
            assert (proc.returncode, proc.stdout, proc.stderr) == (0, "", ""), name


def _pending(env: dict[str, str], pid: str) -> dict[tuple[str, str], int]:
    st = json.loads((Path(env["BEAST_PEER_STATE_DIR"]) / f"{pid}.json").read_text())
    return {(e["trigger"], e["outcome"]): e["count"] for e in st.get("hook_pending", [])}


def _fake_server(tmp_path: Path, *, accepts: bool) -> tuple[str, Path]:
    """A stdio MCP server that logs each tool call; without ``accepts``, an older one."""
    log, script = tmp_path / "calls.jsonl", tmp_path / "fake_server.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    if 'id' not in m: continue\n"
        "    r = {}\n"
        "    if m['method'] == 'tools/call':\n"
        f"        with open({str(log)!r}, 'a') as fh: fh.write(json.dumps(m['params']) + '\\n')\n"
        f"        r = {{'ok': True, 'doorbells': [{_bell(1)!r}]}}\n"
        f"        if {accepts!r} and 'hook_report' in m['params']['arguments']:\n"
        "            r['hook_report_accepted'] = True\n"
        "        r = {'structuredContent': r}\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': r}), flush=True)\n"
    )
    return shlex.join([sys.executable, str(script)]), log


def test_hook_counts_reach_the_servers_metrics(http_env: dict[str, str], tmp_path: Path) -> None:
    """Two sessions sharing one peer each show the same doorbell: the server counts 2."""
    import urllib.request

    env, pid = http_env, "kiro-shared-00000000"
    coord_dir, kiro_dir = tmp_path / "coord", tmp_path / "kiro"
    coord_dir.mkdir()
    kiro_dir.mkdir()
    kiro = {**env, "BEAST_PEER_ID": pid}
    _hook(env, "claude-code", "session-start", coord_dir)
    _post_tool(kiro, kiro_dir, "a")  # registers the peer
    _run(env, ["ring", "--to", pid, "--url", COMMENT], cwd=coord_dir)

    def hook_metrics() -> list[str]:
        text = urllib.request.urlopen(env["TEST_METRICS_URL"]).read().decode()
        lines = [ln for ln in text.splitlines() if ln.startswith("beast_harness_peer_hook_")]
        return [ln for ln in lines if not ln.endswith(" 0")]

    assert "db-" in _post_tool(kiro, kiro_dir, "a")
    assert hook_metrics() == []  # it goes out with the next read, not in a request of its own
    assert "db-" in _post_tool(kiro, kiro_dir, "b")
    # The server goes away for one call, and the hook says so once it is back.
    down = {**kiro, "BEAST_PEER_MCP_CMD": "/nonexistent/proxy"}
    assert _post_tool(down, kiro_dir, "b") == ""
    _patch_state(env, pid, last_fail=0)
    assert _post_tool(kiro, kiro_dir, "b") == ""
    label = 'family="kiro",trigger="PostToolUse"'
    assert hook_metrics() == [
        f'beast_harness_peer_hook_doorbells_shown_total{{{label},to_peer="{pid}"}} 2',
        f'beast_harness_peer_hook_failures_total{{{label},reason="server_call_failed"}} 1',
    ]
    assert _pending(env, pid) == {}
    _post_tool(kiro, kiro_dir, "b")
    assert len(hook_metrics()) == 2 and hook_metrics()[0].endswith(" 2")  # not sent again


def test_hook_counts_use_no_extra_request_and_survive_an_older_server(
    kiro_waiting: tuple[dict[str, str], Path, str], tmp_path: Path
) -> None:
    env, cwd, pid = kiro_waiting
    shown = ("PostToolUse", "shown")
    env["BEAST_PEER_MCP_CMD"], log = _fake_server(tmp_path, accepts=False)
    assert "db-" in _post_tool(env, cwd)
    assert _pending(env, pid) == {shown: 1}
    for _ in range(2):  # an older server ignores the report: keep it, unchanged
        assert _post_tool(env, cwd) == ""
        assert _pending(env, pid) == {shown: 1}
    env["BEAST_PEER_MCP_CMD"], _ = _fake_server(tmp_path, accepts=True)
    assert _post_tool(env, cwd) == ""
    assert _pending(env, pid) == {}
    assert _post_tool(env, cwd) == ""
    calls = [json.loads(ln) for ln in log.read_text().splitlines()]
    assert [c["name"] for c in calls] == ["peer_inbox"] * 5  # one per hook run, as before
    report = [{"trigger": "PostToolUse", "outcome": "shown", "count": 1}]
    assert [c["arguments"].get("hook_report") for c in calls] == [
        None,
        report,
        report,
        report,
        None,
    ]


def test_hook_failures_are_counted_by_reason(
    kiro_waiting: tuple[dict[str, str], Path, str],
) -> None:
    env, cwd, pid = kiro_waiting
    assert "db-" in _post_tool(env, cwd)  # no server; the cached doorbell is still shown
    expected = {("PostToolUse", "server_call_failed"): 1, ("PostToolUse", "shown"): 1}
    assert _pending(env, pid) == expected
    _post_tool(env, cwd)  # backing off: no call was made, so none failed
    assert _pending(env, pid) == expected

    # The work budget runs out while the server hangs.
    _patch_state(env, pid, last_fail=0, hook_pending=[], post_tool_shown=[])
    hang = shlex.join([sys.executable, "-c", "import time; time.sleep(60)"])
    slow = {**env, "BEAST_PEER_MCP_CMD": hang, "BEAST_PEER_HOOK_BUDGET_SECONDS": "0.5"}
    assert "db-" in _post_tool(slow, cwd)
    assert _pending(env, pid) == {("PostToolUse", "timed_out"): 1, ("PostToolUse", "shown"): 1}

    # The doorbell can't be written out: a failure, and not a doorbell shown.
    _patch_state(env, pid, hook_pending=[], post_tool_shown=[])
    proc = subprocess.run(
        [sys.executable, str(CLI), "hook", "--family", "kiro", "--event", "prompt"],
        input=json.dumps({"cwd": str(cwd), "session_id": "s"}),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
        timeout=300,
        preexec_fn=lambda: os.close(1),
    )
    assert proc.returncode == 0
    assert _pending(env, pid) == {("UserPromptSubmit", "output_failed"): 1}


@pytest.mark.parametrize(
    "damaged",
    [5, {"a": 1}, [None, []], [{"trigger": ["x"], "outcome": {}, "count": 1}], [{"count": True}]],
)
def test_damaged_pending_counts_never_affect_the_hook(
    kiro_waiting: tuple[dict[str, str], Path, str], tmp_path: Path, damaged: object
) -> None:
    env, cwd, pid = kiro_waiting
    env["BEAST_PEER_MCP_CMD"], log = _fake_server(tmp_path, accepts=True)
    _patch_state(env, pid, hook_pending=damaged)
    assert "db-" in _post_tool(env, cwd)
    assert _pending(env, pid) == {("PostToolUse", "shown"): 1}
    assert "hook_report" not in log.read_text()


def test_pending_counts_are_taken_once_and_stay_within_the_servers_limits() -> None:
    from beast_harness import peers

    assert set(beast_peer.HOOK_TRIGGERS) == set(peers.HOOK_TRIGGERS)
    assert set(beast_peer.HOOK_OUTCOMES) == {peers.HOOK_SHOWN, *peers.HOOK_FAILURE_REASONS}
    assert beast_peer.MAX_HOOK_COUNT == peers.MAX_HOOK_REPORT_COUNT
    pid = "kiro-pending-00000000"
    everything = [
        {"trigger": t, "outcome": o, "count": 9_999}
        for t in beast_peer.HOOK_TRIGGERS
        for o in beast_peer.HOOK_OUTCOMES
    ]
    beast_peer.save_state(pid, {"peer_id": pid})
    for _ in range(2):
        beast_peer._record_shown(pid, [], "", everything)
    state = beast_peer.load_state(pid)
    # Two hooks loaded the same state; only one may send the counts.
    first, second = beast_peer._take_pending(pid, state), beast_peer._take_pending(pid, state)
    assert len(first) == peers.MAX_HOOK_REPORT_ENTRIES and second == []
    assert {e["count"] for e in first} == {peers.MAX_HOOK_REPORT_COUNT}


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_counts_that_cannot_be_taken_are_not_sent(
    kiro_waiting: tuple[dict[str, str], Path, str], tmp_path: Path
) -> None:
    """Otherwise an unwritable folder would send the same counts after every tool call."""
    env, cwd, pid = kiro_waiting
    env["BEAST_PEER_MCP_CMD"], log = _fake_server(tmp_path, accepts=True)
    pending = [{"trigger": "PostToolUse", "outcome": "shown", "count": 1}]
    _patch_state(env, pid, hook_pending=pending)
    peers = Path(env["BEAST_PEER_STATE_DIR"])
    (peers / f".{pid}.lock").touch(mode=0o600)
    peers.chmod(0o500)
    try:
        assert "db-" in _post_tool(env, cwd)
    finally:
        peers.chmod(0o700)
    assert "hook_report" not in log.read_text()
    assert _pending(env, pid) == {("PostToolUse", "shown"): 1}


def test_installer_refuses_unmanaged_kiro_hooks_file(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".kiro" / "hooks").mkdir(parents=True)
    mine = home / ".kiro" / "hooks" / "beast-doorbells.json"
    mine.write_text('{"version": "v1", "hooks": [{"name": "mine"}]}')
    proc = _install(home, "--apply", "--kiro-hooks")
    assert proc.returncode == 2 and "not managed" in proc.stdout
    assert json.loads(mine.read_text())["hooks"] == [{"name": "mine"}]
    assert not (home / ".local" / "bin" / "beast-peer").exists()  # nothing written


def test_installer_accepts_a_kiro_hooks_file_with_an_empty_list(tmp_path: Path) -> None:
    home = tmp_path / "home"
    path = home / ".kiro" / "hooks" / "beast-doorbells.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"version": "v1", "hooks": []}')
    assert _install(home, "--apply", "--kiro-hooks").returncode == 0
    assert len(json.loads(path.read_text())["hooks"]) == 3
    for other in ('{"hooks": {}}', '{"hooks": null}', "{}"):  # not an empty list: not touched
        path.write_text(other)
        assert _install(home, "--apply", "--kiro-hooks").returncode == 2
        assert path.read_text() == other


def test_kiro_hooks_are_off_by_default_and_mid_task_only_is_opt_in(tmp_path: Path) -> None:
    hooks = lambda h: h / ".kiro" / "hooks" / "beast-doorbells.json"  # noqa: E731
    triggers = lambda h: [x["trigger"] for x in json.loads(hooks(h).read_text())["hooks"]]  # noqa: E731
    full = ["SessionStart", "UserPromptSubmit", "PostToolUse"]
    # Default and --kiro alone never write the global hooks file.
    for flags in ([], ["--kiro"]):
        home = tmp_path / f"off{len(flags)}"
        _install(home, "--apply", *flags)
        assert not hooks(home).exists()
    # --kiro-hooks alone: all three triggers, each with the managed marker and a command action.
    solo = tmp_path / "solo"
    assert _install(solo, "--apply", "--kiro-hooks").returncode == 0
    assert triggers(solo) == full
    for h in json.loads(hooks(solo).read_text())["hooks"]:
        assert "managed-by" in h["description"] and h["action"]["type"] == "command"
    # --kiro in either order never changes the file (IDE keeps start and prompt coverage).
    for order, name in ((("--kiro", "--kiro-hooks"), "both"), (("--kiro-hooks",), "later")):
        home = tmp_path / name
        if name == "later":
            _install(home, "--apply", "--kiro")
        _install(home, "--apply", *order)  # --kiro exits 1 without kiro-cli on the test PATH
        assert triggers(home) == full
    # --kiro-hooks-mid-task-only is explicit, and needs --kiro-hooks.
    only = tmp_path / "only"
    assert _install(only, "--apply", "--kiro-hooks", "--kiro-hooks-mid-task-only").returncode == 0
    assert triggers(only) == ["PostToolUse"]
    assert _install(tmp_path / "bad", "--apply", "--kiro-hooks-mid-task-only").returncode == 2
