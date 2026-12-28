"""A ring that cannot be delivered says why, retries a restarting server and tells the sender.

beast-harness#38. The helper runs as a real process against a fake server on a free port
(never the live one), through tests/fake_ring_proxy.py, which reports trouble the way the
real proxy does.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "ops" / "agent-guidance" / "beast_peer.py"
PROXY = ROOT / "tests" / "fake_ring_proxy.py"
COMMENT = "https://github.com/energration/eudorus/issues/3444#issuecomment-987654321"
SENDER = "kiro-sender-00000001"
TARGET = "codex-target-00000002"
SECRET = "SECRET-BEARER-VALUE"
MARKER = "LEAK-MARKER-1234"  # text a refusal might quote

_spec = importlib.util.spec_from_file_location("beast_peer_ring", CLI)
assert _spec and _spec.loader
beast_peer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(beast_peer)


class FakeHarness:
    """Just enough of the server: leases, and peer_notify with the real dedup rule."""

    def __init__(self) -> None:
        self.mode = (
            "ok"  # ok | drop_first_reply | credential | tool_error | misleading | no_code ...
        )
        self.drop_all = False
        self.reject_to: set[str] = set()
        self.no_id_to: set[str] = set()
        self.bells: dict[tuple[str, str, str], str] = {}
        self.notify_calls = 0
        self.dropped = False
        self.lock = threading.Lock()

    def handle(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "peer_register":
            return {"ok": True, "lease_id": "lease-1", "lease_generation": 1}
        if tool != "peer_notify":
            return {"ok": False, "message": "unexpected tool"}
        if args["to"] in self.reject_to:
            return {"tool_error": "Unknown peer"}
        if args["to"] in self.no_id_to:
            return {"ok": True, "recipient_live": True}  # no doorbell_id
        with self.lock:
            self.notify_calls += 1
            key = (args["from_peer"], args["to"], args["url"])
            deduplicated = key in self.bells
            bell = self.bells.setdefault(key, f"db-{len(self.bells):016x}")
        return {
            "ok": True,
            "doorbell_id": bell,
            "deduplicated": deduplicated,
            "recipient_live": True,
        }


def _serve(fake: FakeHarness, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            if fake.mode == "credential":
                self.send_response(401)
                self.end_headers()
                self.wfile.write(SECRET.encode())  # a server may quote what it was sent
                return
            if fake.mode == "tool_error":
                reply: dict[str, Any] = {"tool_error": f"Unknown tool: {MARKER}"}
            elif fake.mode == "misleading":  # words that look like other kinds of failure
                reply = {"tool_error": f"Unknown peer 'x-token-audit' x-40312345 {MARKER}"}
            elif fake.mode == "no_code":
                reply = {"tool_error": f"connection refused 401 {MARKER}", "no_code": True}
            elif fake.mode == "rpc_error":
                reply = {"rpc_error": {"message": f"bad bearer {SECRET} {MARKER}"}}
            elif fake.mode == "rpc_error_coded":
                reply = {
                    "rpc_error": {
                        "message": SECRET,
                        "data": {"beast_harness_failure": "credential"},
                    }
                }
            else:
                reply = fake.handle(body["tool"], body["arguments"])
                if body["tool"] == "peer_notify" and body["arguments"]["to"] in fake.reject_to:
                    reply = {"tool_error": f"Unknown peer {MARKER}"}
                elif fake.drop_all and body["tool"] == "peer_notify":
                    fake.handle("peer_notify", body["arguments"])  # taken, then the reply is lost
                    self.connection.close()
                    return
                elif fake.mode == "drop_first_reply" and body["tool"] == "peer_notify":
                    if not fake.dropped:
                        fake.dropped = True
                        self.connection.close()  # the server took the ring; the reply is lost
                        return
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def fake() -> FakeHarness:
    return FakeHarness()


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, str]:
    e = dict(os.environ)
    for name in ("BEAST_PEER_ID", "BEAST_CONVERSATION_ID", "CLAUDE_ENV_FILE"):
        e.pop(name, None)
    e.update(
        BEAST_PEER_STATE_DIR=str(tmp_path / "peers"),
        HOME=str(tmp_path / "home"),
        BEAST_PEER_RING_RETRY_SECONDS="20",
        BEAST_PEER_RING_RETRY_INTERVAL_SECONDS="0.3",
        BEAST_PEER_TIMEOUT_SECONDS="10",
    )
    # A registered sender, as the session-start hook leaves it.
    state_dir = Path(e["BEAST_PEER_STATE_DIR"])
    state_dir.mkdir(parents=True, mode=0o700)
    beast_peer.STATE_DIR = state_dir
    beast_peer.save_state(
        SENDER,
        {
            "peer_id": SENDER,
            "family": "kiro",
            "label": "test",
            "cwd": str(tmp_path),
            "lease_id": "lease-1",
        },
    )
    return e


def _ring(
    env: dict[str, str], port: int, tmp_path: Path, *to: str
) -> subprocess.CompletedProcess[str]:
    env = dict(
        env,
        BEAST_PEER_MCP_CMD=shlex.join([sys.executable, str(PROXY), f"http://127.0.0.1:{port}/mcp"]),
    )
    args = [a for t in (to or (TARGET,)) for a in ("--to", t)]
    return subprocess.run(
        [sys.executable, str(CLI), "ring", "--as", SENDER, *args, "--url", COMMENT],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
        timeout=120,
    )


def _pending(env: dict[str, str]) -> list[dict[str, Any]]:
    path = Path(env["BEAST_PEER_STATE_DIR"])
    (file,) = [p for p in path.iterdir() if p.name.startswith(SENDER) and p.suffix == ".json"]
    return json.loads(file.read_text()).get("hook_pending", [])


def test_a_dead_address_is_called_unreachable_and_the_ring_says_nobody_was_notified(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["BEAST_PEER_RING_RETRY_SECONDS"] = "1"
    proc = _ring(env, _free_port(), tmp_path)  # nothing listens here
    assert proc.returncode != 0
    assert "beast-harness is unreachable" in proc.stderr
    assert "unexpected" not in proc.stderr
    assert "Nobody was notified." in proc.stderr
    assert COMMENT in proc.stderr
    assert f"beast-peer ring --as {SENDER} --url {COMMENT} --to {TARGET}" in proc.stderr
    # The failure is counted for Prometheus, to be reported with the next hook run.
    assert {"trigger": "other", "outcome": "ring_failed", "count": 1} in _pending(env)


def test_the_helper_names_a_dead_address_instead_of_unexpected_reply(
    env: dict[str, str], tmp_path: Path
) -> None:
    """The reproduction from the issue: this printed 'unexpected harness_discover reply'."""
    env["BEAST_PEER_MCP_CMD"] = shlex.join(
        [sys.executable, str(PROXY), f"http://127.0.0.1:{_free_port()}/mcp"]
    )
    proc = subprocess.run(
        [sys.executable, str(CLI), "peers"], capture_output=True, text=True, env=env, timeout=60
    )
    assert proc.returncode != 0
    assert "beast-harness is unreachable" in proc.stderr
    assert "unexpected" not in proc.stderr


def test_a_server_that_comes_back_after_a_few_seconds_gets_the_ring_once(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    port = _free_port()
    servers: list[ThreadingHTTPServer] = []
    timer = threading.Timer(3.0, lambda: servers.append(_serve(fake, port)))
    timer.start()
    try:
        started = time.monotonic()
        proc = _ring(env, port, tmp_path)
    finally:
        timer.cancel()
        for s in servers:
            s.shutdown()
    assert proc.returncode == 0, proc.stderr
    assert time.monotonic() - started >= 2.5  # it waited for the restart
    out = json.loads(proc.stdout)
    assert [r["to"] for r in out["rung"]] == [TARGET]
    assert len(fake.bells) == 1
    assert "ring_failed" not in json.dumps(_pending(env))  # it was delivered: nothing failed


def test_a_refused_credential_is_named_not_retried_and_never_printed(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    fake.mode = "credential"
    server = _serve(fake, port := _free_port())
    try:
        started = time.monotonic()
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert proc.returncode != 0
    assert "beast-harness refused the credential" in proc.stderr
    assert "Nobody was notified." in proc.stderr
    assert SECRET not in proc.stderr + proc.stdout
    assert time.monotonic() - started < 10  # no retry window for a refusal


def test_a_refused_tool_is_named_and_never_printed(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    fake.mode = "tool_error"
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert proc.returncode != 0
    assert "beast-harness refused the tool call" in proc.stderr
    assert "Nobody was notified." in proc.stderr
    assert MARKER not in proc.stderr + proc.stdout


def test_a_lost_reply_is_retried_without_a_second_doorbell(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    fake.mode = "drop_first_reply"
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert proc.returncode == 0, proc.stderr
    assert fake.notify_calls == 2  # the first took effect, its reply was lost
    assert len(fake.bells) == 1  # the retry found it instead of adding another
    (bell,) = json.loads(proc.stdout)["rung"]
    assert bell["doorbell_id"] == next(iter(fake.bells.values()))


def test_success_rings_every_peer(env: dict[str, str], fake: FakeHarness, tmp_path: Path) -> None:
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path, TARGET, "claude-other-00000003")
    finally:
        server.shutdown()
    assert proc.returncode == 0, proc.stderr
    assert [r["to"] for r in json.loads(proc.stdout)["rung"]] == [TARGET, "claude-other-00000003"]
    assert len(fake.bells) == 2 and not _pending(env)


def test_a_partial_failure_says_who_was_and_was_not_notified(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    env["BEAST_PEER_RING_RETRY_SECONDS"] = "1"
    real = fake.handle

    # The second recipient's ring hits a server that has gone away: stop it after the first.
    server = _serve(fake, port := _free_port())
    fake.handle = lambda tool, args: (  # type: ignore[method-assign]
        threading.Thread(target=server.shutdown).start() or real(tool, args)
        if tool == "peer_notify"
        else real(tool, args)
    )
    try:
        proc = _ring(env, port, tmp_path, TARGET, "claude-other-00000003")
    finally:
        server.server_close()
    assert proc.returncode != 0
    assert f"Notified: {TARGET}." in proc.stderr
    assert "Not notified: claude-other-00000003" in proc.stderr
    assert "Nobody was notified" not in proc.stderr
    assert {"trigger": "other", "outcome": "ring_failed", "count": 1} in _pending(env)


def test_the_watcher_prints_the_same_fixed_words() -> None:
    for msg in (beast_peer.MSG_UNREACHABLE, beast_peer.MSG_CREDENTIAL, beast_peer.MSG_TOOL):
        assert beast_peer._watch_diag(beast_peer.PeerCliError(msg, "tool")) == msg


@pytest.mark.parametrize(
    ("carrier", "kind"),
    [
        ({"beast_harness_failure": "unreachable"}, "unreachable"),
        ({"beast_harness_failure": "lost"}, "lost"),
        ({"beast_harness_failure": "credential"}, "credential"),
        ({"beast_harness_failure": "tool"}, "tool"),
        ({"beast_harness_failure": {"http_status": 401}}, "credential"),
        ({"beast_harness_failure": {"http_status": 403}}, "credential"),
        ({"beast_harness_failure": {"http_status": 503}}, "lost"),
        ({"beast_harness_failure": {"http_status": 404}}, "unknown"),
        ({"beast_harness_failure": "network token 403"}, "unknown"),
        ({}, "unknown"),
        (None, "unknown"),
    ],
)
def test_the_kind_comes_from_the_code_and_never_from_text(carrier: Any, kind: str) -> None:
    assert beast_peer.failure_from_code(carrier).kind == kind


def test_a_reply_text_that_looks_like_another_failure_stays_what_the_code_says(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    fake.mode = "misleading"
    server = _serve(fake, port := _free_port())
    try:
        started = time.monotonic()
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert "beast-harness refused the tool call" in proc.stderr
    assert "Nobody was notified." in proc.stderr
    assert MARKER not in proc.stderr and "x-token-audit" not in proc.stderr
    assert time.monotonic() - started < 10  # a tool refusal is not retried as unreachable


def test_a_failure_without_a_code_is_called_unknown_and_not_confirmed(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    fake.mode = "no_code"
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert "beast-harness failed for an unknown reason" in proc.stderr
    assert f"Not confirmed: {TARGET}" in proc.stderr
    assert "Nobody was notified" not in proc.stderr
    assert MARKER not in proc.stderr and "refused the credential" not in proc.stderr


def test_a_json_rpc_error_is_named_from_its_code_and_never_printed(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    for mode, words in (
        ("rpc_error", "beast-harness failed for an unknown reason"),
        ("rpc_error_coded", "beast-harness refused the credential"),
    ):
        fake.mode = mode
        server = _serve(fake, port := _free_port())
        try:
            proc = _ring(env, port, tmp_path)
        finally:
            server.shutdown()
        assert words in proc.stderr
        assert SECRET not in proc.stderr + proc.stdout
        assert MARKER not in proc.stderr + proc.stdout
        assert "MCP error" not in proc.stderr


def test_when_every_reply_is_lost_the_ring_says_not_confirmed_not_nobody(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    env["BEAST_PEER_RING_RETRY_SECONDS"] = "2"
    fake.drop_all = True
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path)
    finally:
        server.shutdown()
    assert proc.returncode != 0
    assert len(fake.bells) == 1  # the server did take it, once
    assert f"Not confirmed: {TARGET} (beast-harness did not answer in time)" in proc.stderr
    assert "Nobody was notified" not in proc.stderr
    assert "Not notified" not in proc.stderr


def test_one_bad_recipient_does_not_stop_the_others(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    other = "claude-other-00000003"
    third = "codex-third-00000004"
    fake.reject_to = {TARGET}
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path, TARGET, other, third)
    finally:
        server.shutdown()
    assert proc.returncode != 0
    assert f"Notified: {other}, {third}." in proc.stderr
    assert f"Not notified: {TARGET} (beast-harness refused the tool call)." in proc.stderr
    assert {to for (_, to, _) in fake.bells} == {other, third}
    assert f"--to {TARGET}" in proc.stderr and f"--to {other}" not in proc.stderr
    assert MARKER not in proc.stderr


def test_a_reply_without_a_doorbell_id_is_not_confirmed_and_the_rest_are_rung(
    env: dict[str, str], fake: FakeHarness, tmp_path: Path
) -> None:
    other = "claude-other-00000003"
    third = "codex-third-00000004"
    fake.no_id_to = {TARGET}  # the bad reply is first of three
    server = _serve(fake, port := _free_port())
    try:
        proc = _ring(env, port, tmp_path, TARGET, other, third)
    finally:
        server.shutdown()
    assert proc.returncode != 0
    assert "Traceback" not in proc.stderr and "KeyError" not in proc.stderr
    assert f"Notified: {other}, {third}." in proc.stderr
    assert f"Not confirmed: {TARGET}" in proc.stderr
    assert {to for (_, to, _) in fake.bells} == {other, third}
    assert f"--to {TARGET}" in proc.stderr and f"--to {other}" not in proc.stderr
