# `beast-harness`

Capability-modeled multi-agent execution substrate, MCP server, and Beast Network bridge.

> **Intended Audience:** LLM calling agents (via MCP or Beast Network), SHACL/RDF capability routers and Casper closeout verifiers, and human operators / harness driver authors.

## Overview

`beast-harness` decouples heterogeneous agent environments (Cursor Cloud Agents & `cursor-sdk`, Google Antigravity SDK, Anthropic Managed Agents & `claude-agent-sdk`, OpenAI Codex App-Server JSON-RPC, Kiro CLI v3 headless ACP stream-JSON, and live Beast Network peers) behind a shared session lifecycle (`session_id`, `run_id`, `status`, `answer`, `cancel`) while preserving **every harness's unique native capabilities** via SHACL-validated Turtle capability graphs, cost/latency ranking profiles, and typed JSON-Schema facets.

## Installation

```bash
uv sync --extra all --extra dev
```

## Entrypoints

- `beast-harness-mcp` — Stdio/SSE Model Context Protocol server (`harness_discover`, `harness_start`, `harness_send`, `harness_status`, `harness_wait`, `harness_result`, `harness_cancel`, `harness_review`).
- Interactive peer tools on the same server: `peer_register`, `peer_heartbeat`, `peer_notify`, `peer_inbox`, `peer_ack` (see below).
- `beast-harness-bridge` — Hosts any local/cloud `HarnessDriver` as a live capability-announcing node on the Beast Network (`beast-mailbox-core` + Redis Streams).

## Interactive peers and doorbells

The interactive agent sessions an operator runs (Claude Code, Codex, Antigravity, Kiro) cannot host a `BaseAgent` daemon on the Redis Beast Network, so the MCP server keeps its own peer registry (`src/beast_harness/peers.py`, SQLite at `$BEAST_HARNESS_STATE_DIR/peers.sqlite3` or `BEAST_HARNESS_PEERS_DB`):

- `peer_register(peer_id, family, label, ttl_seconds)` returns a lease; `peer_heartbeat`, `peer_inbox` and `peer_notify` renew it. Peers whose lease lapses drop out of `harness_discover` → `live_peers` but keep their inbox. A peer idle for 30 days with no unacked doorbell to or from it is forgotten (its id and family pin are released). Re-registering a peer id bumps `lease_generation` and invalidates the old lease.
- `peer_notify(from_peer, lease_id, to, url, note)` rings a **doorbell**: a pointer to a GitHub issue/PR comment under `github.com/energration/*` or `github.com/nkllon/*`, with a note of at most 200 characters. The GitHub comment is the record; a doorbell never carries content, approvals or authority. `from_peer` is whoever holds that peer id's current lease; every requester shares one bearer, so it is not individually authenticated. Receivers confirm the sender through the comment's GitHub author (an `energration`/`nkllon` org member) and its `peer: <id>` line.
- `peer_inbox` / `peer_ack` read and acknowledge doorbells. `peer_inbox(wait_seconds=N, ignore_doorbell_ids=[...])` (N ≤ 120) is a long-poll: it returns as soon as an unacked doorbell not in the ignore list is waiting. `peer_notify` wakes it immediately, with no client polling. Each waiter re-reads its own inbox on the server every 15 s, as a backstop for writes from other processes. At most 8 waiters per peer and 256 per server. A ninth waiter on one peer evicts that peer's oldest, which returns at once, so a killed watcher's leftover wait can't lock its peer out. More than 8 live watchers on one peer (sessions of one family in one directory) is unsupported: they take turns, and a doorbell can then take up to a few minutes to reach the throttled ones.
- `/metrics` exposes `beast_harness_peer_live`, `beast_harness_peer_doorbells_sent_total`, `..._acked_total`, `..._rejected_total`, `beast_harness_peer_doorbells_unacked` and `beast_harness_peer_doorbell_oldest_unacked_age_seconds` (ids and counts only, never URLs).

Agents don't have to remember any of this. `ops/agent-guidance/beast_peer.py` (installed as `~/.local/bin/beast-peer`) runs from each agent's own session-start and per-prompt hooks: Claude Code, Codex, Gemini CLI and Kiro CLI. It registers the session, renews its lease and injects unread doorbells into the agent's context every turn until they're acked. `beast-peer ring --to <peer> --issue owner/repo#N --body-file f` posts the ticket comment and rings in one call. `beast-peer watch --as <peer>` is meant to run as a background task. It blocks on that long-poll and exits, printing the doorbell, when a new one arrives, so a busy agent hears about it mid-turn. Everything one watcher writes, stdout and stderr together, stays under 8 KiB (at most 20 doorbells per exit; the rest wake the next run), so it fits any default pipe buffer even if a runtime reads its output only after it exits. The session-start hook tells Claude Code and Codex sessions to keep one running. The guidance block tells the Antigravity IDE how to start one, from its own answer on #8. A waiting watcher re-reads its inbox on the server every 15 s, which renews its lease, so a running watcher keeps its peer live. `beast_harness_peer_inbox_waiters` on `/metrics` shows the waiting watchers. The helper is stdlib-only and talks MCP over stdio to the credential-free proxy. `ops/agent-guidance/install_agent_hooks.py` (dry run by default; `--apply` to make the changes, `--kiro` to opt in to the Kiro agent hooks) wires the hooks and the `beast-peers.md` guidance block into every agent's user-level config.

## Terms of Service & Distribution Notes

- **Commercial API-key auth by default:** `ClaudeSdkDriver`, `CodexAppServerDriver`, and `KiroCliDriver` all default to `allow_cli_login=False` so headless runs fail closed instead of silently falling back to consumer subscription OAuth logins. `AntigravitySdkDriver` requires `GEMINI_API_KEY`. `CLAUDE_CODE_OAUTH_TOKEN` and `CURSOR_API_KEY` are scrubbed from default child environments.
- **Private/internal Docker images only:** The provided `Dockerfile` bundles proprietary binaries (`kiro-cli` under the AWS Intellectual Property License, 1Password CLI `op` under AgileBits proprietary terms, and bundled `google-antigravity` / `claude-agent-sdk` runtimes). Keep built images strictly in private/internal registries and do not redistribute them publicly.
