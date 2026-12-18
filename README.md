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
- `peer_inbox` / `peer_ack` read and acknowledge doorbells.
- `/metrics` exposes `beast_harness_peer_live`, `beast_harness_peer_doorbells_sent_total`, `..._acked_total`, `..._rejected_total`, `beast_harness_peer_doorbells_unacked` and `beast_harness_peer_doorbell_oldest_unacked_age_seconds` (ids and counts only, never URLs).

Agents don't have to remember any of this. `ops/agent-guidance/beast_peer.py` (installed as `~/.local/bin/beast-peer`) runs from each agent's own session-start and per-prompt hooks: Claude Code, Codex, Gemini CLI and Kiro CLI. It registers the session, renews its lease and injects unread doorbells into the agent's context every turn until they're acked. `beast-peer ring --to <peer> --issue owner/repo#N --body-file f` posts the ticket comment and rings in one call. The helper is stdlib-only and talks MCP over stdio to the credential-free proxy. `ops/agent-guidance/install_agent_hooks.py` (dry run by default; `--apply` to make the changes, `--kiro` to opt in to the Kiro agent hooks) wires the hooks and the `beast-peers.md` guidance block into every agent's user-level config.

## Operator reconcile (`/ops/mcp`)

The harness can re-read its ModelOps deployment model (`urn:eudorus:beast-harness-zane-deployment`) on demand and reconcile itself, so nobody has to redeploy by hand or remember to (nkllon/beast-harness#10).

- **Operator-only.** The ops tools live on a separate MCP endpoint, `/ops/mcp`, gated by an operator bearer (`BEAST_HARNESS_MCP_OPERATOR_TOKEN_FILE` or `BEAST_HARNESS_MCP_OPERATOR_TOKEN`, at least 32 characters and different from the requester token). The requester endpoint `/mcp` never lists or serves them. With no operator token, `/ops/mcp` answers 404.
- **Tools.** `harness_reconcile(mode="report"|"apply", request_replacement=False)`, `harness_ops_receipts`, `harness_ops_replacements`, `harness_ops_update_replacement`.
- **Reading the model.** The model is read only through the ModelOps public API (`POST /v1/modelops/semantic-package`, signed with a ModelOps `v1.` HMAC service token). Configure it with `BEAST_HARNESS_MODELOPS_URL` (https), `BEAST_HARNESS_MODELOPS_KEY_ID` and `BEAST_HARNESS_MODELOPS_AUDIENCE` (optionally `_RUNTIME`, `_SUBJECT`, `_ENVIRONMENT`). The signing key is resolved through 1Password from `BEAST_HARNESS_OP_REF_MODELOPS_SIGNING_KEY`. The harness reads the model; the model never depends on the harness.
- **Report.** Drift per field: image revision and reference (from `BEAST_HARNESS_IMAGE_REVISION`/`_REFERENCE`, baked in at build time; without them the image is `unverifiable`), secret bindings (names and match state only, never references or values), and the enabled-driver allowlist. Container-level fields are listed as `host_observed_only`.
- **Apply in place.** `mode="apply"` first checks the whole change: if no modeled driver is in the image, or a replacement is requested while one is already open, nothing is applied. It then rebinds the modeled 1Password references (a lookup that began on an old reference cannot re-cache its value) and limits new sessions to the modeled drivers. Disabled drivers keep their endpoint ids reserved, so a remote peer cannot shadow them, and their sessions take no follow-ups. A reconcile never removes a reference the model does not declare and never changes the image.
- **Replace the container.** `request_replacement=True` records a request when the image differs or cannot be verified. The container never touches Docker. On zane, `ops/zane/beast_harness_reconcile_runner.py --eudorus-root <eudorus checkout> --operator-token-file <file>` turns the request into a call to the existing eudorus deploy path (`ops/beast-harness/zane/beast-harness-zane-deploy.sh`). That script reads the active model itself, replaces the container, verifies it and rolls back on failure.
  - It is a dry run unless given `--execute`.
  - It marks a request `superseded` if the model moved on, and `already_current` if the running container already uses the modeled image. Images are compared by immutable id, and the local image must carry the requested `BEAST_HARNESS_IMAGE_REVISION`; otherwise the request fails with `image_revision_unavailable` (build or pull it first), so a stale local tag is neither current nor redeployed. A replacement is requested when the image revision differs or cannot be verified, or the modeled image reference differs from the running one. It is recorded `completed` only when the container afterwards runs exactly the image id verified just before the deploy, with the requested revision.
  - It re-reads the model right before the deploy. Afterwards it re-reads the model, the running image id and its revision, and marks the request `completed` only when all of them match the request.
  - A `claimed` request older than `--claim-timeout-seconds` (default 1800), for example after a runner crash, is marked `failed` with reason `stale_claim`, so it no longer blocks new requests. Each run holds an exclusive host lock at one path for every account (`/run/lock/beast-harness-reconcile.lock`, or `--lock-file`) from stale-claim recovery to its final status update, and the deploy it starts inherits the lock, so a claim can only go stale once the runner and its deploy have both exited. A second runner started meanwhile, or one under another account, exits with an error and changes nothing. If a runner dies after a deploy succeeded but before recording it, the claim is later failed as stale; the next `harness_reconcile` report shows the real state.
  - The eudorus deploy script itself does not yet take an expected package id. If the model changes during the seconds the deploy runs, the newer (still model-authorized) package is deployed and the request is marked `superseded`. Pinning that precondition belongs in the eudorus follow-up.
  - The operator bearer is sent only over https, or plain http to a loopback or tailnet address, and never follows a redirect. Deploy output is never stored or printed: the 0600 log holds only the exit status and the sizes and digests of the output.
  - Exit status: 0 done or nothing to do, 1 runner error, 2 deploy failed.
- **Receipts.** Every operator call appends a receipt to `<state>/ops/receipts.jsonl` (mode 0600; override the directory with `BEAST_HARNESS_OPS_DIR`). That covers every `tools/call`: failed calls, calls with invalid arguments, unknown or non-string tool names, malformed or empty bodies, and recognised calls the MCP transport refuses before any tool runs (bad JSON-RPC envelope or `Accept` header, receipted as `transport_rejected`), plus a write-ahead `applying` receipt before any in-place change. Receipts hold only allowlisted, validated fields with no free text, so a pasted token or `op://` reference cannot be stored. The ledger rotates at 8 MiB and keeps 8 generations. Unauthenticated denials go to a separate `denied.jsonl` with its own lock and rotation, so a flood of them can never push operator receipts out or hold up operator calls. Protocol requests that are not tool calls (`initialize`, `tools/list`, notifications) are not receipted. A replacement request file that fails schema validation (unknown fields, malformed history or timestamps) is listed only as `unreadable` and counts as open, so no new request can be made until an operator inspects and removes it by hand. `/ops/mcp` is stateless, so each receipt names the peer of the request that made it. `/metrics` exposes `beast_harness_ops_calls_recent` and `beast_harness_ops_replacements_open`, cached for 15 s.

## Terms of Service & Distribution Notes

- **Commercial API-key auth by default:** `ClaudeSdkDriver`, `CodexAppServerDriver`, and `KiroCliDriver` all default to `allow_cli_login=False` so headless runs fail closed instead of silently falling back to consumer subscription OAuth logins. `AntigravitySdkDriver` requires `GEMINI_API_KEY`. `CLAUDE_CODE_OAUTH_TOKEN` and `CURSOR_API_KEY` are scrubbed from default child environments.
- **Private/internal Docker images only:** The provided `Dockerfile` bundles proprietary binaries (`kiro-cli` under the AWS Intellectual Property License, 1Password CLI `op` under AgileBits proprietary terms, and bundled `google-antigravity` / `claude-agent-sdk` runtimes). Keep built images strictly in private/internal registries and do not redistribute them publicly.
