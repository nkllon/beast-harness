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

- `beast-harness-mcp` — Stdio/SSE Model Context Protocol server (`harness_discover`, `harness_start`, `harness_send`, `harness_status`, `harness_wait`, `harness_result`, `harness_cancel`, `harness_review`, `harness_review_spend`, `harness_publish_verdict`, `harness_verdict_receipts`).
- Interactive peer tools on the same server: `peer_register`, `peer_heartbeat`, `peer_notify`, `peer_inbox`, `peer_ack` (see below).
- `beast-harness-bridge` — Hosts any local/cloud `HarnessDriver` as a live capability-announcing node on the Beast Network (`beast-mailbox-core` + Redis Streams).

## `/metrics` authentication

`/healthz` is open. `/metrics` needs a bearer whenever the server has one: either the requester bearer or a scrape-only token set with `BEAST_HARNESS_METRICS_TOKEN` or `BEAST_HARNESS_METRICS_TOKEN_FILE` (at least 32 characters, different from both the requester and the operator token; both names are scrubbed from driver environments). The scrape-only token opens `/metrics` and nothing else. Give it to Prometheus through `authorization: {type: Bearer, credentials_file: ...}` on the scrape job. A scraper without it gets `401` and the target shows as down. `BEAST_HARNESS_METRICS_PUBLIC=1` serves `/metrics` without authentication (logged as a warning at startup): use it only on a tailnet-bound listener while a scraper is moved over. Without any auth token (`--allow-unauthenticated`, local dev) `/metrics` stays open.

## Review spend and caps (#14)

Every session's model spend is in `session.usage`, worked out from its audit events. Fields a driver does not report are left out. The fields are:
- `input_tokens`, `cached_input_tokens`, `output_tokens` and `reasoning_tokens`, from Codex `thread/tokenUsage/updated` and from Claude `ResultMessage.usage`;
- `credits`, from Kiro `meteringUsage`;
- `cost_usd`, from Claude;
- `tool_calls`.

Codex snapshots are cumulative, so only the latest one counts. NaN, infinite and negative values are ignored. `harness_review_spend(review_pr)` adds them up across a whole PR, round by round.

An independent review must name a published `repo_url` and `review_pr="owner/repo#N"`. The PR's owner/repo must be the repository under review: the comparison ignores case and `.git`, and a mismatch is refused. Repo-free independent reviews are refused. These checks always apply: a substrate built without a gate gets the default policy.

The checks run before any worktree is built or any model is called, inside one SQLite write transaction:
- **Rounds.** A PR gets at most `BEAST_HARNESS_REVIEW_MAX_ROUNDS` (default 2) rounds. A round is one distinct reviewed head; several families on the same head count as one round.
- **Delta rule.** Every session in a later round must pass `base_ref` set to the previous round's head, including a second reviewer on the same head.
- **Sessions per head.** One head gets at most `BEAST_HARNESS_REVIEW_MAX_SESSIONS_PER_HEAD` (default 3) sessions.
- **Rolling budget.** Each endpoint has a rolling 24-hour budget, kept in the unit that endpoint reports. Set it with `BEAST_HARNESS_REVIEW_BUDGETS`; the defaults are `{"codex-app-server": {"tokens": 3000000}, "kiro-cli": {"credits": 60}}`. Tokens are counted as non-cached input plus output.
  - The budget counts the endpoint's independent reviews only. A review counts while it was reserved or last updated in the window, or while it is still running.
  - A running review counts for at least its per-review estimate. So does a finished review that reported nothing. The estimates are set with `BEAST_HARNESS_REVIEW_ESTIMATES`; the defaults are 500,000 tokens for Codex and 5 credits for Kiro. Without an estimate, a review counts for 10% of the cap.
  - A new review is refused if it would take the endpoint past its cap at its estimate.

**Reservation lease.** A reservation that is neither dispatched nor has a ledger session after 10 minutes is an orphan. That happens when a request is cancelled mid-reserve or the process crashes before dispatch. An orphan stops counting and is reaped at the next reserve; `beast_harness_review_reservations_expired_total` counts the reaped ones. If the lease runs out before the driver is called, the review is refused (`lease_expired`). A dispatched reservation with no session still counts for the 24-hour window, because the provider may already have billed it.

**When a driver fails.** If it fails before it is called, the round slot is given back. If it fails after it was called, the provider may already have billed, so the slot is kept and an ERROR session is recorded.

A refusal fails with `ReviewBudgetError`, whose reason is one of `missing_pr`, `pr_mismatch`, `no_repo`, `round_cap`, `not_delta`, `head_session_cap`, `daily_budget` or `lease_expired`. A malformed setting stops the server at startup.

`/metrics` exposes:
- `beast_harness_review_tokens_total{endpoint,model,kind}`
- `beast_harness_review_credits_total`
- `beast_harness_review_tool_calls_total`
- `beast_harness_review_usage_missing_total`
- `beast_harness_review_sessions_admitted_total{round}`
- `beast_harness_review_rounds_opened_total{round}`
- `beast_harness_review_refusals_total{reason}`
- `beast_harness_review_budget_used_ratio{endpoint,unit}`. Alert on this one at 0.8 or above.

The `model` label is always a known model id, `default` or `other`. To add ids, set `BEAST_HARNESS_REVIEW_MODEL_LABELS`.

## Publishing review verdicts (#19)

`harness_publish_verdict(review_pr, head_sha, verdict, body, session_ids)` posts a Beast review verdict to GitHub as a GitHub App bot. It works on PRs the requester wrote, where GitHub refuses `REQUEST_CHANGES` from the author. It posts publicly, so the calling agent needs its user's approval first: the tool checks the evidence, not the approval.

A refusal fails with `VerdictPublishError` and one of these `error_reason` values.

Checked against the request and the session ledger, before any credential is fetched:
- `verdict_not_allowed`: the verdict is not exactly `REQUEST_CHANGES` or `COMMENT`. The harness never approves.
- `missing_pr`, `bad_head_sha`, `bad_body`, `bad_sessions`: an argument is malformed. The body needs a `## Beast Mode review` heading.
- `owner_not_allowed`: the PR is not in `energration` or `nkllon`.
- `unknown_session`, `not_independent`, `session_not_finished`: a session is not a finished, observe-only independent review in this ledger.
- `pr_mismatch`: a session reviewed another repository, or was admitted for another PR.
- `session_head_mismatch`: a session reviewed another commit.
- `unknown_family`, `too_few_families`: the sessions don't prove at least two model families.

Checked by the harness's receipts:
- `already_published`, `publish_in_progress`, `earlier_unconfirmed`: this verdict on this head was already posted, is being posted, or had an unconfirmed post.

Refused while posting. Nothing was posted, and the same call can be tried again once the cause is fixed:
- `not_configured`, `credential_unavailable`: settings are missing, or the caller key can't be resolved.
- `ring1_unreachable`, `ring1_auth`, `ring1_denied`, `ring1_rejected`, `ring1_upstream`: Ring 1 could not be reached, refused the caller key, refused by policy, rejected the request, or failed before it wrote.
- `app_not_installed`, `app_permission`: the App is not installed on the repository, or could not get a `pull_requests: write` token.
- `head_moved`, `self_authored`: the PR has a newer head, or was written by the bot.
- `github_refused`: GitHub rejected the review.

Not known:
- `post_unconfirmed`: the answer was lost or unexpected, or the post failed in an unexpected way, so the review may or may not be on the PR.

**Model family** is the model's vendor, read from the ledger. Kiro serves several vendors' models, so a Kiro review counts only if it was started with an explicit `facets.model`.

**Receipts.** A receipt is written to the sessions database before the post and completed after it. Its state is `publishing`, `published`, `failed` or `unknown`. `harness_verdict_receipts(review_pr)` lists a PR's receipts for audit. The receipt id is also the session in the review's last line and in Ring 1's audit log, so the three records can be matched.

**Unconfirmed posts are never retried.** Ring 1 has no route for looking a review up, so the harness can't tell whether an unconfirmed post landed. It refuses that verdict on that head from then on. Look for the receipt id on the PR.

**Ring 1.** Posts go through the eudorus GitHub broker (`POST /v1/github/reviews`), so the App's private key never reaches this host. There is no other posting path. Ring 1's error text is never passed on, because it could echo a credential: a refusal has a fixed message for its reason, plus the HTTP status. Ring 1's audit log, under the receipt id, may say more. Ring 1 does not check whether the PR is still open. Publishing stays off until these are set:
- `BEAST_HARNESS_GITHUB_BROKER_URL` (https, with no spaces, control characters, `@`, query or fragment), `BEAST_HARNESS_GITHUB_BROKER_KEY_ID` and `BEAST_HARNESS_GITHUB_BROKER_AUDIENCE`; optionally `_RUNTIME` (default `beast-harness-mcp`) and `_SUBJECT` (default `beast-harness-verdict`);
- `BEAST_HARNESS_OP_REF_GITHUB_BROKER_SIGNING_KEY`: the `op://` reference of the harness's Ring 1 caller key.

`/metrics` exposes `beast_harness_verdicts_published_total{verdict}` and `beast_harness_verdict_refusals_total{reason}`.

## Interactive peers and doorbells

The interactive agent sessions an operator runs (Claude Code, Codex, Antigravity, Kiro) cannot host a `BaseAgent` daemon on the Redis Beast Network, so the MCP server keeps its own peer registry (`src/beast_harness/peers.py`, SQLite at `$BEAST_HARNESS_STATE_DIR/peers.sqlite3` or `BEAST_HARNESS_PEERS_DB`):

- `peer_register(peer_id, family, label, ttl_seconds)` returns a lease; `peer_heartbeat`, `peer_inbox` and `peer_notify` renew it. Peers whose lease lapses drop out of `harness_discover` → `live_peers` but keep their inbox. A peer idle for 30 days with no unacked doorbell to or from it is forgotten (its id and family pin are released). Re-registering a peer id bumps `lease_generation` and invalidates the old lease.
- `peer_notify(from_peer, lease_id, to, url, note)` rings a **doorbell**: a pointer to a GitHub issue/PR comment under `github.com/energration/*` or `github.com/nkllon/*`, with a note of at most 200 characters. The GitHub comment is the record; a doorbell never carries content, approvals or authority. `from_peer` is whoever holds that peer id's current lease; every requester shares one bearer, so it is not individually authenticated. Receivers confirm the sender through the comment's GitHub author (an `energration`/`nkllon` org member) and its `peer: <id>` line.
- `peer_inbox` / `peer_ack` read and acknowledge doorbells. `peer_inbox(wait_seconds=N, ignore_doorbell_ids=[...])` (N ≤ 120) is a long-poll: it returns as soon as an unacked doorbell not in the ignore list is waiting. `peer_notify` wakes it immediately, with no client polling. Each waiter re-reads its own inbox on the server every 15 s, as a backstop for writes from other processes. At most 8 waiters per peer and 256 per server. A ninth waiter on one peer evicts that peer's oldest, which returns at once, so a killed watcher's leftover wait can't lock its peer out. More than 8 live watchers on one peer (sessions of one family in one directory) is unsupported: they take turns, and a doorbell can then take up to a few minutes to reach the throttled ones.
- `/metrics` exposes `beast_harness_peer_live`, `beast_harness_peer_doorbells_sent_total`, `..._acked_total`, `..._rejected_total`, `beast_harness_peer_doorbells_unacked`, `beast_harness_peer_doorbell_oldest_unacked_age_seconds`, `beast_harness_peer_hook_doorbells_shown_total` and `beast_harness_peer_hook_failures_total` (ids and counts only, never URLs). The two hook counters come from the optional `hook_report` on `peer_inbox`: a list of at most 20 `{trigger, outcome, count}` entries, each count 1 to 10,000. A bad entry is dropped and the read still succeeds. The reply says `hook_report_accepted`, and each report with a valid entry makes one `peer_hook_report` span. A hook that can't reach the server can't report that until it recovers; until then, watch the oldest unacked age. The `beast-peer` hooks keep their counts in the peer's local state file and send them with the next inbox read they make anyway, so a session's last counts can be lost, or arrive late.

Agents don't have to remember any of this. `ops/agent-guidance/beast_peer.py` (installed as `~/.local/bin/beast-peer`) runs from each agent's own session-start and per-prompt hooks: Claude Code, Codex, Gemini CLI and Kiro CLI. It registers the session, renews its lease and injects unread doorbells into the agent's context every turn until they're acked. `beast-peer ring --to <peer> --issue owner/repo#N --body-file f` posts the ticket comment and rings in one call. `beast-peer watch --as <peer>` is meant to run as a background task. It blocks on that long-poll and exits, printing the doorbell, when a new one arrives, so a busy agent hears about it mid-turn. Everything one watcher writes, stdout and stderr together, stays under 8 KiB (at most 20 doorbells per exit; the rest wake the next run), so it fits any default pipe buffer even if a runtime reads its output only after it exits. The session-start hook tells Claude Code and Codex sessions to keep one running. The guidance block tells the Antigravity IDE how to start one, from its own answer on #8. A waiting watcher re-reads its inbox on the server every 15 s, which renews its lease, so a running watcher keeps its peer live. `beast_harness_peer_inbox_waiters` on `/metrics` shows the waiting watchers. The helper is stdlib-only and talks MCP over stdio to the credential-free proxy. `ops/agent-guidance/install_agent_hooks.py` (dry run by default; `--apply` to make the changes, `--kiro` to opt in to the Kiro CLI agent hooks, `--kiro-hooks` to opt in to `~/.kiro/hooks/beast-doorbells.json`) wires the hooks and the `beast-peers.md` guidance block into every agent's user-level config. Kiro cannot run `watch`, so `--kiro-hooks` installs a global hook file (read by Kiro CLI V3 and the Kiro IDE; see [Checking Kiro IDE delivery](#checking-kiro-ide-delivery)) whose `PostToolUse` command runs `beast-peer hook --family kiro --event prompt --event-name PostToolUse` after every tool call and returns unread doorbells as `additionalContext`, polling the server at most every 20 s. It shows each doorbell once per session, so a long task isn't filled with repeats; the next prompt still shows it until it's acked. Kiro sends a `session_id`, so each Kiro conversation has its own peer id: ring the id `beast-peer peers` lists for that conversation, because a ring to an older directory-wide id doesn't reach it. If the record of what was shown is damaged or can't be written, or the runtime sends no `session_id`, it repeats the doorbell instead of hiding it. That is a partial mitigation for #8 (nkllon/beast-harness#34): a ring is seen at the next tool call, not during one long call or a turn with no tool calls. An operator-visible status-bar badge (a Kiro IDE extension) is not built; `beast-peer inbox --as <peer>` and `beast-peer peers` show waiting doorbells, and `beast_harness_peer_doorbell_oldest_unacked_age_seconds` on `/metrics` shows their age. With `--kiro` as well, Kiro CLI sessions on beast-default get start and prompt doorbells from both files; add `--kiro-hooks-mid-task-only` only if you never use the IDE. The status-bar badge is tracked in nkllon/beast-harness#35.

### Checking Kiro IDE delivery

Mid-task delivery worked in the Kiro IDE on 2026-12-22 ([result on #34](https://github.com/nkllon/beast-harness/issues/34)), with `PostToolUse` in PascalCase as the installer writes it. A chat that was already running picked the file up without a restart. On 2026-12-23 a second check showed a doorbell once and not again after later tool calls ([result on #36](https://github.com/nkllon/beast-harness/pull/36#issuecomment-7997304023)). Both were on one machine. To check another IDE version:

1. Run `install_agent_hooks.py --apply --kiro-hooks`.
2. In a Kiro IDE chat, give the agent a task with several tool calls, for example repeated shell `sleep 15`.
3. Ring that conversation's peer id from another peer with `beast-peer ring`.
4. The doorbell should appear in the agent's context after one tool call, and not again after later ones. The next prompt repeats it until it's acked.
5. Record the result on nkllon/beast-harness#34.

If you remove the hook file, it may still fire for about one more tool call.

## Operator reconcile (`/ops/mcp`)

The harness can re-read its ModelOps deployment model (`urn:eudorus:beast-harness-zane-deployment`) on demand and reconcile itself, so nobody has to redeploy by hand or remember to (nkllon/beast-harness#10).

- **Operator-only.** The ops tools live on a separate MCP endpoint, `/ops/mcp`, gated by an operator bearer (`BEAST_HARNESS_MCP_OPERATOR_TOKEN_FILE` or `BEAST_HARNESS_MCP_OPERATOR_TOKEN`, at least 32 characters and different from the requester token). The requester endpoint `/mcp` never lists or serves them. With no operator token, `/ops/mcp` answers 404.
- **Tools.** `harness_reconcile(mode="report"|"apply", request_replacement=False)`, `harness_ops_receipts`, `harness_ops_replacements`, `harness_ops_update_replacement`.
- **Reading the model.** The model is read only through the ModelOps public API (`POST /v1/modelops/semantic-package`, signed with a ModelOps `v1.` HMAC service token). Configure it with `BEAST_HARNESS_MODELOPS_URL` (https), `BEAST_HARNESS_MODELOPS_KEY_ID` and `BEAST_HARNESS_MODELOPS_AUDIENCE` (optionally `_RUNTIME`, `_SUBJECT`, `_ENVIRONMENT`). The signing key is resolved through 1Password from `BEAST_HARNESS_OP_REF_MODELOPS_SIGNING_KEY`. The harness reads the model; the model never depends on the harness.
- **Bad ModelOps settings.** An invalid ModelOps setting (a non-https URL, a URL with credentials, an unknown environment) is logged at startup and disables only `harness_reconcile`, which then fails as `not_configured` and names the problem. The review and peer services and the other `/ops` tools keep running.
- **Isolation.** The `/ops` tools run on their own pool of two threads, never asyncio's default executor, so a slow or queued reconcile can't hold up `peer_inbox` long-polls or the review tools.
- **Report.** Drift per field: image revision and reference (from `BEAST_HARNESS_IMAGE_REVISION`/`_REFERENCE`, baked in at build time; without them the image is `unverifiable`), secret bindings (names and match state only, never references or values), and the enabled-driver allowlist. Container-level fields are listed as `host_observed_only`.
- **Apply in place.** `mode="apply"` first checks the whole change: if no modeled driver is in the image, or a replacement is requested while one is already open, nothing is applied. It then rebinds the modeled 1Password references (a lookup that began on an old reference cannot re-cache its value) and limits new sessions to the modeled drivers. Disabled drivers keep their endpoint ids reserved, so a remote peer cannot shadow them, and their sessions take no follow-ups. A reconcile never removes a reference the model does not declare and never changes the image.
- **Replace the container.** `request_replacement=True` records a request when the image differs or cannot be verified. The container never touches Docker. On zane, `ops/zane/beast_harness_reconcile_runner.py --eudorus-root <eudorus checkout> --operator-token-file <file>` turns the request into a call to the existing eudorus deploy path (`ops/beast-harness/zane/beast-harness-zane-deploy.sh`). That script reads the active model itself, replaces the container, verifies it and rolls back on failure.
  - It is a dry run unless given `--execute`.
  - It marks a request `superseded` if the model moved on, and `already_current` if the running container already uses the modeled image. Images are compared by immutable id, and the local image must carry the requested `BEAST_HARNESS_IMAGE_REVISION`; otherwise the request fails with `image_revision_unavailable` (build or pull it first), so a stale local tag is neither current nor redeployed. A replacement is requested when the image revision differs or cannot be verified, or the modeled image reference differs from the running one. A request counts as `already_current`, and is recorded `completed` after a deploy, only when the container runs exactly the image id verified just before, was created from the requested image reference, and that image carries the requested revision. A reference-only change is therefore deployed even onto the same image bytes.
  - It re-reads the model right before the deploy. Afterwards it re-reads the model, the running image id and its revision, and marks the request `completed` only when all of them match the request.
  - A `claimed` request older than `--claim-timeout-seconds` (default 1800), for example after a runner crash, is marked `failed` with reason `stale_claim`, so it no longer blocks new requests. Each run holds an exclusive host lock at one path for every account, the deployment model's `hostLockFile` (on zane `/Users/Shared/eudorus-beast-harness/host.lock`, or `--lock-file`), from stale-claim recovery to its final status update. The eudorus deploy and rollback take the same lock, and the deploy the runner starts takes over the held lock and refuses, changing nothing, if the model moved past the package the runner decided on, so a claim can only go stale once the runner and its deploy have both exited. A second runner started meanwhile, or one under another account, exits with an error and changes nothing. If a runner dies after a deploy succeeded but before recording it, the claim is later failed as stale; the next `harness_reconcile` report shows the real state.
  - The runner starts the eudorus deploy with `--expect-package-id` set to the package it decided on and hands it the held host lock (`--held-lock-fd`). If the model moved meanwhile, the deploy refuses before changing anything and the request is marked `superseded` (`failed` / `deploy_refused` for any other refused precondition). The deploy never sets `BEAST_HARNESS_IMAGE_REFERENCE`/`_REVISION` at run time: they are baked in at build time, the deploy refuses an image without the modeled values, and tags are never overwritten, so the in-container report is the image's real identity.
  - The operator bearer is sent only over https, or plain http to a loopback or tailnet address, and never follows a redirect. Deploy output is never stored or printed: the 0600 log holds only the exit status and the sizes and digests of the output.
  - Exit status: 0 done or nothing to do, 1 runner error, 2 deploy failed.
- **Receipts.** Every operator call appends a receipt to `<state>/ops/receipts.jsonl` (mode 0600; override the directory with `BEAST_HARNESS_OPS_DIR`). That covers every `tools/call`: failed calls, calls with invalid arguments, unknown or non-string tool names, malformed or empty bodies, and recognised calls the MCP transport refuses before any tool runs (bad JSON-RPC envelope or `Accept` header, receipted as `transport_rejected`), plus a write-ahead `applying` receipt before any in-place change. Receipts hold only allowlisted, validated fields with no free text, so a pasted token or `op://` reference cannot be stored. The ledger rotates at 8 MiB and keeps 8 generations. Unauthenticated denials go to a separate `denied.jsonl` with its own lock and rotation, so a flood of them can never push operator receipts out or hold up operator calls. Protocol requests that are not tool calls (`initialize`, `tools/list`, notifications) are not receipted. A replacement request file that fails schema validation (unknown fields, malformed history or timestamps) is listed only as `unreadable` and counts as open, so no new request can be made until an operator inspects and removes it by hand. `/ops/mcp` is stateless, so each receipt names the peer of the request that made it. `/metrics` exposes `beast_harness_ops_calls_recent` and `beast_harness_ops_replacements_open`, cached for 15 s.

## Terms of Service & Distribution Notes

- **Commercial API-key auth by default:** `ClaudeSdkDriver`, `CodexAppServerDriver`, and `KiroCliDriver` all default to `allow_cli_login=False` so headless runs fail closed instead of silently falling back to consumer subscription OAuth logins. `AntigravitySdkDriver` requires `GEMINI_API_KEY`. `CLAUDE_CODE_OAUTH_TOKEN` and `CURSOR_API_KEY` are scrubbed from default child environments.
- **Private/internal Docker images only:** The provided `Dockerfile` bundles proprietary binaries (`kiro-cli` under the AWS Intellectual Property License, 1Password CLI `op` under AgileBits proprietary terms, and bundled `google-antigravity` / `claude-agent-sdk` runtimes). Keep built images strictly in private/internal registries and do not redistribute them publicly.
