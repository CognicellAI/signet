# Signet MVP & Milestone 1 interoperability profile

This is the v1 wire and headless API profile implemented by `signet-core` ([ADR-0005](../decisions/0005-api-driven-headless-architecture.md)). Use the [public vectors](../../tests/fixtures/intents-v1.json), the [Rust conformance tests](../../tests/wallet.rs), the [captured AGS signature](../../tests/fixtures/ags-intent-v1.json), and the [independent signature verifier](../../scripts/verify-wire.py) to check another host. The [delegated-use proposal](../../delegated-use.md) describes the broader protocol.

## Headless Owner Control API (`127.0.0.1:8091/api/v1`)

The owner control plane binds exclusively to loopback, enforces strict `Host` validation, rejects browser `Origin` / cross-site `Sec-Fetch-Site` headers, and authenticates every request with `Authorization: Bearer <owner_token>` (`owner.token` written `0600` in the wallet directory).

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/wallet` | Wallet `did:webvh` and all registered operations with JSON Schemas (`args_schema`, `grant_target_schema`). |
| `GET \| POST /api/v1/accounts` | List non-secret account handles or connect a `stripe`, `github`, or `s3` credential. |
| `DELETE /api/v1/accounts/{handle}` | Remove a connected credential handle. |
| `POST /api/v1/agents/challenges` | Create a 5-minute enrollment challenge nonce for a `did:webvh` agent. |
| `POST /api/v1/agents/enroll` | Verify and pin an agent’s `did:webvh` log and enrollment proof (`pre_rotation` surfaced). |
| `GET /api/v1/agents` | List enrolled agents, verified domain, pinned `version_id`, and `pre_rotation` status. |
| `GET \| POST /api/v1/grants` | List grants or create a grant (`target`, `expires`, `limit`, `step_up`, `approval_ttl`). |
| `POST /api/v1/grants/{id}/revoke` | Immediately revoke a grant and cancel any `pending` / `ready` attempts (never blocked by in-flight provider HTTP calls). |
| `GET /api/v1/attempts` | List attempts with human-readable UTC timestamps and formatted `parsed_args`. |
| `POST /api/v1/attempts/{id}/approve` | Approve a pending step-up attempt (Mode A dispatches immediately with `Idempotency-Key`; Mode B marks `ready` for signed resume). |
| `POST /api/v1/attempts/{id}/deny` | Deny a pending step-up attempt and scrub `pending_args`. |
| `GET \| POST /api/v1/hosts` | List authorized host connections or register a revocable host connection (`sgh_...` token, [ADR-0006](../decisions/0006-access-requests-and-task-continuation.md)). |
| `POST /api/v1/hosts/{id}/revoke` | Revoke a host connection and cancel its pending access requests. |
| `GET /api/v1/access-requests` | List JIT access requests with agent domain, `pre_rotation`, and human-readable `action_prompt`. |
| `POST /api/v1/access-requests/{id}/approve` | Choose a connected account, approve or narrow bounds, and atomically create a linked grant (`effective_grant`). |
| `POST /api/v1/access-requests/{id}/deny` | Deny a pending access request (enforces a 5-minute target cooldown against spam). |
| `GET /api/v1/events` | Real-time Server-Sent Events (SSE) stream (`approval_requested`, `attempt_updated`, `access_request_created`, `access_request_decided`). |

## Pair a signer and request JIT access ([ADR-0006](../decisions/0006-access-requests-and-task-continuation.md))

1. **Direct owner pairing (or automated host pairing):** Request a 16-byte challenge via `POST /api/v1/agents/challenges` (owner loopback) or `POST /v1/hosts/challenges` (public listener, `Authorization: Bearer <host_token>`), valid for 5 minutes.
2. The agent host signs a Compact JWS with the authentication key in its published `did:webvh` document (`LocalIdentity::create` activates `preRotation` via `nextKeyHashes` by default). The protected header carries `alg`, `kid`, and `typ=signet-enroll+jwt` (`ags-agent-authentication+jwt` remains accepted as a backwards-compatible alias). Claims: `iss` (agent DID), `aud` (wallet DID), `nonce`, `purpose=agent-authentication`, `iat`, and `exp` (max lifetime 300s).
3. Submit via `POST /api/v1/agents/enroll` or `POST /v1/hosts/enroll`. Pairing confers **zero** provider grants.
4. **JIT Access Request (when no grant exists yet):** The host selects the target wallet strictly from trusted caller/task context (never model arguments) and submits `POST /v1/access-requests` (`Authorization: Bearer <host_token>`) carrying an agent-signed `typ=signet-access-request+jwt` (`signet-core sign-access-request`) over `ver=1`, `iss`, `aud`, `host_id`, `request_id`, `op`, `target`, `limit`, optional `daily_limit`, `expires_in`, optional `step_up`, `iat`, `exp` (`<= 60s`), and `jti`. Identical `(host_id, request_id)` retries return the existing decision (`200 OK`); changed content returns `409 Conflict`. Hosts poll `GET /v1/access-requests/{id}` for `approved` (`grant_id` + `effective_grant`), `denied`, `expired`, or `interrupted`, and resolve grants per invocation/task so concurrent requests never overwrite each other. Setup/access-request operations are never exposed on `/mcp`.

## Call a tool (`POST /v1/invoke` or `/mcp`)

Agents can call either the direct JSON endpoint `POST /v1/invoke` (`{"op": "...", "args": {...}}` with `Signet-Intent: <jws>`) or standard MCP Streamable HTTP at `/mcp` (sending one `Signet-Intent` header on `tools/call`; tool schemas are served dynamically from `ProviderRegistry`). Outside MCP builders can also wrap any existing MCP client using `scripts/mcp-signing-proxy.py`.

| JWS field | Value or rule |
|---|---|
| Header | Exactly `alg` (`EdDSA` or `ES256`), `typ=signet-intent+jwt`, and `kid` (`{agent_did}#...` listed under `authentication`). |
| Claims | Exactly `ver=1`, `iss` (agent DID), `aud` (wallet DID), `sub` (grant ID), `op` (versioned operation), `args` (typed JSON object), `iat`, `exp`, `jti`. |
| Time and replay | Unix seconds, 1–60s JWS lifetime, <= 5s future skew. `jti` encodes 16 random bytes. `(iss, jti)` is consumed atomically. |
| Hybrid step-up & resume | Human approval uses `grant.approval_ttl` (default 300s, up to 86,400s), decoupled from the 60s JWS `exp`. `attempt_id` is deterministically derived from `(iss, jti)` (`signet-core attempt-id --jti <jti>`), so a caller that loses a response can recover the exact outcome via `POST /v1/attempts/{attempt_id}/result` (`typ=signet-attempt-query+jwt`) or retry safely with `idempotency_key` without double-refunding. |

Pinned `did:webvh` projections are cached in SQLite (valid 5 minutes) so hot-path calls avoid re-parsing full `did.jsonl` logs inside write transactions. Early refreshes run under a per-DID singleflight lock with failure backoff only when `kid` is unknown after >= 10s.

## Provider boundaries

| Operation | Mode | Signed argument schema & owner-approved boundary |
|---|---|---|
| `stripe.refund.create.v1` | Mode A (Egress Proxy) | `charge` (`ch_...`), `amount_cents` (`1..=100_000_000`, in currency’s smallest minor unit), 3-letter `currency`, optional `reason`, optional caller `idempotency_key`. Grant enforces cumulative per-charge and per-call `max_amount_cents`, `currency`, lifetime `limit`, optional UTC-day `daily_limit`, optional exact `charge`, and optional `step_up_above_cents`. Pre-flights `GET https://api.stripe.com/v1/charges/{charge}` to verify actual charge currency and cumulative `amount_refunded` before dispatching `POST https://api.stripe.com/v1/refunds` with `Idempotency-Key`. [Rule](stripe-egress-v1.json) |
| `github.issue.comment.v1` | Mode A (Egress Proxy) | `owner`, `repo`, `issue >= 1`, `body` (1–3,000 bytes). Dispatches `POST https://api.github.com/repos/{owner}/{repo}/issues/{issue}/comments` via hardened `EgressClient`. [Rule](github-egress-v1.json) |
| `s3.object.get.v1` | Mode B (Capability Minting) | `bucket` and `key` (control chars, leading `/`, and `.`/`..` rejected). Pure-Rust SigV4 GET presigner (`<= 60s` or remaining grant lifetime, no `aws-sdk-s3` dependency). |

## Encrypted transfer v1

Unchanged on wire: passphrase-encrypted `age` bundle (`version: 1`, `kind: "backup" | "handoff"`, `wallet`, `wallet_age`, `policy_sqlite`, < 32 MiB). Backup restore revokes active grants and imported host connections and interrupts pending access requests; planned `--handoff` fences the source (`handed-off`) before publishing, interrupts pending access requests, and preserves active grants and host connections only with `--resume-handoff`. Existing v1 SQLite snapshots migrate forward seamlessly on open.
