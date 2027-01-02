---
title: Reference overview
---
Choose the interface you’re working with. The Owner Control API manages the wallet locally. Callers submit signed requests through A2A.

| Reference | Covers |
| --- | --- |
| [CLI commands](cli.md) | `signet` wallet, signing, pack, backup, and migration commands; `signet-import` inventory, review, diff, and publish commands. |
| [Owner Control API](owner-api.md) | Local `/api/v1/*` routes on the Unix socket or explicit loopback TCP, OAuth 2.1 PKCE setup, Cedar/AuthZEN configuration, grants, approvals, packs, and SSE/OTel endpoints. |
| [A2A 1.0 wire contract](a2a-wire.md) | Public `:8090` discovery endpoints, request proofs (RFC 9421 + RFC 9530 headers, `Authorization: Bearer <request-proof+jwt>`), JSON-RPC methods, `Task` states, and error codes. |
| [Manifest and pack schema](manifest-and-pack.md) | Declarative HTTP/MCP manifest fields, `pack.json` format, bounded list projections, and discovery eligibility. |
| [Task states and decision reasons](decisions.md) | What to do next, grant fields, configuration and telemetry lookups. |

See the [glossary](../learn/glossary.md) for wallet terms or [troubleshooting](../troubleshooting.md) for symptoms.

## Identifiers at a glance

| Identifier | Format / Role | Where it comes from |
| --- | --- | --- |
| `wallet_did` | `did:webvh:<SCID>:<host>[:path]` | Wallet identity (`signet wallet create`); changes on domain rename (`migrate-domain`). |
| `wallet_scid` | Immutable self-certifying identifier | Derived at `did:webvh` genesis; anchors grants, policies, and manifests across domain moves. |
| `agent_did` | `did:webvh:...` | External agent's verifiable identity (`iss` in `request-proof+jwt`). |
| `op` | Versioned operation ID (e.g. `github.issue.read.v1`) | Installed manifest. |
| `manifest_sha256` | 64-char hex SHA-256 of canonical manifest JSON | Pinned on `manifests` and `grants`; verified at evaluation and dispatch. |
| `grant_id` | `grt_...` | Created when an owner approves a task or confirms a prepared grant through `POST /api/v1/authorization/confirm`. |
| `request_id` | Caller-chosen ID (`1..=128` `[A-Za-z0-9-_.]`) | Business idempotency key unique per `(iss, request_id)` (falls back to `message.messageId`). |
| `jti` | Unique nonce (`16..=128` `[A-Za-z0-9-_]`) | Single-use wire anti-replay ID inside each `request-proof+jwt`. |
| `task_id` | `tsk_...` | Wallet task ID returned by `SendMessage` and polled via `GetTask` / `SubscribeToTask`. |
| `policy_id` / `pack_id` | ASCII slug (`1..=64` / `1..=256`) | Owner-assigned identifier for a stored Cedar rule or installed manifest pack. |
| `target_ref` | Allowlisted resource string (e.g. `github:issue:acme/repo#42`) | Rendered from `target_ref_template` for audit events without leaking raw args. |

See [Optional source walkthroughs](../source-walkthroughs.md) for runnable local examples.
