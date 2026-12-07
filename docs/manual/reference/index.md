---
title: Reference overview
---
Use these pages to look up exact commands, endpoints, wire schemas, and manifest rules:

| Reference | Covers |
| --- | --- |
| [CLI commands](cli.md) | `signet-core` wallet, signing, pack, backup, and migration commands; `signet-import` inventory, review, diff, and publish commands. |
| [Owner Control API](owner-api.md) | Authenticated loopback `:8091/api/v1/*` routes, OAuth 2.1 PKCE setup, Rego/AuthZEN configuration, grants, approvals, packs, and SSE/OTel endpoints. |
| [A2A 1.0 wire contract](a2a-wire.md) | Public `:8090` discovery endpoints, request proofs (RFC 9421 + RFC 9530 headers, `Authorization: Bearer <request-proof+jwt>`), JSON-RPC methods, `Task` states, and error codes. |
| [Manifest and pack schema](manifest-and-pack.md) | Declarative HTTP/MCP manifest fields, `pack.json` format, bounded list projections, and discovery eligibility. |

## Identifiers at a glance

| Identifier | Format / Role | Where it comes from |
| --- | --- | --- |
| `wallet_did` | `did:webvh:<SCID>:<host>[:path]` | Wallet identity (`signet-core init`); changes on domain rename (`migrate-domain`). |
| `wallet_scid` | Immutable self-certifying identifier | Derived at `did:webvh` genesis; anchors grants, policies, and manifests across domain moves. |
| `agent_did` | `did:webvh:...` | External agent's verifiable identity (`iss` in `request-proof+jwt`). |
| `op` | Versioned operation ID (e.g. `github.issue.read.v1`) | Installed manifest or built-in capability (`s3.presign.get.v1`). |
| `manifest_sha256` | 64-char hex SHA-256 of canonical manifest JSON | Pinned on `manifests` and `grants`; verified at evaluation and dispatch. |
| `grant_id` | `grt_...` | Created when an owner approves a task or calls `POST /api/v1/grants`. |
| `request_id` | Caller-chosen ID (`1..=128` `[A-Za-z0-9-_.]`) | Business idempotency key unique per `(iss, request_id)` (falls back to `message.messageId`). |
| `jti` | Unique nonce (`16..=128` `[A-Za-z0-9-_]`) | Single-use wire anti-replay ID inside each `request-proof+jwt`. |
| `task_id` | `tsk_...` | Wallet task ID returned by `SendMessage` and polled via `GetTask` / `SubscribeToTask`. |
| `policy_id` / `pack_id` | ASCII slug (`1..=64` / `1..=256`) | Owner-assigned identifier for a stored Rego module or installed connector pack. |
| `target_ref` | Allowlisted resource string (e.g. `github:issue:acme/repo#42`) | Rendered from `target_ref_template` for audit events without leaking raw args. |

See [Optional source walkthroughs](../source-walkthroughs.md) for runnable local examples.
