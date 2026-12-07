# ADR-0007 · A2A 1.0 Deterministic Wallet Agent Architecture

**Accepted (`v3-a2a` branch) · 4 December 2026** *(Supersedes [ADR-0006](0006-access-requests-and-task-continuation.md) and refines [ADR-0005](0005-api-driven-headless-architecture.md).)*

## Context

Signet v2 started MCP-first and layered [ADR-0006](0006-access-requests-and-task-continuation.md) host-authenticated access requests on top. That produced avoidable protocol and state-machine sprawl: four JWS media types, two parallel approval lifecycles (`attempts` and `access_requests`), static `host_secret` bearer tokens, a 30-method `PolicyStore` trait, and `rmcp` server coupling. Meanwhile, cross-org callers and agent platforms standardized on **A2A 1.0 JSON-RPC** and **`did:webvh`**.

Full architectural analysis and tradeoffs are recorded in [the Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md).

## Decision

1. **Expose Signet as a strict A2A 1.0 deterministic Wallet Agent (zero LLM in the trust path):**
   - Public endpoints on `:8090`: `GET /.well-known/did.json`, `GET /.well-known/did.jsonl` (and path-scoped log), `GET /.well-known/agent-card.json` (DID-signed A2A 1.0 Agent Card with configurable `agent_card_visibility: "minimal" | "full"`), and `POST /a2a` implementing strict A2A 1.0 JSON-RPC (`SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask` SSE).
   - Remove `src/mcp.rs` and `rmcp` from `signet-core` (deferred out of v3 while keeping Layer 2 transport-agnostic).
2. **One Signet-agnostic, header-carried request proof (`Authorization: Bearer <compact_jws>`):**
   - Collapse all four v2 JWS formats into one generic content-bound proof (`typ` in `{"request-proof+jwt", "ags-request-proof+jwt"}`, `alg` in `{"EdDSA", "ES256"}`, `purpose: "request-integrity"`, `content_sha256` = lowercase hex SHA-256 of exact raw HTTP request body bytes, `iss`, `aud`, `jti`, `iat`, `exp`).
   - Carrying the proof in `Authorization` binds every A2A 1.0 method (`SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`) without mutating A2A schemas, avoids reverse-proxy header fragility, and keeps **0% Signet-specific code** inside external gateways and delegated identity signers.
3. **Browser-mediated, account-bound Connect (`HostRecord` / `host_secret` removed):**
   - Connect is initiated from the caller’s authenticated browser session and confirmed inside the owner’s authenticated Wallet UI (`/api/v1/connect/inspect` → `/api/v1/connect/confirm`), displaying verified `app_origin`, `agent_did`, and `account_label`. Unconnected callers on public `/a2a` are rejected before creating any owner notification.
4. **One unified A2A 1.0 `Task` engine + business idempotency (`request_id`):**
   - Merge `attempts` and `access_requests` into a single 5-table SQLite schema (`settings`, `agents`, `grants`, `tasks`, `nonces`) and 14-method `PolicyStore`.
   - Separate wire anti-replay (`jti`) from logical business idempotency (`UNIQUE(iss, request_id)`). Reserve quota/budget atomically before dispatch; derive deterministic upstream idempotency keys from `SHA-256(wallet_scid || iss || request_id)`; redact expired `TargetEnforced` artifacts (`artifact.expired: true`) without silent re-minting.
5. **Universal `CapabilityAdapter` model (retiring opaque Mode A / Mode B labels):**
   - Replace `ModeA` / `ModeB` with `CapabilityAdapter` declaring `EnforcementBoundary::WalletExecuted` vs. `EnforcementBoundary::TargetEnforced { max_ttl_secs }`, `supports_idempotency_key`, optional cumulative `budget_field`, strict input JSON Schemas, and strict output allowlist projection.
6. **Two explicit `did:webvh` portability guarantees:**
   - Bind grants and wallet state to immutable `wallet_scid` (`portable: true`, `nextKeyHashes` pre-rotation). Support and test both **Service Host Move** (same DID) and **Portable Domain Rename** (new DID, same SCID, continuous `did.jsonl`, dead-host recovery, old-DID `aud` rejection).

## Consequences

- `signet-core` shrinks from ~6,427 LOC to ~4,500 LOC while staying a single `<10 MB` Rust binary with SQLite and local `age` custody.
- Agent control planes require **zero changes** (app-orchestrated outbound); delegated HTTP signers require only generic `purpose: "request-integrity"` signing and policy-scoped recipient authorization.
- The external stdio bridge is an experimental prototype. Its support status and evidence are recorded separately. [ADR-0011](0011-a2a-wallet-ingress-and-provider-transports.md)
