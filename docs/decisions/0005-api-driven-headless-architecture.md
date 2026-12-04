# ADR-0005 · Make Signet headless and API-driven with separated core, custody, and adapter seams

**Accepted · 2 December 2026**

## Context

The MVP stack ([ADR-0003](0003-mvp-wallet-stack.md)) proved single-binary operation, `did:webvh` JWS verification, Mode B S3 presigning, and offline encrypted handoff. However, the prototype coupled several layers together:

- `src/owner.rs` mixed Askama HTML templates, flat HTML form parsing, cookie/CSRF handling, inline SQL queries, and wallet orchestration in one module.
- `src/mcp.rs` hardcoded provider tool schemas inside the MCP transport handler.
- `src/custody.rs` executed Mode A provider HTTP requests directly inside `LocalCustody::use_credential`, fusing secret custody with outbound provider execution.
- `src/policy.rs` coupled policy storage directly to SQLite without a trait seam.
- `src/runtime.rs` coupled step-up human approval to the 60-second JWS intent lifetime while holding the agent’s HTTP connection open in a polling loop.

Signet’s north star ([`AGENTS.md`](../../AGENTS.md)) calls for **pluggability, a lightweight footprint, and portability**, and future interfaces—a dedicated Web UI, CLI/TUI, native iOS/Android step-up apps, desktop tray apps, and hardware companion apps—need to be built cleanly on top of the wallet without duplicating SQL, crypto, or policy logic.

## Decision

Structure Signet as a **headless, API-driven three-layer architecture** inside the single Rust binary:

### 1. Three clean Layer-1 trait seams
- **`PolicyStore` trait:** Encapsulates agent `did:webvh` pins, enrollment challenges, grants, monotonic `grant_version`, atomic `(iss, jti)` replay checks, rate/quota accounting, pending approval state, and receipts. `SqlitePolicyStore` remains the single-binary default; PostgreSQL or embedded KV stores plug in behind the same trait.
- **`CustodyBackend` trait (pure key & secret operations only):** Owns non-extractable keys and sealed credentials (write-only credential intake, scoped secret access at dispatch, and Mode B cryptographic minting/signing). Never executes arbitrary outbound provider HTTP calls. `LocalCustody` (`age` vault with zeroized in-memory secrets) is the default; Apple Secure Enclave, TPM 2.0, PKCS#11/HSM, and OpenVTC VTA plug in cleanly behind the same trait.
- **`ProviderAdapter` / `ProviderRegistry` + shared `EgressClient`:** Each provider adapter (e.g., Stripe, GitHub, S3) is a self-contained module declaring its versioned operation name, JSON Schema, grant policy validation rules, and execution mode (**Mode A** egress request construction or **Mode B** capability minting). All Mode A adapters dispatch through one shared hardened `EgressClient` (`.no_proxy()`, `https_only`, `redirect(none)`, `guarded_dns_resolver`), which injects credentials from `CustodyBackend` only at the moment of dispatch.

### 2. Transport-agnostic Layer-2 application service (`WalletService`)
- All owner commands (`connect_account`, `create_challenge`, `enroll_agent`, `create_grant`, `revoke_grant`, `list_attempts`, `approve_attempt`, `deny_attempt`), agent operations (`invoke`, `get_attempt_result`), and step-up notifications (`ApprovalNotifier` trait) live in a pure, typed Rust `WalletService` inside `signet-core`.
- No Axum, cookie, HTML, or MCP types leak into `WalletService`. Future mobile or hardware apps can either call the HTTP JSON API or embed `WalletService` directly via Rust/UniFFI.

### 3. Two thin, headless Layer-3 HTTP API surfaces (no built-in HTML UI)
- **Owner Control API (`127.0.0.1:8091`, `/api/v1/...`, loopback only):**
  - Headless JSON REST API authenticated with **`Authorization: Bearer <owner_token>`** plus strict `Host` header validation—removing Askama, HTML forms, and browser cookies from `signet-core` and eliminating `127.0.0.1` cross-port cookie leakage.
  - Endpoints:
    - `GET /api/v1/wallet` — wallet `did:webvh`, status, and all registered operations with their JSON Schemas (enabling dynamic UI rendering in external clients).
    - `GET / POST / DELETE /api/v1/accounts` — write-only credential intake (`GET` returns handles and provider metadata only, never secrets).
    - `POST /api/v1/agents/challenges`, `POST /api/v1/agents/enroll`, `GET /api/v1/agents` (including `pre_rotation` and pinned version status).
    - `GET / POST /api/v1/grants`, `POST /api/v1/grants/{id}/revoke`.
    - `GET /api/v1/attempts`, `POST /api/v1/attempts/{id}/approve`, `POST /api/v1/attempts/{id}/deny`.
    - `GET /api/v1/events` — Server-Sent Events (SSE) stream pushing real-time pending approval and decision events to any connected CLI, desktop, mobile, or web interface (paired with optional outbound approval webhooks).
- **Public Agent API (`:8090`):**
  - `POST /v1/invoke` — transport-agnostic JSON endpoint accepting `Signet-Intent` JWS + operation/arguments.
  - `POST /v1/attempts/{id}/result` — signed retrieval/resume endpoint for asynchronous `step_up` attempts.
  - `/mcp` — thin MCP Streamable HTTP adapter (~50 lines) that reads tool schemas dynamically from `ProviderRegistry` and delegates calls to `WalletService::invoke`, protected by concurrency, rate, timeout, and bounded/stateless session limits.

### 4. Decoupled hybrid step-up approval lifecycle
- Separate **JWS anti-replay freshness** (`<= 60s`, checked on arrival with atomic `(iss, jti)` consumption) from the **human approval window** (configurable `approval_ttl`, e.g., 5–15 minutes, capped by `grant.expires`).
- On `step_up`, `invoke` waits up to a short configurable window (default `<= 25s`, safely under upstream gateway/MCP HTTP timeouts):
  - If approved within the short wait, the call returns the completed result directly.
  - Otherwise, it returns `202 Accepted` (or a structured MCP `pending` payload) with `{ "status": "pending", "attempt_id", "expires_at" }`.
- Generic completion by execution mode:
  - **Mode A (any egress-proxied provider):** `approve_attempt` executes the approved HTTP request immediately (using a deterministic provider idempotency key derived from `attempt_id` where supported) and caches the sanitized outcome so the owner sees immediate confirmation and the agent retrieves the result via `POST /v1/attempts/{id}/result`.
  - **Mode B (any capability-minting provider):** `approve_attempt` marks the attempt `ready`; when the agent resumes via `POST /v1/attempts/{id}/result` (signed by the same enrolled `did:webvh`), Signet mints the fresh short-lived capability so its short TTL is not wasted while the agent is idle.

## Alternatives considered

- **Keep Askama server-rendered HTML inside `signet-core`:** Rejected because HTML forms and cookie/CSRF flows block non-browser interfaces (CLI, mobile, desktop, hardware companions), couple SQL to web routes, and expose `127.0.0.1` sessions to cross-port browser cookie sharing.
- **Embed a Node/React SPA inside this repository:** Rejected to preserve pure-Rust single-command builds (`cargo build --locked`) and a lightweight footprint. External web or native interfaces can be built in separate packages/repos against `/api/v1/...`.
- **Hold HTTP/MCP connections open for 10+ minutes during step-up:** Rejected because reverse proxies, Agentgateway, and MCP clients routinely time out idle connections at 30–60 seconds, causing silent failures and duplicate retries.

## Consequences

- **Positive:** Any future web dashboard, CLI, TUI, mobile app, or hardware companion builds cleanly against one versioned JSON + SSE Owner Control API; adding a provider touches one adapter module; OpenVTC VTA and hardware secure enclaves can implement `CustodyBackend` without HTTP execution concerns; removing Askama reduces binary size and attack surface.
- **Trade-off:** Operators interact with the wallet via CLI or API requests (`curl` / client tooling) until a separate web or native UI client is built on top of `/api/v1/...`.
- **Refines:** Replaces the Askama Owner UI and fused `CustodyBackend` execution model described in [ADR-0003](0003-mvp-wallet-stack.md).

## Verification

Confirm implementation through integration tests covering:
1. Full headless lifecycle (connect account, challenge, enroll, grant, invoke, approve/deny, revoke, SSE event delivery) strictly through `/api/v1/...` and `/v1/invoke` + `/mcp`.
2. Dynamic schema propagation from `ProviderRegistry` to both `GET /api/v1/wallet` and MCP `tools/list`.
3. Decoupled >60s step-up approval returning `pending` after short wait, Mode A dispatch on `approve` with idempotency key, and Mode B capability minting on signed resume.
4. Security regressions: no secrets returned on `GET /api/v1/accounts`, `Host` and Bearer enforcement on `/api/v1/...`, and zero global lock held across outbound provider HTTP calls.
