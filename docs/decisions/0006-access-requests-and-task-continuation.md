# ADR-0006 · Request wallet access during an agent task

**Accepted · 3 December 2026** *(Revised to separate host HTTPS control calls from MCP tool execution, require dual host + agent authentication, enforce explicit wallet selection, and support per-invocation grant resolution.)*

## Context

Alice has connected an S3 or Stripe account to Signet. Her agent host has one logical wallet Connection and a `did:webvh`-enabled agent authorized to use it. On first use, Alice should see one clear wallet decision showing the confirmed agent, connected account, exact operation/target, allowance, and expiry. Approval should let the original task finish without manual proof-file handoffs or pre-configured grants. Connecting the wallet is a one-time setup action and confers **zero** provider access.

Today a Signet invocation names an existing grant, and `step_up` approval applies to an attempt under that grant ([ADR-0005](0005-api-driven-headless-architecture.md)). A first-time request needs its own lifecycle because no grant or signed invocation exists yet. [Live evidence](../operations/acceptance.md) · [Wire contract](../contracts/mvp-v1.md) · [Delegated use](../../delegated-use.md)

## Decision

Make an **access request** the unit of owner consent before a grant exists, keeping **one logical wallet Connection** with **two distinct surfaces on the same wallet origin (`:8090`)**:

- **Trusted Host HTTPS Control Surface (`/v1/hosts/...`, `/v1/access-requests`):** Driven strictly by the trusted host runtime independently of the LLM model—never exposed as MCP tools in `/mcp` `tools/list`, preventing prompt-injected models from directly spamming approval prompts.
- **Provider Execution Surface (`/mcp` and `POST /v1/invoke`):** Serves approved provider operations only (`ProviderRegistry`), authorized by signed `Signet-Intent` JWS envelopes.

### Core security & protocol rules

1. **Dual authentication (revocable host connection + agent-signed access request):**
   - When Alice connects a host via the loopback Owner Control API (`POST /api/v1/hosts`), Signet issues a **per-connection, revocable host credential** (stored hashed in `PolicyStore`; revocable via `POST /api/v1/hosts/{id}/revoke`, which immediately blocks new pairings/requests and cancels pending requests for that host).
   - Pairing (`POST /v1/hosts/challenges` → `POST /v1/hosts/enroll`) authenticates the host and verifies the agent’s signed `signet-enroll+jwt` (or legacy `ags-agent-authentication+jwt`) proof, pinning the `did:webvh` log with zero provider grants.
   - Submitting an access request (`POST /v1/access-requests`) requires **both** the host’s per-connection credential **and** an agent-signed **`signet-access-request+jwt`** binding `ver=1`, `iss` (agent DID), `aud` (wallet DID), `host_id` (connection ID), `request_id` (host-supplied idempotency ID), `op`, `target`, requested bounds (`limit`, optional `daily_limit`, `expires_in`, optional `step_up`), `iat`, `exp` (`<= 60s`), and `jti`. Alice sees *which enrolled agent* asked *through which host* for *what exact target*.
2. **Explicit wallet selection before any prompt (shared-DID safety):**
   - If Bob’s agent serves both Alice and Carol, it holds one `did:webvh` across both owners. The host MUST select the target wallet connection strictly from trusted caller/task context (or an explicit owner-confirmed wallet selection bound to that caller session)—never from untrusted model arguments. Signet reinforces this by binding `aud` (wallet DID) and `host_id` inside the signed request.
3. **Approve once only when approval covers the exact operation; preserve mandatory `step_up`:**
   - Prompts state the real provider semantics (e.g., *"Issue one download link for `q4.pdf`"* for S3, acknowledging bearer TTL; exact charge, amount, currency, and reason for Stripe).
   - When Alice approves via `POST /api/v1/access-requests/{id}/approve`, she selects a connected credential handle and may approve or **narrow** the requested bounds (`target`, `limit`, `daily_limit`, `expires`, `step_up`, `approval_ttl`). Signet atomically creates one grant linked to the request and persists the `effective_grant`.
   - Single-approval execution (`step_up: false` default) applies only when the owner approves an exact, single-action operation (`limit == 1` with exact target—e.g., exact S3 object, exact GitHub issue, or Stripe exact `charge` + exact `max_amount_cents`) and owner policy permits it; broader or multi-call grants default to `step_up: true` unless the owner explicitly opts into `auto`.
4. **Content-bound idempotency, anti-fatigue limits & host transfer rules:**
   - `UNIQUE(host_id, client_request_id)` stores a canonical SHA-256 `content_hash`: identical retries recover the exact existing decision without creating duplicate prompts; reusing `client_request_id` with changed operation/target/bounds fails closed (`409 Conflict`).
   - Signet enforces a cap on concurrent `pending` access requests per host (tuned from trial data; initial default `10`) and a post-denial cooldown (`300s` default) on `(host_id, agent_did, op, target_hash)`.
   - **Offline transfer ([ADR-0004](0004-offline-wallet-transfer.md)):** Both `backup` and planned `handoff` restores mark imported `pending` access requests as `interrupted`; `backup` restore additionally revokes all imported `hosts` connections so a stale backup cannot accept old host credentials, while planned `--resume-handoff` preserves active `hosts`.
5. **Per-invocation grant resolution & durable task continuation:**
   - Authenticated polling (`GET /v1/access-requests/{id}`, verified against owning `host_id`) returns `pending`, `approved` (with `grant_id` and `effective_grant`), `denied`, `expired`, or `interrupted`.
   - If Alice narrowed the grant so the suspended operation no longer fits, the host informs the caller instead of dispatching.
   - Hosts MUST select grants **per invocation/task** (not a single mutable `grant_id` per `(agent, wallet, tool)`) so concurrent requests for two different targets never overwrite each other.
   - Hosts gate task resumption on confirmed route and signing-profile readiness and resume the exact suspended operation under the original caller scope. Duplicate delivery of an approved single-use read yields **one issuance total**; denial, expiry, or revocation before dispatch yields **zero**.

| Owner | Responsibility |
|---|---|
| Signet | Manage per-connection revocable `hosts` over the loopback Owner Control API. Expose host-authenticated `/v1/hosts/challenges`, `/v1/hosts/enroll`, `/v1/access-requests`, and `/v1/access-requests/{id}` on the public listener separately from `/mcp`. Verify both host credential and agent-signed `signet-access-request+jwt`, enforce idempotency/caps/cooldowns, push real-time SSE + webhook events, atomically create linked grants on owner approval, and return `effective_grant` on authenticated poll. Keep KennelAMS Tenant, Binding, and A2A task IDs outside the wallet contract. |
| KennelAMS | Keep one logical wallet Connection using the same wallet origin for HTTPS host setup and MCP execution. Select the authorized wallet Connection strictly from trusted caller/task context (never model args). Drive pairing and access requests independently of the model, store grants per request/target (never overwriting concurrent grants for the same agent/wallet/tool), reconcile route permissions and signing profiles before resuming, and surface narrowed-out or denied decisions cleanly. |
| AGS | Keep signing purpose-scoped and recipient-bound (`signet-enroll+jwt`, `signet-access-request+jwt`, `signet-intent+jwt`). Support refreshing reconciled per-grant signing profiles cleanly. Wallet consent and policy remain strictly in Signet. [Signing boundary](0002-first-kennelams-mcp-integration.md) |
| Agent runtime & calling client | Pause on `pending` access request as a waiting task, correlate request/task/caller/exact operation durably across restarts, and resume the exact suspended tool call under the original caller scope once the grant and reconciled profile are ready. [Released A2A executor](https://github.com/CognicellAI/Cognition/blob/661795291ea00f819cf1d049cc61eaf0187b2199/server/app/protocols/a2a/executor.py#L236) |

## Sequencing and delivery

1. **Product milestone priority:** Keep live Stripe Test Mode acceptance (`scripts/accept-stripe.py`) and the first independent Alice–Bob trial as the immediate product validation milestone ([PRD distillate](../prfaq-signet/prfaq-signet-distillate.md)).
2. **Host-neutral Signet access-request flow + standalone signer (implemented in `signet-core`):** Implement `hosts` + `access_requests` in `PolicyStore`, `WalletService`, Owner Control API, Public Host HTTPS API, transfer/fencing rules, and `signet-core sign-access-request`, verified by the **multi-owner concurrent acceptance test** below using a standalone signer with zero KennelAMS dependency.
3. **KennelAMS & Cognition continuation:** Wire KennelAMS host setup/polling, per-invocation grant profile reconciliation, and Cognition A2A waiting-task continuation against the verified Signet contract.

## Acceptance gate

**One shared agent serving two wallet owners simultaneously:**
- Bob’s shared `did:webvh` agent is paired through one host to **Alice’s wallet** and **Carol’s wallet** (zero grants created at pairing).
- The host submits two access requests from Bob’s agent: one to Alice’s wallet (`s3://alice-bucket/q4.pdf`) and one to Carol’s wallet (`s3://carol-bucket/secret.pdf`), verifying cross-wallet and cross-host rejection plus content-hash idempotency.
- **Alice approves**; **Carol denies** (triggering denial cooldown); **the host restarts** before either task resumes.
- After restart, only Alice’s original task retrieves `approved` + `grant_id` + `effective_grant`, signs a fresh `Signet-Intent`, and receives **one** download link total (duplicate delivery yields zero extra issuance). Carol’s wallet issues **zero** capabilities. Revoking Alice’s grant before dispatch likewise yields **zero** issuance.

## Alternatives and consequences

- **Exposing setup operations on `/mcp`:** Rejected because it mixes host control-plane calls into the LLM’s tool plane and complicates dynamic `ProviderRegistry` tool discovery.
- **Broad grant on "Connect wallet":** Rejected because it authorizes provider access before Alice knows the operation, target, or bounds.
- **Singleton `(agent, wallet, tool) -> grant_id` mapping:** Rejected because concurrent tasks for two different targets would overwrite each other’s grants before continuation.
- **Consequences:** Adds `hosts` and `access_requests` persistence, host credential revocation, transfer/fencing cleanup, and a new purpose-scoped `signet-access-request+jwt` signing profile for AGS and standalone signers, in exchange for eliminating manual proof-file/grant handoffs while keeping strict multi-owner isolation.
