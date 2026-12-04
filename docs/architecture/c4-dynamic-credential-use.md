# Dynamic view of delegated credential use

**Proposed (v2 · API-driven headless) · For signer, adapter, UI, and wallet implementers.** This flow shows a single-round-trip `did:webvh` invocation through the headless API-driven core, including the decoupled hybrid step-up lifecycle ([ADR-0005](../decisions/0005-api-driven-headless-architecture.md)). Setup, `did:webvh` refresh, and failure rules are specified in the [contract](../../delegated-use.md). [Visual diagram](c4-dynamic-credential-use.html) · [Proposal](../../README.md)

```mermaid
C4Dynamic
  title Exercising one delegated credential (single round-trip + hybrid step-up)
  System_Ext(host, "Agent host (did:webvh)", "Signs Compact JWS intent (EdDSA or ES256)")
  System(wallet, "Signet WalletService", "Verifies did:webvh, checks replay/grant, runs Mode A EgressClient")
  System_Ext(owner_custody, "Owner client / CustodyBackend", "SSE/API step-up tap, LocalVault, Enclave, or OpenVTC VTA")
  System_Ext(provider, "Provider or verifier", "Mode A (Stripe, GitHub) or Mode B (S3, VC verifier)")
  Rel(host, wallet, "1. Invokes POST /v1/invoke or /mcp with signed JWS (exp <= 60s, jti)", "HTTPS / MCP / relay")
  Rel(wallet, owner_custody, "2. Atomic pin/replay/grant check; emits SSE/webhook on step_up or requests unseal/mint", "Owner API / Custody trait")
  Rel(owner_custody, wallet, "3. Owner approves via POST /api/v1/attempts/{id}/approve; custody unseals (A) or mints (B)", "Private response")
  Rel(wallet, provider, "4. Mode A: EgressClient injects auth & sends single allowlisted HTTPS request", "Allowlisted HTTPS (.no_proxy)")
  Rel(provider, wallet, "5. Mode A: returns provider receipt (e.g., Stripe refund ID)", "HTTPS response")
  Rel(wallet, host, "6. Returns result (A), 202 pending {attempt_id}, or bounded capability (B)", "JSON / MCP response")
  UpdateLayoutConfig($c4ShapeInRow="4", $c4BoundaryInRow="1")
```

1. The agent host signs a Compact JWS (`EdDSA` or `ES256`) with `exp - iat <= 60s` and random `jti`, calling `POST /v1/invoke` or `/mcp`.
2. `WalletService` verifies the signature against cached pinned `did:webvh` state (singleflight refresh on cache expiry or unknown `kid`), atomically records `(iss, jti)` in `PolicyStore`, checks active `grant_version`, argument rules (such as dollar ceiling and currency), and quotas.
3. **Hybrid step-up approval (decoupled from 60s JWS TTL):**
   - If the grant requires `step_up` (e.g., Stripe refund above $25), `WalletService` persists the `pending` attempt with a configurable approval window (5–15 minutes, capped by `grant.expires`), emits a real-time event over SSE (`/api/v1/events`) and optional webhook, and waits up to a short window (`<= 25s`, below gateway HTTP timeouts).
   - If the owner approves within the short wait, the call returns the final result immediately; otherwise it returns `202 Accepted` / `pending` with `{ "attempt_id", "expires_at" }` so proxies never kill the connection and retries never burn extra allowance.
4. **Mode A completion (any egress-proxied provider—Stripe, GitHub, etc.):** On `auto` or the moment the owner calls `POST /api/v1/attempts/{id}/approve`, the adapter builds the pinned HTTP request, `EgressClient` injects the secret from `CustodyBackend` with a deterministic `Idempotency-Key` where supported, executes the single call, strips auth headers, and caches the sanitized receipt for immediate return or later signed retrieval via `POST /v1/attempts/{id}/result`.
5. **Mode B completion (any capability-minting provider—S3, VCs):** On `auto` or when the agent resumes via signed `POST /v1/attempts/{id}/result` after owner approval, `CustodyBackend` mints a fresh short-lived capability right when the caller is ready to use it, and the caller talks to the provider directly.
6. Failures before authorization terminate without touching custody or external providers. No global lock is held across outbound network I/O, so owner revocations commit immediately even during slow provider calls.
