# Dynamic view of delegated credential use (v3 · A2A 1.0)

**Accepted (`v3-a2a`) · For signer, adapter, UI, and wallet implementers.** This flow shows one A2A `v1.0.0` delegated invocation through the deterministic Signet Wallet Agent ([ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md)), including `TASK_STATE_AUTH_REQUIRED` human approval, `SubscribeToTask` SSE streaming, and business idempotency. Setup, Connect, and portability rules are specified in [delegated-use.md](../../delegated-use.md) and [a2a-v1.md](../contracts/a2a-v1.md).

```mermaid
C4Dynamic
  title Exercising one delegated capability over A2A 1.0 (JIT / step-up + idempotency)
  System_Ext(app, "External Agent App (did:webvh)", "Obtains request-proof+jwt / ags-request-proof+jwt over raw JSON-RPC body")
  System(wallet, "Signet WalletService", "Verifies did:webvh & content_sha256, runs unified TaskEngine + CapabilityAdapter")
  System_Ext(owner_custody, "Owner Wallet UI / CustodyBackend", "Loopback /api/v1 approval tap, LocalCustody, Enclave, or OpenVTC VTA")
  System_Ext(provider, "Target Provider or Verifier", "WalletExecuted (Stripe, GitHub) or TargetEnforced (S3 SigV4)")
  Rel(app, wallet, "1. POST /a2a SendMessage (Authorization: SignetProof <jws>, request_id)", "HTTPS A2A 1.0 JSON-RPC")
  Rel(wallet, owner_custody, "2. Atomic (iss,jti) nonce + (iss,request_id) idempotency + grant/budget check; emits SSE on AUTH_REQUIRED", "Owner API / Custody trait")
  Rel(wallet, app, "3. Returns Task (TASK_STATE_COMPLETED if auto, or TASK_STATE_AUTH_REQUIRED; caller may SubscribeToTask SSE)", "JSON-RPC / SSE")
  Rel(owner_custody, wallet, "4. Owner approves/narrows via POST /api/v1/tasks/{id}/approve; custody unseals or presigns", "Loopback HTTPS / Trait")
  Rel(wallet, provider, "5. WalletExecuted: EgressClient sends pinned HTTPS call with deterministic Idempotency-Key (TargetEnforced skips)", "Allowlisted HTTPS (.no_proxy)")
  Rel(wallet, app, "6. Pushes artifactUpdate + TASK_STATE_COMPLETED via SubscribeToTask SSE (or GetTask poll)", "A2A 1.0 SSE / JSON-RPC")
  UpdateLayoutConfig($c4ShapeInRow="4", $c4BoundaryInRow="1")
```

1. The calling application constructs a strict A2A `v1.0.0` JSON-RPC `SendMessage` (or `SendStreamingMessage`) body containing a stable business `request_id`, obtains a short-lived `request-proof+jwt` or `ags-request-proof+jwt` (`purpose: "request-integrity"`, `content_sha256` = SHA-256 of the exact raw HTTP body bytes), and sends it in `Authorization: SignetProof <jws>`.
2. `WalletService` verifies `aud == active_wallet_did`, `content_sha256`, connected agent status, pinned `did:webvh` signature (`EdDSA` or `ES256`, refreshing on unknown `kid` or cache expiry), and atomically consumes `(iss, jti)` in `nonces`.
3. In one SQLite transaction, `PolicyStore::create_or_get_task` enforces `(iss, request_id)` business idempotency:
   - Identical retries return the existing `Task` without re-execution or double quota burn.
   - Mutated content under the same `request_id` fails closed (`409 Conflict` / `-32010`).
   - Unconnected callers fail `403` before creating any task.
4. **Auto standing grant:** Quota (`used_calls += 1`) and optional cumulative `budget_spent += amount` are reserved atomically **before** dispatch (`TASK_STATE_WORKING`), then the `CapabilityAdapter` runs:
   - **`WalletExecuted` (e.g., Stripe, GitHub):** Pre-flights checks, constructs the upstream HTTP request from scratch, injects credentials from `CustodyBackend` at dispatch with `Idempotency-Key = SHA-256(wallet_scid || iss || request_id)`, projects only allowlisted response fields (stripping PII/headers), and transitions the task to `TASK_STATE_COMPLETED`.
   - **`TargetEnforced` (e.g., S3 SigV4):** Runs pure local cryptography to mint a short-lived artifact (`<= 60s`), storing `artifact_expires_at` so later `GetTask` calls after expiry return `{ "expired": true }` with the URL redacted.
5. **JIT grant or `step_up` approval:** Signet pauses the task at `TASK_STATE_AUTH_REQUIRED`, emits an SSE event to the Owner Control API (`/api/v1/events`), and lets the caller stream completion via `SubscribeToTask` (which opens with `StreamResponse.task`) or poll via `GetTask`. When the owner approves (and optionally narrows limits) via `POST /api/v1/tasks/{id}/approve`, Signet refreshes the agent’s `did:webvh` projection, atomically creates/reserves the grant, executes the adapter, and pushes `artifactUpdate` + `TASK_STATE_COMPLETED`.
