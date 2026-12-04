# Proposal: Stateless Per-Job Governed Outbound A2A (KennelAMS + Cognition + AGS + Signet)

> **Status:** Lean Prototype Plan (Production Hardening Deferred Pending Prototype Validation)  
> **Date:** December 2026  
> **Repositories in Scope:** `signet` (`v3-a2a`), `AgentGovernanceSystem` (`feat/request-integrity-proof`), `coginition-multi-tenant-platform` (KennelAMS + Agentgateway), `cognition` (LangGraph Deep Agents runtime)  
> **Related:** [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md)

---

## 1. Executive Summary & Lean Prototype Cut

### 1.1 What We Are Proving

In Signet v3’s app-orchestrated flow (Pattern 1), the SaaS backend (e.g., **FinBrief**) calls Alice’s Signet wallet over A2A 1.0 and hands the result to Bob’s agent. This prototype proves a broader platform capability useful well beyond Signet: **a running autonomous agent invoking a per-job external A2A 1.0 peer mid-task over one shared outbound route, pausing cleanly when approval is required (`TASK_STATE_AUTH_REQUIRED`), and resuming against that same peer under live AGS governance.**

### 1.2 Build Now (Lean Prototype) vs. Defer (Production Hardening)

To avoid overengineering before proving one live end-to-end call, the prototype cuts everything that defends only against a *compromised Cognition host* or *multi-tenant file sharing* and keeps every change small, open-standard, and independently valuable:

| Track | Scope | Why Now vs. Later |
|---|---|---|
| **Build Now — Lean Prototype** | • **Signet (~15 lines):** `Bearer` auth, `purpose: "peer-onboarding"` on Connect, `message.messageId` fallback.<br>• **AGS:** `purpose` column (+ migration) on `identity_proof_grants` + **one** stateless outbound A2A endpoint in `ags-enforcement` (**zero** inbound AGS changes, **zero** new custom token formats).<br>• **KennelAMS:** **One** shared `/outbound-a2a` Agentgateway route (**Controller stays off the invocation path**).<br>• **Cognition:** Pluggable `OutboundA2aTransport`, write-once model-invisible `(target_url, target_did)` on the admitted task, generic `a2a_peer_send` tool, simple `outbound_a2a_calls` table, `TASK_STATE_AUTH_REQUIRED` interrupt/resume. | Proves autonomous mid-run A2A 1.0, standalone Cognition portability (AGS absent), closed AGS signing bypass, kill switch, Alice revocation while Carol continues, and restart recovery—in ~1/3 the code. |
| **Deferred — Production Hardening (§6)** | 1. Cryptographic `job_binding` + `transport_receipt` + DID/signed-card enforcement inside `ags-enforcement` (for compromised-runtime defense or multi-tenant remote A2A peers).<br>2. Multi-customer private file-processing isolation in KennelAMS/Cognition (`/workspace`, `/files/`, `/artifacts/`, `/scratch/`, `/memories/`).<br>3. Multi-worker distributed leases, Postgres `ags-management`, `authenticator`-only KMS signer, Signet `RwLock<Vault>`. | Revisit only after the prototype validates the product flow and real measurements justify the complexity. |

---

## 2. Project Missions & Clean Boundaries

| Project | Prototype Responsibility | Explicit Non-Goals |
|---|---|---|
| **Calling App (e.g., FinBrief)** | Owns customer accounts (`alice`, `carol`), peer onboarding (`purpose: "peer-onboarding"`), `customer_id → (target_url, target_did)` mapping, starting & waking runs | No `request-integrity` signing grant after migration; no `did:webvh` private keys or Alice’s credentials |
| **KennelAMS (Control Plane + Agentgateway)** | Enables governed outbound calls for an agent, configures **one** shared internal `/outbound-a2a` route & `AgentgatewayPolicy`, establishes workload auth | **Controller stays off the invocation path.** No per-customer peer tables (`O(Agents)` state), no Signet vocabulary |
| **AGS (`ags-management` + `ags-enforcement`)** | Enforces `purpose`-scoped proof grants, `OutboundA2aPolicy`, `DestinationPolicy`/SSRF checks, `block_outbound_a2a` kill switch, `did:webvh` signing, and `Outbound Coverage` evidence for calls on this governed outbound profile | **Zero changes to inbound `ags-enforcement` in prototype.** Authority/kill switch are scoped to calls using this governed profile; remote peer owns its tasks and grants. Never exposes `IdentityKeys.updater` |
| **Cognition (Deep Agents Runtime)** | Exposes generic `a2a_peer_send` over a deployment-supplied **`OutboundA2aTransport`**, persists write-once `(target_url, target_did)` on the task, tracks outbound calls in Postgres, pauses on `TASK_STATE_AUTH_REQUIRED`, and resumes the exact local thread | **Zero AGS, `did:webvh`, or Signet coupling.** Runs identically with a direct test transport and AGS absent |
| **External A2A 1.0 Peer (Signet or Non-Wallet Peer)** | Independently owns authorization/revocation, remote task `T1`, and capability execution | Zero LLM in Signet’s trust path; zero KennelAMS/AGS internals |

---

## 3. Lean End-to-End Flow

```text
1. Inbound Job Start (FinBrief → KennelAMS A2A 1.0 → Cognition)
   │  • FinBrief (authenticated API Client) starts Alice's run on an isolated `contextId` /
   │    `thread_id` and supplies trusted target metadata `{ target_url, target_did }`
   │    (FinBrief already verified Alice's wallet card during browser Connect).
   │  • Cognition stores `{ target_url, target_did }` WRITE-ONCE on the admitted task/thread
   │    (model-invisible in `CognitionContext`; any conflicting target on a continuation/resume
   │    of that task is ignored).
   ▼
2. Cognition Generic Host Tool via `OutboundA2aTransport` (Zero Graph Surgery)
   │  • LLM invokes `a2a_peer_send(parts=[...])` (no URL or DID args visible to the LLM).
   │  • Derives standard A2A 1.0 `message.messageId = uuid5(NS, f"{thread_id}:{tool_call_id}")`
   │    from the already-checkpointed `tool_call_id`.
   │  • Calls deployment-supplied `transport.send_message(target, message_id, parts)` or
   │    (on resume) `transport.get_task(target, external_task_id)`.
   │  • Production transport posts to Agentgateway `/outbound-a2a`; standalone test transport
   │    posts directly to a non-wallet A2A peer with AGS absent.
   ▼
3. Agentgateway (1 Shared Internal Route + Policy Configured by KennelAMS)
   │  • Validates Cognition's workload JWT (Keycloak / RFC 8693)
   │  • Admits internal headers ONLY from Cognition's NetworkPolicy boundary
   │  • Strips untrusted headers and forwards canonical `x-kennelams-agent-id`,
   │    `x-outbound-target-url`, `x-outbound-target-did` to outbound `ags-enforcement`.
   ▼
4. Outbound `ags-enforcement` (Stateless — Zero Changes to Inbound AGS)
   │  • Evaluates active `OutboundA2aPolicy` for `(org, tenant, agent_id)`:
   │      - Fails closed if `enabled == false`, `block_outbound_a2a == true`, or Identity opted out
   │      - Allows only `SendMessage` (fresh interaction only — rejects `params.message.taskId`)
   │        and `GetTask`
   │      - Validates `target_url` via `DestinationPolicy` + `guarded_dns_resolver()` +
   │        `redirect(Policy::none())` (HTTPS-only, blocks private/loopback/metadata/cluster IPs)
   │  • Computes `content_sha256 = SHA-256(exact_raw_json_rpc_body)`
   │  • Calls existing `ags-management` (`POST /v1/operator/agents/{id}/identity-proofs`,
   │    `purpose: "request-integrity"`, `recipient: target_did`, `content_sha256`) using
   │    `ags-enforcement`'s EXCLUSIVE `request-integrity` credential
   │  • Strips internal headers; sets `Authorization: Bearer <ags-request-proof+jwt>` + `A2A-Version: 1.0`
   │  • Forwards POST to `target_url` and records `Outbound Coverage` evidence.
   ▼
5. External A2A 1.0 Peer (e.g., Alice's Signet :8090/a2a)
   │  • Verifies `Authorization: Bearer <ags-request-proof+jwt>` (`purpose == "request-integrity"`)
   │  • Uses `data.request_id` OR fallback `params.message.messageId` for `(iss, request_id)` idempotency
   │  • Independently enforces Alice's grant, bounds, and revocation
   │  • Returns A2A 1.0 Task (`TASK_STATE_COMPLETED` or `TASK_STATE_AUTH_REQUIRED` with `task.id`).
```

---

## 4. Closing the AGS Signing Bypass (`purpose`-Scoped Grants & Migration)

Today, `AgentGovernanceSystem/crates/ags-management/src/lib.rs:402` defines `identity_proof_grants` with `PRIMARY KEY (agent_id, subject, recipient)` and no `purpose` column.

### 4.1 Versioned SQLite Migration
Because `CREATE TABLE IF NOT EXISTS` does not alter an existing table’s primary key, `ags-management` runs an explicit migration inside one `BEGIN IMMEDIATE` transaction whenever `PRAGMA table_info(identity_proof_grants)` lacks `purpose`:
1. Create `identity_proof_grants_v2 (agent_id, subject, recipient, purpose, PRIMARY KEY (agent_id, subject, recipient, purpose))`.
2. Copy existing rows with `purpose = 'agent-authentication'` so installed callers continue working unbroken.
3. Swap `identity_proof_grants_v2` into `identity_proof_grants`.

### 4.2 Strict Purpose Separation

| Generic AGS `purpose` | Authorized Caller in AGS | Accepted Where in Signet | Killed by `block_outbound_a2a`? |
|---|---|---|---|
| `"request-integrity"` | **`ags-enforcement` machine identity ONLY** | `POST /a2a` (`SendMessage`, `GetTask`, ...) | **Yes — 100% of governed outbound calls** |
| `"peer-onboarding"` | **FinBrief web backend ONLY** | `POST /api/v1/connect/inspect` & `/confirm` ONLY (rejected on `/a2a`) | Separate onboarding handshake (zero `/a2a` authority) |

`ags-management` remains the sole signer for the prototype—`IdentityKeys.updater` never leaves `ags-management`, and pre/post authority rechecks + synchronous `identity_proof_audit` stay intact (`identity_settings.rs:1336`).

---

## 5. Simple, Replay-Safe Cognition State Machine (Zero Graph Surgery)

Deep Agents (`create_deep_agent`) checkpoints the LLM’s `AIMessage(tool_calls=[{"id": tool_call_id, ...}])` before executing any tool, and completed nodes do not re-execute on `Command(resume=...)` (`langgraph/pregel/_loop.py`). Thus `(thread_id, tool_call_id)` is invariant across interrupts and restarts with **zero LangGraph graph manipulation**.

### 5.1 Minimal Postgres Table (`outbound_a2a_calls`)
Keyed by `(thread_id, tool_call_id)`:
- `message_id` (`uuid5(OUTBOUND_A2A_NS, f"{thread_id}:{tool_call_id}")`)
- `status` (`pending_send` | `in_progress` | `auth_required` | `completed` | `failed`)
- `external_task_id` (nullable)
- `result_json` (nullable — persisted on completion so a crash before LangGraph checkpoints replays cleanly without re-calling the remote peer)

### 5.2 Replay-Safe Tool Behavior
1. **Short-circuit on already-completed call:** If `status == 'completed'`, immediately return `result_json` (never falls through to `interrupt()`, zero extra network calls).
2. **Atomic first-dispatch claim:** Claim first dispatch via one atomic `INSERT INTO outbound_a2a_calls ... ON CONFLICT DO NOTHING RETURNING ...` so duplicate invocations cannot double-send.
3. **Honest A2A retry semantics on crash before response:**
   - If the peer/profile explicitly declares safe `messageId` deduplication (like Signet): retry `SendMessage` with the exact same `message_id` to recover `T1` with zero extra grant uses.
   - Otherwise (general A2A peer without deduplication guarantees): return explicit `{"status": "delivery_uncertain", "message_id": ...}` instead of blindly resending a side-effecting call.
4. **Full A2A `SendMessage` response shapes:**
   - Direct A2A `Message` response → persist `completed` + `result_json` and return immediately.
   - `TASK_STATE_COMPLETED` → persist `completed` + `result_json` and return immediately.
   - `TASK_STATE_SUBMITTED` / `TASK_STATE_WORKING` → non-terminal (`in_progress`), bounded `GetTask` poll before pausing/returning.
   - `TASK_STATE_AUTH_REQUIRED` → persist `auth_required` + `external_task_id`, then call `interrupt({"kind": "auth_required", "external_task_id": ..., "message_id": ...})`.
5. **Resume (`Command(resume=...)`) & two-outcome recovery:**
   - Guard resume with a simple DB check on `(thread_id, external_task_id)` to deduplicate browser redirect vs. background wake-ups.
   - On resume, `interrupt()` consumes the resume payload and calls `transport.get_task(target, external_task_id)`:
     - If still `AUTH_REQUIRED` or `WORKING`: stay in `auth_required` (re-interrupt) or poll `WORKING` rather than returning broken state.
     - **Prompt restart (before 60s expiry):** returns valid artifact → **1 result, 1 issuance, `used_calls == 1`**.
     - **Late restart (after 60s expiry):** Signet returns `{ "expired": true }` → **1 issuance, 0 additional grant uses** (no silent new `message_id`), explicit expired outcome surfaced.

---

## 6. Deferred: Production Hardening (Revisit After Prototype Validation)

These items are intentionally **out of scope for the prototype** and should be prioritized separately if the prototype graduates to production:

1. **Compromised-Runtime & Multi-Tenant Remote-Peer Hardening:**
   - Inbound `ags-enforcement` sealing a signed `job_binding` (`binding_id`) and outbound `ags-enforcement` issuing a signed `transport_receipt` + performing cached `did:webvh` / signed Agent Card verification (with `DestinationPolicy` applied before DID/card fetches) and policy-allowlisted `security_profiles`.
2. **Multi-Customer Private File Isolation (KennelAMS / Cognition):**
   - Closing all shared storage paths (`/workspace`, `/files/`, `/artifacts/`, `/scratch/`, `/memories/`, `/contracts/`, `/evals/`, `/policies/`) for multi-customer file processing on a shared agent, staging private bytes via `sandbox_backend.upload_files()`, and passing an Alice-marker cross-customer shell/tool/artifact isolation test.
3. **Scale & Concurrency Hardening:**
   - Active-active multi-worker distributed leases in Cognition, PostgreSQL backend + `authenticator`-only KMS signer in AGS (never exposing `updater`), and Signet `RwLock<Vault>` + background `sweep_expired()` timer based on measured load.

---

## 7. Prototype Build Order & Acceptance Gates

### Slice 1 — Signet Wire & `messageId` Prep (`signet`, `v3-a2a`)
- Accept `Authorization: Bearer <jws>` alongside `SignetProof <jws>` on `POST /a2a` (`purpose: "request-integrity"`).
- Accept `purpose: "peer-onboarding"` on `/api/v1/connect/*` and reject it on `/a2a`.
- Fall back to standard A2A 1.0 `params.message.messageId` when `data.request_id` is omitted.
- **Gate 1:** `cargo test --locked` verifies `Bearer` `/a2a`, `peer-onboarding` rejection on `/a2a`, and `message.messageId` deduplication; `cargo clippy -D warnings` clean; binary `< 10 MB`.

### Slice 2 — Cognition Standalone Outbound A2A (`cognition`)
- Add `OutboundA2aTransport` interface + direct `HttpA2aTransport` (no AGS) + `AgentgatewayOutboundA2aTransport`.
- Add write-once `(target_url, target_did)` on admitted task/thread, generic `a2a_peer_send` tool, `outbound_a2a_calls` table, and `TASK_STATE_AUTH_REQUIRED` mapping in `runtime.py:1038` + `executor.py:477`.
- **Gate 2 (AGS Absent + Non-Wallet A2A Peer):**
  1. Non-wallet A2A 1.0 peer pauses with `TASK_STATE_AUTH_REQUIRED` → Cognition interrupts cleanly, emits `TASK_STATE_AUTH_REQUIRED`, and resumes via `GetTask`.
  2. Continuation carrying a different target declaration retains the original write-once target.
  3. Direct A2A `Message` response, crash-after-completed replay (`0` extra network calls), early wake-up while still `WORKING`/`AUTH_REQUIRED`, and `delivery_uncertain` on non-idempotent lost send all behave as specified.

### Slice 3 — AGS `purpose` Migration & Stateless Outbound Endpoint (`AgentGovernanceSystem`) + KennelAMS Route
- Add versioned SQLite migration for `identity_proof_grants.purpose`, `OutboundA2aPolicy` (`ags-domain`), and `POST /v1/outbound/agents/{agent_id}/a2a` (`ags-enforcement`) + one shared `/outbound-a2a` route in KennelAMS (`packages/integrations/src/gateway.ts`).
- **Gate 3 (Migration + Bypass Closure + SSRF + Kill Switch):**
  1. Seed a **prior-schema** SQLite DB, run migration, and verify: existing `agent-authentication` callers still work, FinBrief (`peer-onboarding`) can onboard and is **rejected by AGS** on `request-integrity`, and only `ags-enforcement` can obtain `request-integrity` proofs for Bob’s governed profile.
  2. `SendMessage` with `params.message.taskId` is rejected; `127.0.0.1`, `169.254.169.254`, `http://`, and redirects fail closed; flipping `block_outbound_a2a = true` halts 100% of governed outbound calls.

### Slice 4 — Two-Customer Signet Prototype E2E (Alice + Carol)
- One Bob agent, Alice & Carol Signet wallets, one shared `/outbound-a2a` route, structured mid-task delegated operation:
  1. Concurrent Alice and Carol runs return distinct, correctly isolated results; revoking Alice’s grant in Signet blocks only Alice’s new issuances while Carol continues succeeding.
  2. Prompt restart after Alice approves → **1 result, 1 issuance, `used_calls == 1`**; late restart after 60s expiry → **1 issuance, 0 extra grant uses** and explicit expired result.
  3. Toggling `block_outbound_a2a = true` in AGS halts both Alice and Carol immediately.
