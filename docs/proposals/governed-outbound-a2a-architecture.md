# Proposal: Stateless Per-Job Governed Outbound A2A Architecture

> **Status:** Reference Architecture (Implemented via A2A 1.0 + `adapters/langchain/`)  
> **Date:** December 2026  
> **Related:** [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md)

---

## 1. Executive Summary

### 1.1 What This Pattern Solves

In Signet v3’s app-orchestrated flow, the calling SaaS backend (e.g., **FinBrief**) calls Alice’s Signet wallet over A2A 1.0 and hands the result to Bob’s agent. This architecture extends that pattern so **a running autonomous agent can invoke a per-job external A2A 1.0 peer mid-task over one shared outbound gateway route, pause cleanly when approval is required (`TASK_STATE_AUTH_REQUIRED`), and resume against that same peer under live outbound gateway governance.**

### 1.2 Clean Boundaries

| Layer | Scope | Design Goal |
|---|---|---|
| **Signet (`signet-core`)** | `Bearer` auth / RFC 9421 proofs, `purpose: "peer-onboarding"` on Connect, `message.messageId` fallback. | Zero knowledge of external agent runtimes or gateway internals. |
| **Delegated HTTP Signer** | `purpose`-scoped signing grants + stateless outbound A2A signing endpoint (**zero** custom Signet token formats). | Proves autonomous mid-run A2A 1.0, standalone runtime portability (gateway/signer absent), kill switch, and multi-owner isolation. |
| **Outbound Gateway (e.g., Agentgateway)** | **One** shared `/outbound-a2a` egress route (**control plane stays off the invocation path**). | Enforces destination policy, SSRF protection, and outbound kill switches before signing. |
| **Agent Runtime (e.g., LangChain / Deep Agents)** | Pluggable `OutboundA2aTransport`, write-once model-invisible `(target_url, target_did)` on the admitted task, generic `a2a_peer_send` tool, replay table, `TASK_STATE_AUTH_REQUIRED` interrupt/resume. | Zero DID or Signet coupling in runtime core; works identically with a direct test transport. |

---

## 2. Project Missions & Boundaries

| Project | Responsibility | Explicit Non-Goals |
|---|---|---|
| **Calling App (e.g., FinBrief)** | Owns customer accounts (`alice`, `carol`), peer onboarding (`purpose: "peer-onboarding"`), `customer_id → (target_url, target_did)` mapping, starting & waking runs | No `request-integrity` signing grant for runtime calls; no `did:webvh` private keys or Alice’s credentials |
| **Agent Control Plane + Gateway** | Enables governed outbound calls for an agent, configures **one** shared internal `/outbound-a2a` route & policy, establishes workload auth | **Control plane stays off the invocation path.** No per-customer peer tables (`O(Agents)` state), no Signet vocabulary |
| **Delegated Signer / Enforcement** | Enforces `purpose`-scoped proof grants, outbound A2A policy, SSRF checks, outbound kill switch, `did:webvh` signing, and audit coverage | Remote peer owns its tasks and grants; never exposes DID update keys |
| **Agent Runtime** | Exposes generic `a2a_peer_send` over a deployment-supplied **`OutboundA2aTransport`**, persists write-once `(target_url, target_did)` on the task, tracks outbound calls, pauses on `TASK_STATE_AUTH_REQUIRED`, and resumes the exact local thread | **Zero `did:webvh`, gateway, or Signet coupling.** Runs identically with a direct test transport |
| **External A2A 1.0 Peer (Signet or Non-Wallet Peer)** | Independently owns authorization/revocation, remote task `T1`, and capability execution | Zero LLM in Signet’s trust path; zero gateway internals |

---

## 3. End-to-End Flow

```text
1. Inbound Job Start (FinBrief → Agent Gateway A2A 1.0 → Agent Runtime)
   │  • FinBrief (authenticated API Client) starts Alice's run on an isolated `contextId` /
   │    `thread_id` and supplies trusted target metadata `{ target_url, target_did }`
   │    (FinBrief already verified Alice's wallet card during browser Connect).
   │  • The runtime stores `{ target_url, target_did }` WRITE-ONCE on the admitted task/thread
   │    (model-invisible; any conflicting target on a continuation/resume of that task is ignored).
   ▼
2. Runtime Generic Host Tool via `OutboundA2aTransport`
   │  • LLM invokes `a2a_peer_send(parts=[...])` (no URL or DID args visible to the LLM).
   │  • Derives standard A2A 1.0 `message.messageId = uuid5(NS, f"{thread_id}:{tool_call_id}")`
   │    from the already-checkpointed `tool_call_id`.
   │  • Calls deployment-supplied `transport.send_message(target, message_id, parts)` or
   │    (on resume) `transport.get_task(target, external_task_id)`.
   │  • Production transport posts to the outbound gateway; standalone test transport
   │    posts directly to an A2A peer.
   ▼
3. Outbound Gateway (1 Shared Route)
   │  • Validates runtime workload JWT
   │  • Admits internal target headers ONLY from the trusted runtime boundary
   │  • Strips untrusted headers and forwards canonical target headers to outbound enforcement.
   ▼
4. Outbound Enforcement & Delegated Signer (Stateless)
   │  • Evaluates active outbound A2A policy for `(org, tenant, agent_id)`:
   │      - Fails closed if disabled or blocked by kill switch
   │      - Allows only `SendMessage` (fresh interaction only — rejects `params.message.taskId`),
   │        `GetTask`, and `GetExtendedAgentCard`
   │      - Validates `target_url` via SSRF checks (HTTPS-only, blocks private/loopback/metadata IPs, no redirects)
   │  • Computes `content_sha256 = SHA-256(exact_raw_json_rpc_body)` (or RFC 9421 `Content-Digest`)
   │  • Requests a `purpose: "request-integrity"` proof over the exact bytes
   │  • Strips internal headers; attaches proof + `A2A-Version: 1.0`
   │  • Forwards POST to `target_url` and records outbound audit evidence.
   ▼
5. External A2A 1.0 Peer (e.g., Alice's Signet :8090/a2a)
   │  • Verifies proof (`purpose == "request-integrity"`)
   │  • Uses `data.request_id` OR fallback `params.message.messageId` for `(iss, request_id)` idempotency
   │  • Independently enforces Alice's grant, bounds, and revocation
   │  • Returns A2A 1.0 Task (`TASK_STATE_COMPLETED` or `TASK_STATE_AUTH_REQUIRED` with `task.id`).
```

---

## 4. Purpose Separation in Delegated Signers

| Generic Proof `purpose` | Authorized Caller | Accepted Where in Signet | Killed by Outbound Kill Switch? |
|---|---|---|---|
| `"request-integrity"` | **Outbound enforcement machine identity ONLY** | `POST /a2a` (`SendMessage`, `GetTask`, `GetExtendedAgentCard`, ...) | **Yes — 100% of governed outbound calls** |
| `"peer-onboarding"` | **App web backend ONLY** | `POST /api/v1/connect/inspect` & `/confirm` ONLY (rejected on `/a2a`) | Separate onboarding handshake (zero `/a2a` authority) |

---

## 5. Replay-Safe Runtime State Machine

Workflow runtimes (such as LangGraph / Deep Agents) checkpoint `AIMessage(tool_calls=[{"id": tool_call_id, ...}])` before executing any tool, and completed nodes do not re-execute on `Command(resume=...)`. Thus `(thread_id, tool_call_id)` is invariant across interrupts and restarts:

1. **Short-circuit on already-completed call:** If `status == 'completed'`, immediately return `result_json` (never falls through to `interrupt()`, zero extra network calls).
2. **Atomic first-dispatch claim:** Claim first dispatch via an atomic DB insert keyed by `(thread_id, tool_call_id)` so duplicate invocations cannot double-send.
3. **Honest A2A retry semantics on crash before response:**
   - If the peer/profile explicitly declares safe `messageId` deduplication (like Signet): retry `SendMessage` with the exact same `message_id` to recover `T1` with zero extra grant uses.
   - Otherwise: return explicit `delivery_uncertain` instead of blindly resending a side-effecting call.
4. **A2A `SendMessage` & resume (`Command(resume=...)`):**
   - `TASK_STATE_AUTH_REQUIRED` → persist `auth_required` + `external_task_id`, then `interrupt(...)`.
   - On resume, poll `transport.get_task(target, external_task_id)`:
     - **Prompt resume (before 60s expiry):** returns valid artifact → **1 result, 1 issuance, `used_calls == 1`**.
     - **Late resume (after 60s expiry):** Signet returns `{ "expired": true }` → **1 issuance, 0 additional grant uses** (no silent new `message_id`), explicit expired outcome surfaced.
