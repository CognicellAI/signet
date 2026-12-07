# Experimental Note: Direct Mid-Run Outbound A2A via Gateway + Delegated Signer

> **Status:** Superseded by the full architecture proposal at [`docs/proposals/governed-outbound-a2a-architecture.md`](../proposals/governed-outbound-a2a-architecture.md)  
> **Date:** December 2026  
> **Related:** [Governed Outbound A2A Proposal](../proposals/governed-outbound-a2a-architecture.md) · [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md)

---

## Context

For Signet v3 today, **zero changes to an external agent control plane are required** because an application can use **App-Orchestrated Outbound**: the app starts an agent task over the platform's existing A2A 1.0 endpoint, receives a structured pause (`INPUT_REQUIRED`) when the agent needs an external wallet action, requests a proof from its delegated signer and calls Alice’s Signet wallet directly from the app backend, and feeds the result back into the agent task.

This experimental note captures an **optional architecture** for when multi-step agents need to call external A2A 1.0 agents (Signet wallets, partner agents, vendor agents) **directly mid-run inside the agent runtime’s reasoning loop**—without bouncing control back to the calling app backend on every tool hop, and while keeping **0% Signet-specific code inside the control plane**.

---

## Motivating User Story

**Bob’s FinBrief SaaS** serves both **Alice** (CFO of Acme Corp) and **Carol** (CFO of Beta Corp). Each customer protects their own accounts and files behind their own Signet Wallet Agent (`did:webvh`).

In a complex Monday briefing, Bob’s agent needs to make **5–10 live external calls mid-thought** (pull 3 S3 files, inspect recent Stripe refunds, cross-check GitHub release notes) before producing the final summary:

1. **8:00 AM — FinBrief sends the job to the agent runtime via the platform gateway** with Alice’s job context attached.
2. **8:00:02 — The agent runtime calls an external A2A counterparty directly mid-run** through an **outbound proxy/gateway** (without pausing back to FinBrief).
3. **8:00:03 — The gateway governs the outbound hop** using a side-call pattern similar to outbound MCP governance:
   - The runtime supplies model-invisible trusted runtime context (`runtimeAgentRef`, `effective-scope`, `job/session correlation`).
   - The gateway strips untrusted caller headers, validates the runtime's workload JWT, and makes an internal side-call to an **Outbound A2A Resolution Service**.
   - The resolution service maps `(tenant, agent, job_context)` → the single allowed external A2A target URL and `recipient_did` (Alice’s wallet—never Carol’s!), and asks the **delegated identity signer** for a generic `request-integrity` proof (`content_sha256` / RFC 9421 over the exact A2A 1.0 JSON-RPC request body).
   - The gateway strips internal/trusted context headers, attaches the proof, and forwards the A2A 1.0 request directly to Alice’s Signet endpoint.
4. **8:00:04 — Signet returns the bounded result straight back into the agent’s loop**, allowing the agent to chain steps 2–5 autonomously and return the finished CFO briefing to FinBrief at the end.

---

## Why This Stays 100% Signet-Free in the Control Plane & Gateway

- The control plane does **not** import Signet schemas, grant logic, or wallet terminology.
- It generalizes outbound MCP governance (`Runtime -> Gateway (+ Resolver side-call) -> external MCP`) into a symmetric **Outbound A2A** capability (`Runtime -> Gateway (+ Outbound A2A Resolver + proof side-call) -> external A2A 1.0 agent`).
- Any external A2A 1.0 counterparty that verifies `did:webvh` + generic `request-integrity` proofs works through the exact same gateway mechanism—Signet is simply one consumer.

---

## Open Questions

1. **Async `AUTH_REQUIRED` mid-run handling:** How should the runtime pause and surface an upstream A2A `TASK_STATE_AUTH_REQUIRED` event back to the calling application (FinBrief) so Alice can be notified without holding an open HTTP connection indefinitely?
2. **Per-job target binding source:** Should the Outbound A2A Resolution Service query Bob’s app via a registered resolver hook, or accept a short-lived signed job-binding claim issued by Bob’s backend when invoking the inbound A2A endpoint?
3. **Outbound coverage telemetry:** How should outbound gateway telemetry correlate outbound A2A traces with proof issuance audit records?
