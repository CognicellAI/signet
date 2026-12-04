# Experimental Note: Direct Mid-Run Outbound A2A in KennelAMS + Agentgateway

> **Status:** Superseded by the full architecture proposal at [`docs/proposals/governed-outbound-a2a-architecture.md`](../proposals/governed-outbound-a2a-architecture.md)  
> **Date:** December 2026  
> **Related:** [Governed Outbound A2A Proposal](../proposals/governed-outbound-a2a-architecture.md) · [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · KennelAMS `docs/architecture/15-mcp-registry-runtime-and-dynamic-flows.md`

---

## Context

For Signet v3 today, **zero changes to KennelAMS are required** because Bob’s SaaS application uses **App-Orchestrated Outbound**: Bob’s app starts a Cognition task over KennelAMS’s existing A2A 1.0 endpoint, receives a structured pause (`INPUT_REQUIRED`) when Cognition needs an external wallet action, calls AGS + Alice’s Signet wallet directly from Bob’s app backend, and feeds the result back into Cognition.

This experimental note captures a **future optional architecture** for when multi-step agents need to call external A2A 1.0 agents (Signet wallets, partner agents, vendor agents) **directly mid-run inside Cognition’s reasoning loop**—without bouncing control back to Bob’s app backend on every tool hop, and while keeping **0% Signet-specific code inside KennelAMS**.

---

## Motivating User Story

**Bob’s FinBrief SaaS** serves both **Alice** (CFO of Acme Corp) and **Carol** (CFO of Beta Corp). Each customer protects their own accounts and files behind their own Signet Wallet Agent (`did:webvh`).

In a complex Monday briefing, Bob’s Cognition agent needs to make **5–10 live external calls mid-thought** (pull 3 S3 files, inspect recent Stripe refunds, cross-check GitHub release notes) before producing the final summary:

1. **8:00 AM — FinBrief sends the job to Cognition via KennelAMS** with Alice’s job context attached.
2. **8:00:02 — Cognition calls an external A2A counterparty directly mid-run** through **Agentgateway** (without pausing back to FinBrief).
3. **8:00:03 — Agentgateway governs the outbound hop** using the exact same side-call pattern KennelAMS already uses for its MCP Registry:
   - Cognition supplies model-invisible trusted runtime context (`runtimeAgentRef`, `effective-scope`, `job/session correlation`).
   - Agentgateway strips untrusted caller headers, validates Cognition’s workload JWT, and makes an internal side-call to an **Outbound A2A Resolution Service** (mirroring KennelAMS’s `Connection Service`).
   - The resolution service maps `(tenant, agent, job_context)` → the single allowed external A2A target URL and `recipient_did` (Alice’s wallet—never Carol’s!), and asks **AGS** for a generic `request-integrity` JWS (`content_sha256` over the exact A2A 1.0 JSON-RPC request body).
   - Agentgateway strips internal/trusted context headers, attaches `Authorization: SignetProof <jws>` (or generic `X-A2A-Proof`), and forwards the A2A 1.0 request directly to Alice’s Signet endpoint.
4. **8:00:04 — Signet returns the bounded result straight back into Cognition’s loop**, allowing Cognition to chain steps 2–5 autonomously and return the finished CFO briefing to FinBrief at the end.

---

## Why This Stays 100% Signet-Free in KennelAMS

- KennelAMS does **not** import Signet schemas, grant logic, or wallet terminology.
- It generalizes KennelAMS’s existing MCP outbound governance (`Cognition -> Agentgateway (+ Connection Service side-call) -> external MCP`) into a symmetric **Outbound A2A** capability (`Cognition -> Agentgateway (+ Outbound A2A Resolver + AGS proof side-call) -> external A2A 1.0 agent`).
- Any external A2A 1.0 counterparty that verifies `did:webvh` + generic `request-integrity` proofs works through the exact same KennelAMS mechanism—Signet is simply one consumer.

---

## Open Questions to Explore Later (Before Designing a KennelAMS ADR)

1. **Async `AUTH_REQUIRED` mid-run handling:** How should Cognition pause and surface an upstream A2A `TASK_STATE_AUTH_REQUIRED` event back to the calling application (FinBrief) so Alice can be notified without holding an open HTTP connection indefinitely?
2. **Per-job target binding source:** Should the Outbound A2A Resolution Service query Bob’s app via a registered resolver hook, or accept a short-lived signed job-binding claim issued by Bob’s backend when invoking KennelAMS’s inbound A2A endpoint?
3. **AGS outbound coverage telemetry:** How should AGS’s deferred `Outbound Coverage` model (`CONTEXT.md`) correlate outbound A2A traces with `identity_proof_audit` records?
