# Signet · Executive Summary

**Executive overview & pitch · 4 December 2026 (v3 · A2A 1.0 Wallet Agent) · Provider-agnostic summary of what Signet is, why it exists, and where it is going.** [Visual overview diagram](executive-overview.html) · [v3 Proposal](v3-a2a-wallet-agent-proposal.md) · [README](../README.md) · [Use cases](use-cases.md)

---

## 15-Second Elevator Pitch

> **Signet is a portable credential deadbolt for AI agents. Instead of handing your API keys to an outside AI vendor—or plugging your accounts directly into their agent—you give them the address of your deterministic Signet Wallet Agent. Their agent sends signed requests over A2A 1.0; your wallet enforces exact limits, asks your phone to approve sensitive actions, executes the bounded call itself, and moves with you to any server or hardware device.**

### One-Line Technical Definition

> **Signet is an owner-controlled Wallet Agent: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy that external agents negotiate with over A2A 1.0.**

Neither half works alone across organizational boundaries:
- **A pure credential wallet without a bounded execution proxy** fails on ~95% of real-world APIs (Stripe, GitHub, email, SaaS), because releasing a coarse API key or OAuth token outside the wallet forfeits fine-grained enforcement.
- **A builder-owned tool hub (such as Composio or Arcade) without an owner-controlled `did:webvh` Wallet Agent** forces the account owner to surrender credentials into every third-party agent vendor’s cloud, breaks down when one agent serves thousands of independent customer wallets, and provides no self-host or hardware exit.

Signet combines both—flipping custody and enforcement from the agent builder to the **account owner**, with **strictly zero LLMs in the trust path**.

---

## 60-Second Executive Summary

**The problem — Asymmetric Delegation:** External AI agents, vendor SaaS bots, and autonomous tools increasingly need to trigger irreversible actions (moving money, disclosing sensitive files, modifying cloud infrastructure) on accounts owned by people and organizations who **do not trust the software, LLM, or cloud running the agent**. Existing tools break at this boundary:

- **Native API keys and OAuth scopes** are dangerously coarse (one prompt injection on a broad key causes catastrophic blast radius).
- **Vendor-owned agent auth platforms** (Auth0 Token Vault, Arcade, Composio, Descope) place your credentials inside the *agent vendor’s* cloud.
- **Enterprise identity federation** (Okta Cross App Access) stops at a single company’s corporate identity provider and cannot govern cross-organizational delegation.

**What Signet does:** Signet puts the credential vault and policy deadbolt back in the **account owner’s** hands. Built as an open-source single-binary Rust Wallet Agent (best-effort minimal footprint, SQLite + `age` local custody, MIT OR Apache-2.0, zero LLMs), Signet exposes a strict **A2A `v1.0.0` JSON-RPC** surface (`/.well-known/agent-card.json` + `/a2a`) authenticated by generic, content-bound `did:webvh` proofs (`RFC 9421` + `RFC 9530` `Content-Digest` or `Authorization: Bearer <request-proof+jwt>`).

Signet enforces exact target, per-call, cumulative spend (`budget_max`), quota, idempotency (`request_id`), and time limits—pausing at **`TASK_STATE_AUTH_REQUIRED`** (with live `SubscribeToTask` SSE) whenever owner approval is needed—and executes through one universal **`CapabilityAdapter`** seam:

- **`WalletExecuted` adapters** (payments, SaaS, email, cloud, EHR): Signet constructs the single approved upstream HTTP request from scratch, injects the owner’s credential only at dispatch via an SSRF-hardened `EgressClient`, strips PII/headers, and returns only allowlisted output fields.
- **`TargetEnforced` adapters** (object storage presigning, future verifiable presentations & payment mandates): Signet runs pure local cryptography to mint a short-lived, single-target artifact enforced directly by the downstream provider or verifier so bulk data bypasses the wallet, redacting expired links without silent re-minting.

**Zero host lock-in:** External platforms interact solely via open standards (**A2A 1.0**, **`did:webvh`**, **RFC 9421**, and generic **`request-integrity`** proofs)—requiring **zero Signet-specific code in agent runtimes, outbound gateways, or delegated signers**.

---

## High-Level Architecture (Provider-Agnostic)

[Open standalone visual diagram](executive-overview.html)

```mermaid
flowchart LR
  subgraph Z1["External / Untrusted Execution"]
    A["External AI Agent & App Backend\n(did:webvh · A2A 1.0 client · holds zero owner secrets)"]
  end

  subgraph Z2["Account Owner's Portable Boundary (Cloud · Edge · Phone · Hardware)"]
    O["Account Owner\n(Browser Connect, AUTH_REQUIRED tap & next-call revoke)"]
    W["Signet Deterministic Wallet Agent (Zero LLM)\n1. Verify did:webvh & raw-body content_sha256\n2. Enforce target, budget, quota & request_id idempotency\n3. Pause at TASK_STATE_AUTH_REQUIRED if approval needed\n4. Sealed custody + CapabilityAdapter execution"]
    O -->|"Loopback /api/v1 + SSE"| W
  end

  subgraph Z3["External Services & Verifiers"]
    WE["Provider service\n(REST API or MCP server)"]
    TE["Target service or verifier\n(Enforces artifact bounds)"]
  end

  A -->|"A2A 1.0 JSON-RPC\n(Authorization: Bearer JWS)"| W
  W -.->|"A2A Task (COMPLETED / AUTH_REQUIRED)"| A
  W -->|"Single approved call\n(auth injected at egress)"| WE
  W -.->|"Returns a bounded artifact"| A
  A -->|"Redeems artifact directly"| TE
```

Connector maintainers can package reviewed provider operations for reuse. The owner installs a pack, connects an account, and grants a specific agent access to selected operations. [Connector pack lifecycle](architecture/c4-dynamic-connector-pack.md)

### How Signet Differs From Existing Models

| Approach | Who holds the credentials? | Works across org boundaries (no shared IdP)? | Enforces per-action argument, budget & idempotency caps? | Owner can self-host or move hosts/domains? |
|---|---|---|---|---|
| **Raw API keys / OAuth tokens** | Agent / vendor platform | Yes (via broad consent) | No (provider-coarse only) | N/A |
| **Vendor token vaults** *(Auth0 Token Vault, Arcade, Composio)* | Agent vendor’s cloud | Yes (vendor-centric) | Varies (vendor-enforced) | No |
| **Enterprise IdP federation** *(Okta XAA)* | Single company’s IdP | No (stops at company wall) | Coarse / IdP-centric | No |
| **Signet v3** | **Account owner’s portable Wallet Agent** | **Yes (`did:webvh` + A2A 1.0)** | **Yes (`WalletExecuted` proxy + `TargetEnforced` caps)** | **Yes (single binary + Service Move & Domain Rename)** |

---

## Long-Term Vision: What Signet Is Ultimately For

Long term, Signet aims to be **the universal, user-owned authorization layer between your real-world authority and any autonomous software or machine acting on your behalf**—the equivalent of **SSH keys + a hardware wallet + OAuth, rebuilt for untrusted autonomous actors**:

1. **Near term (Open-Source Core & B2B Cross-Org Wedge):** The lightweight, self-hostable deadbolt for letting external partner, agency, or SaaS agents (such as FinBrief or hosted A2A platforms) perform recurring file reads and bounded financial/SaaS operations over A2A 1.0 without surrendering standing secrets.
2. **Medium term (Open Standard & Regulated Sectors):** A host-neutral protocol for verifiable, auditable agent authority across finance, healthcare (HIPAA minimum-necessary), government/defense (air-gapped single-binary inter-agency sharing), and B2B AI vendors ("Reverse OAuth" so startups never custody customer tokens).
3. **Long term (Hardware & Bring-Your-Own-Wallet):** A personal or organizational hardware Signet—on a phone’s Secure Enclave, a Raspberry Pi, or a dedicated hardware device—providing a single physical tap that governs every AI agent, payment rail, verifiable presentation, and edge machine asking to act in your name, with zero cloud vendor lock-in.

---

## 3 Rules for Pitching Signet

1. **Lead with blast radius, not cryptography:** Start with *"cap an outside agent at $50 instead of risking $500,000 on prompt injection—or let an external FinOps bot review your weekly close CSV while you keep your AWS keys."* Introduce `did:webvh` and A2A 1.0 second as the open standards that make it work across company walls without a shared login.
2. **Contrast cleanly on *who owns the box*:** Avoid generic *"AI auth platform"* or *"self-hosted Composio"* positioning. State clearly that existing tools keep custody in the agent vendor’s cloud or a single corporate IdP, whereas Signet is the **account owner’s deterministic Wallet Agent**.
3. **Keep security claims exact:** Promise *"stop the wallet from authorizing the next call"* (acknowledging short-TTL links and completed provider actions), *"zero LLM in the trust path"*, and *"verify every request from an agent you confirmed belongs to your partner"* (separating browser-mediated Connect attribution from post-Connect cryptographic verification).
