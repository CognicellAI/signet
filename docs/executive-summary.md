# Signet · Executive Summary

**Executive overview & pitch · 3 December 2026 · Provider-agnostic summary of what Signet is, why it exists, and where it is going.** [Visual overview diagram](executive-overview.html) · [Proposal](../README.md) · [Use cases](use-cases.md) · [PRFAQ](prfaq-signet/prfaq-signet.md)

---

## 15-Second Elevator Pitch

> **Signet is a portable credential deadbolt for AI agents. It lets you give an outside AI agent permission for one exact job—like issuing a small refund or pulling one file—while you keep the API key, approve sensitive actions in one tap, and stop the next call with one click. No third-party cloud holds your secrets, and you can move your wallet to your own server or hardware anytime.**

### One-Line Technical Definition

> **Signet is an owner-controlled MCP/API execution proxy fused with a portable `did:webvh` credential wallet.**

Neither half works alone across organizational boundaries:
- **A pure credential wallet without the API proxy** fails on ~95% of real-world APIs (Stripe, GitHub, email, SaaS), because releasing a coarse API key or OAuth token outside the wallet forfeits fine-grained enforcement.
- **A pure MCP/API proxy (such as Composio or Arcade) without the portable `did:webvh` wallet** is *builder-owned*—forcing the account owner to surrender credentials into every third-party agent vendor’s cloud, with no cryptographic proof of *which* external agent signed *which* action across company walls and no self-host or hardware exit.

Signet combines both—and flips ownership from the agent builder to the **account owner**.

---

## 60-Second Executive Summary

**The problem — Asymmetric Delegation:** External AI agents, vendor bots, and autonomous tools increasingly need to trigger irreversible actions (moving money, disclosing sensitive files, modifying cloud infrastructure) on accounts owned by people and organizations who **do not trust the software or platform running the agent**. Existing tools break at this boundary:

- **Native API keys and OAuth scopes** are dangerously coarse (one prompt injection on a broad key causes catastrophic blast radius).
- **Vendor-owned agent auth platforms** (Auth0 Token Vault, Arcade, Composio, Descope) place your credentials inside the *agent vendor’s* cloud.
- **Enterprise identity federation** (Okta Cross App Access / MCP EMA) stops at a single company’s corporate identity provider and cannot govern cross-organizational delegation.

**What Signet does:** Signet puts the credential vault and the policy switch back in the **account owner’s** hands. Built as a lightweight, open-source single-binary Rust wallet (~9.9 MB, Apache-2.0), Signet verifies cryptographically signed per-action requests from external agents (`did:webvh`), enforces exact target, amount, quota, and time ceilings, and prompts the owner before high-risk actions.

- For **coarse-credential APIs (Mode A)**—payments, SaaS, email, cloud, EHR—Signet executes the single approved request from inside the owner’s wallet boundary so the external agent never sees the credential.
- For **capability-native systems (Mode B)**—object storage presigning, verifiable credentials—Signet mints a short-lived, single-target capability so bulk data bypasses the wallet.

Every invocation produces a verifiable cryptographic audit trail linking *which agent asked*, *what the owner approved*, and *what the service returned*.

**Why it matters strategically:** Signet solves an immediate cross-organization security blocker—and proves a concrete, real-world reason for autonomous agents to carry portable cryptographic identities (`did:webvh`).

---

## High-Level Architecture (Provider-Agnostic)

[Open standalone visual diagram](executive-overview.html)

```mermaid
flowchart LR
  subgraph Z1["External / Untrusted Execution"]
    A["External AI Agent & Host\n(did:webvh · holds zero owner secrets)"]
  end

  subgraph Z2["Account Owner's Portable Boundary (Cloud · Edge · Phone · Hardware)"]
    O["Account Owner\n(Grants, step-up tap & next-call revoke)"]
    W["Signet Portable Wallet\n1. Verify did:webvh & replay\n2. Enforce target, cap & quota\n3. Step-up tap if high-risk\n4. Sealed custody + audit receipt"]
    O -->|"Policy, approval & revoke"| W
  end

  subgraph Z3["External Services & Real-World Systems"]
    MA["Mode A · Coarse-Credential APIs\n(Payments, SaaS, cloud, email, EHR)"]
    MB["Mode B · Capability-Native Systems\n(Short-lived object links & VCs)"]
  end

  A -->|"Signed per-action intent"| W
  W -.->|"Sanitized receipt or capability"| A
  W -->|"Single approved call\n(auth injected at egress)"| MA
  W -.->|"Short-lived, single-target\ncapability minted"| MB
```

### How Signet Differs From Existing Models

| Approach | Who holds the credentials? | Works across org boundaries (no shared IdP)? | Enforces per-action argument / dollar caps? | Owner can self-host or move hosts? |
|---|---|---|---|---|
| **Raw API keys / OAuth tokens** | Agent / vendor platform | Yes (via broad consent) | No (provider-coarse only) | N/A |
| **Vendor token vaults** *(Auth0 Token Vault, Arcade, Composio)* | Agent vendor’s cloud | Yes (vendor-centric) | Varies (vendor-enforced) | No |
| **Enterprise IdP federation** *(Okta XAA / MCP EMA)* | Single company’s IdP | No (stops at company wall) | Coarse / IdP-centric | No |
| **Signet** | **Account owner’s portable wallet** | **Yes (`did:webvh`)** | **Yes (Mode A proxy + Mode B caps)** | **Yes (single binary + encrypted handoff)** |

---

## Long-Term Vision: What Signet Is Ultimately For

Long term, Signet aims to be **the universal, user-owned authorization layer between your real-world authority and any autonomous software or machine acting on your behalf**—the equivalent of **SSH keys + a hardware wallet + OAuth, rebuilt for untrusted autonomous actors**:

1. **Near term (Open-Source Core & B2B Cross-Org Wedge):** The lightweight, self-hostable deadbolt for letting external partner, agency, or platform agents (such as KennelAMS-hosted agents) perform bounded financial, storage, and SaaS operations without surrendering standing secrets—and a local firewall keeping raw credentials out of coding agents and CI runners.
2. **Medium term (Open Standard & Regulated Sectors):** A host-neutral protocol for verifiable, auditable agent authority across finance, healthcare (HIPAA minimum-necessary), government/defense (air-gapped single-binary inter-agency sharing), and B2B AI vendors ("Reverse OAuth" so startups never have to custody customer tokens).
3. **Long term (Hardware & Bring-Your-Own-Wallet):** A personal or organizational hardware Signet—on a phone’s Secure Enclave, a Raspberry Pi, or a dedicated hardware device—providing a single physical tap that governs every AI agent, payment rail, autonomous service, and edge machine asking to act in your name, with zero cloud vendor lock-in.

---

## 3 Rules for Pitching Signet

1. **Lead with blast radius, not cryptography:** Start with *"cap an outside agent at $50 instead of risking $500,000 on prompt injection, while keeping your own API keys."* Introduce `did:webvh` second—as the mechanism that verifies an external agent across company walls and key rotations without a shared corporate login.
2. **Contrast cleanly on *who holds the vault*:** Avoid generic *"AI auth platform"* positioning. State clearly that existing tools keep custody in the agent vendor’s cloud or a single corporate IdP, whereas Signet keeps custody in the **account owner’s portable wallet**.
3. **Keep security claims exact:** Promise *"stop the wallet from authorizing the next call"* (acknowledging short-TTL links and completed provider actions) and *"verify every request from an agent you confirmed belongs to your partner"* (separating initial attribution from post-pairing cryptographic verification).
