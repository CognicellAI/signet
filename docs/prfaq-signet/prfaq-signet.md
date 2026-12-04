---
title: "PRFAQ for Signet"
concept_type: "Open-source A2A 1.0 deterministic Wallet Agent and did:webvh delegated-use protocol (hosted SaaS explicitly long-term)"
status: complete
stage: 5
created: "2026-12-02"
updated: "2026-12-04"
inputs:
  - "README.md"
  - "AGENTS.md"
  - "delegated-use.md"
  - "docs/v3-a2a-wallet-agent-proposal.md"
  - "docs/decisions/0007-a2a-wallet-agent-architecture.md"
  - "docs/contracts/a2a-v1.md"
  - "docs/operations/acceptance.md"
  - "User Ignition & v3 architecture decisions (2026-12-04): A2A 1.0 deterministic Wallet Agent (zero LLM in trust path, MCP deferred out of v3 core); universal CapabilityAdapter model (WalletExecuted vs TargetEnforced, retiring Mode A/B); generic Signet-agnostic request-proof+jwt / ags-request-proof+jwt; zero changes in KennelAMS and zero Signet code in AGS; launch model = open-source first (hosted Signet Cloud SaaS deferred long-term)"
  - "Public 2026 market research: A2A v1.0.0 specification, Auth0 for AI Agents, Arcade.dev, Composio, Okta Cross App Access (XAA)"
---

# Signet Launches an Open-Source, Owner-Controlled A2A 1.0 Wallet Agent for Delegating Narrow, Revocable Access to External AI Agents

## Let outside AI agents run bounded actions across your accounts and data—with hard limits, one-tap approval, and instant revocation—without ever handing over your keys

*Hypothetical launch announcement*

Today, Signet launches as an **open-source, owner-controlled A2A 1.0 Wallet Agent and portable `did:webvh` delegation protocol**, letting an account owner (**Alice**) allow an AI agent operated by someone else (**Bob**) to complete high-stakes, bounded work across her accounts—without ever giving Bob’s infrastructure a reusable API key, password, or broad OAuth token. Instead of plugging her accounts into an outside vendor’s cloud vault, Alice gives Bob’s app the address of her deterministic Signet Wallet Agent (`/.well-known/agent-card.json` anchored by her `did:webvh`). Bob’s external agent negotiates with Alice’s wallet over **A2A 1.0 JSON-RPC** (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`): for example, pulling `weekly-close.csv` from Alice’s S3 bucket up to 4 times over 30 days (`TargetEnforced` short-lived SigV4 link), or issuing Stripe refunds capped at **$50 per charge** and **$150 cumulative budget** with **one-tap approval** (`TASK_STATE_AUTH_REQUIRED`) for anything over $25 (`WalletExecuted` semantic egress proxy)—while her AWS and Stripe keys never leave her own wallet.

Running as a single **`8.7 MB` Apache-2.0 Rust binary** with local encrypted custody (`age`) and SQLite—and **strictly zero LLMs in the trust path**—Signet verifies generic content-bound request proofs (`request-proof+jwt` and AGS’s `ags-request-proof+jwt`), enforces business idempotency (`request_id`) to prevent duplicate payouts on retry, and lets Alice stop the wallet from authorizing the next call with one click.

When an outside AI agent—run by a support agency, FinOps SaaS like *FinBrief*, vendor, or partner—needs to act on your accounts today, native API permissions fail catastrophically. A Stripe restricted key with `Refunds: Write` cannot cap refund amounts at $50, enforce a cumulative budget, limit call counts, or pause for human approval on larger payouts; one prompt injection or compromised vendor server can drain your account. Meanwhile, today’s agent-authentication platforms—including Auth0 for AI Agents, Arcade, Composio, and Okta Cross App Access (XAA)—are built for software vendors (builder-owned cloud vaults) or corporate IT departments sharing one identity provider. None gives an independent account owner a portable, self-hostable Wallet Agent that enforces dollar-, argument-, and call-level boundaries across organizational walls.

Signet also makes concrete **what an agent DID (`did:webvh`) actually buys Alice**. A DID alone does not prove that Bob operates an agent or that his runtime is behaving safely. Rather, once Alice confirms through a browser-mediated, account-bound Connect screen that she is linking her exact account (`alice@acme.com` on `https://app.bob.example`) to Bob’s agent DID, her wallet uses its pinned `did:webvh` history to cryptographically verify every subsequent signed request (`EdDSA` or hardware-friendly `ES256`)—even across key rotations—without sharing an identity provider, storing static host secrets, or trusting DNS after Connect. Signet then executes the bounded action through a pluggable **`CapabilityAdapter`**:
- For **coarse-credential APIs (`WalletExecuted`)** such as Stripe or GitHub, Signet constructs the upstream HTTP request from scratch from validated typed fields, injects Alice’s credential only at dispatch through an SSRF-hardened `EgressClient`, strips PII/headers from the response, and returns only an allowlisted receipt.
- For **provider-enforced capabilities (`TargetEnforced`)** such as S3 presigned URLs, Signet performs pure local cryptography to mint a short-lived single-object link (60s max TTL) so bulk data bypasses the wallet, and automatically redacts expired artifacts (`expired: true`) without silent re-minting.

Revoking a grant stops the wallet from authorizing any further call (already-settled Stripe refunds remain settled on Stripe, and already-issued S3 links remain live until their short TTL expires). Whenever Alice moves machines—or exits a hosting domain completely—Signet supports both **Service Host Move** (same DID, updated service endpoint) and **Portable Domain Rename** (`did:webvh` `portable: true` with `nextKeyHashes` pre-rotation preserving her immutable `wallet_scid`, active grants, and revocations while fencing off the old host).

> *[Illustrative maintainer quote]* "A Stripe restricted key still lets a prompt-injected agent refund $500,000. You shouldn’t hand your API keys to every outside AI startup—you give their agent the address of your deterministic Signet Wallet Agent over A2A 1.0, cap it at $50 inside your own boundary, and stop the next call with one click—all from one 8.7 MB open-source binary."

### How it works

1. **Run one binary in two minutes.** Download `signet-core` (an `8.7 MB` Rust binary with SQLite and `age` custody) and initialize a portable `did:webvh` wallet. Connect accounts such as Stripe (starting safely in free Stripe Test Mode) and S3-compatible storage; secrets stay sealed inside `wallet.age`.
2. **Connect Bob’s app via browser-mediated Connect.** Logged into Bob’s web app (e.g., `alice@acme.com` on `FinBrief`), Alice clicks **Connect Signet**. Her browser hands off to her own authenticated Signet Wallet UI, which verifies Bob’s `did:webvh` and displays both the verified app origin and exact account label (`alice@acme.com`). Alice taps **Confirm**—pinning Bob’s `did:webvh` with zero grants and keeping unconnected public callers completely out of her approval queue.
3. **Approve exact, revocable grants in one tap (JIT or standing).** When Bob’s agent sends an A2A 1.0 `SendMessage` (`Authorization: SignetProof <jws>`), Signet either executes immediately against a standing grant or pauses in **`TASK_STATE_AUTH_REQUIRED`** (streaming live updates via `SubscribeToTask` SSE). Alice sees one concrete prompt—*"Allow FinBrief’s agent to get up to 4 download links for `weekly-close.csv` over 30 days?"* or *"Allow Stripe refunds up to $50/charge, $150 total, step-up above $25?"*—can narrow limits, and taps **Approve**.
4. **Enforce deterministically on every call (zero LLM in Signet).** Signet verifies the generic `request-proof+jwt` / `ags-request-proof+jwt` signature against the pinned `did:webvh`, verifies `content_sha256` against the exact raw HTTP JSON-RPC body bytes, consumes the wire nonce `(iss, jti)`, enforces `(iss, request_id)` business idempotency (preventing double refunds on lost-response retries), reserves call quota and cumulative budget atomically before dispatch, and executes the `CapabilityAdapter`. Click **Revoke** and the wallet rejects the next call immediately.
5. **Move hosts or domains cleanly.** Export an encrypted handoff bundle (`export --handoff` → `restore --resume-handoff`) to move servers or rename your `did:webvh` domain (`migrate-service` / `migrate-domain`) while retaining all active grants, revocations, and cryptographic continuity from genesis.

> *[Illustrative adopter quote]* "We wanted an outside FinOps agent to review our weekly close CSV every Monday—and an outside support agent to handle small Stripe refunds—without putting our AWS or Stripe keys into either vendor’s cloud. Both agents now talk to our Signet Wallet Agent over A2A 1.0; we approved narrow bounds once, watched Signet block a simulated $5,000 refund cold, and know we can cut either vendor off in one click."

### Getting started

Signet is free and open-source under the Apache-2.0 license. Build the single Rust binary (`cargo build --release --locked`), verify the A2A 1.0 wire contract with the official `a2a` CLI and independent Python verifier (`scripts/verify-wire.py`), try the [FinBrief recurring-review demo](../../examples/finbrief/README.md), or plug in any `did:webvh` agent—including KennelAMS + AGS agents using AGS’s generic `purpose: "request-integrity"` proof profile with **zero KennelAMS changes and zero Signet-specific code in AGS**. Contributions for new `CapabilityAdapter`s (declarative REST contracts, Cloudflare DNS/WAF, Resend scoped email, Shopify, Verifiable Presentations, payment mandates), hardware secure-enclave custody backends, and OpenVTC VTA integration are welcome. *(Hosted convenience offerings remain intentionally out of scope until the open-source core, wire contract, and external agent ecosystem are proven.)*

---

## Customer FAQ

### Why A2A 1.0 instead of MCP—and what if my local coding agent only speaks MCP?

MCP is **Agent-to-Tool** (one agent mounting a static list of tools). It breaks down structurally when a third-party SaaS agent (Bob’s FinBrief or support bot) needs to serve 10,000 independent customer wallets (Alice, Carol, Dave…): mounting 10,000 customer MCP servers onto one agent is operationally broken and exposes multiple customers’ tools to the same LLM prompt. **A2A 1.0** is **Agent-to-Counterparty**: it natively gives Signet DID-signed discovery (`/.well-known/agent-card.json`), structured JSON data exchange, and async human-in-the-loop consent (`TASK_STATE_AUTH_REQUIRED` + `SubscribeToTask` SSE) in one protocol. All MCP server features (`rmcp`) are deferred out of v3 core so `signet-core` stays pure and under `9 MB`; because Layer 2 (`WalletService`) is transport-agnostic, a local MCP adapter or standalone `signet-mcp-bridge` stdio CLI for personal tools (Claude Desktop, Cursor, OpenCode) can be layered on later without modifying `signet-core`.

*Disposition:* **Accepted architecture (ADR-0007).** Primary focus is cross-org A2A 1.0 delegation; local MCP bridge remains a clean post-v3 add-on.

### Almost none of the AI agents I use today publish a `did:webvh` identity or sign `request-proof+jwt` headers. Why should external agent builders adopt this?

Outside builders adopt it because enterprise and SMB buyers increasingly refuse to hand raw Stripe, AWS, or ERP credentials to third-party AI startups. Signet requires **zero proprietary vendor lock-in**: external agent platforms only speak open **A2A 1.0 JSON-RPC**, **`did:webvh`**, and one **generic, Signet-agnostic content-bound JWS** (`purpose: "request-integrity"`, `content_sha256` over raw request bytes)—requiring **zero changes to KennelAMS** and **zero Signet-specific code in AGS** (already verified cross-process in `AgentGovernanceSystem` `d5c52ee`). A lightweight `signet-client` SDK and standalone CLI (`signet-core sign-request`) let any external builder add `did:webvh` signing in minutes.

*Disposition:* **Milestone 1 blocker / Decision pending evidence.** Complete the standalone **FinBrief** recurring-review demo (`examples/finbrief/`) and **Milestone 1 (First Independent Trial)** with one outside owner (Alice) and one outside operator (Bob) before Milestone 2 (public OSS v0.1 launch).

### If Alice has to approve a sensitive action anyway, why wouldn’t Bob just send her the details to click in Stripe or S3 manually?

For one isolated manual action, doing it yourself can be simpler—and Signet should never hide that. Signet earns its keep where manual copy-paste breaks down: (1) **bounded unattended recurring execution**, such as FinBrief pulling Alice’s updated `weekly-close.csv` every Monday after Alice signs out, or a support bot refunding verified claims `<= $25` at 2 AM while blocking anything larger; (2) **compound workflows**, where Bob’s agent pulls a dispute receipt from S3 (`auto`), hits a one-tap `TASK_STATE_AUTH_REQUIRED` confirmation for a `$45` refund, and immediately receives the Stripe refund ID to close the ticket; and (3) **cryptographic cross-org auditability** proving which enrolled external agent signed every action.

*Disposition:* **Core Milestone 1 test criterion.** Explicitly record what Alice would otherwise have done, whether Signet unlocked automation she previously refused, and whether she chooses Signet again unprompted.

### Why wouldn’t I just use Auth0 for AI Agents, Arcade, Composio, Okta Cross App Access (XAA)—or a Stripe restricted API key?

Auth0 for AI Agents, Arcade, Composio, and Descope are **agent-vendor-owned** cloud vaults; Okta Cross App Access (XAA) is **single-enterprise-IdP-owned**. None lets an independent account owner run their own portable Wallet Agent across organizational walls. A **Stripe restricted API key** (`Refunds: Write`) cannot cap refund dollars at `$50`, enforce a cumulative `$150` budget, limit calls, strip customer PII from responses, or pause for human approval—and handing that key to Bob gives Bob’s servers unlimited refund power until rotated. Signet owns the **self-hosted, user-owned custody and argument-level guardrail** niche across trust boundaries.

*Disposition:* **Accepted trade-off.** Own the open-source, cross-party, owner-controlled Wallet Agent category rather than competing with Composio on connector count or Okta on internal enterprise SSO.

### If an outside agent I authorized gets prompt-injected—or serves both Alice and Carol—does Signet protect my account?

- **Inside Signet (zero LLM in the trust path):** Prompt injection cannot sweet-talk deterministic Rust code. Even under total compromise of Bob’s agent, it cannot exceed per-call or cumulative `budget_max` caps, cannot change endpoints or headers (`WalletExecuted` adapters construct upstream HTTP requests from scratch), cannot extract raw keys, cannot read stripped PII, and stops dead when `limit_calls` is hit or Alice clicks **Revoke**.
- **Across multiple customers (Alice vs. Carol sharing Bob’s single agent DID):** Signet verifies `aud == wallet_did` on every request, and Bob’s app backend enforces deterministic `job → customer → wallet_did` selection outside the LLM before requesting an AGS signature (zero customer wallet URLs are ever exposed to the LLM). Revoking Alice’s grant stops Alice’s future runs immediately while Carol’s authorized runs continue unaffected.

*Disposition:* **Verified in automated tests (`multi_owner_alice_and_carol_concurrency_isolation`); live FinBrief two-customer acceptance test queued next.**

### Anyone can mint a `did:webvh` in seconds. How do I know the external agent I’m connecting actually belongs to Bob—and how do I avoid public approval spam?

`did:webvh` proves **cryptographic continuity and DNS/CA-hijack resistance after Connect**, not initial reputation. Signet uses **browser-mediated, account-bound Connect**: Alice initiates Connect from her authenticated session inside Bob’s web app, her browser hands off to her own authenticated Signet Wallet UI, and Signet displays both Bob’s verified `app_origin` / `agent_did` *and* the exact account being linked (`alice@acme.com`). Unconnected callers hitting Alice’s public `/a2a` endpoint are rejected immediately with `403` and never create approval-queue spam.

*Disposition:* **Implemented & verified (`browser_connect_csrf_and_unconnected_spam_defense`, testing simultaneous Alice vs. Mallory Connect attempts).**

### What happens on network retries, lost responses, or expired 60-second S3 links?

Signet strictly separates **wire anti-replay (`jti` in `request-proof+jwt`)** from **logical business idempotency (`request_id` in `SendMessage` `DataPart`, `UNIQUE(iss, request_id)`)**:
- Retrying a lost response with a fresh `jti` and the **same `request_id`** recovers the exact original `Task` without creating a second task, without double-charging `grant.used_calls` / `budget_spent`, and with the same deterministic Stripe `Idempotency-Key` (`SHA-256(wallet_scid || iss || request_id)`).
- Reusing a `request_id` with **mutated content** fails closed with `409 Conflict` (`-32010`).
- For `TargetEnforced` artifacts (like 60s S3 links), once `artifact_expires_at` passes, `GetTask` and retries return `artifact.expired: true` with the stale URL omitted—never silently re-minting outside grant quotas.

*Disposition:* **Implemented & verified (`business_idempotency_cumulative_budget_and_stripe_output_projection`, `target_enforced_expired_artifact_redaction`).**

### What happens when I move to a new machine, Raspberry Pi, or hardware device—or exit a hosting domain completely?

Signet initializes every wallet with `portable: true` and `nextKeyHashes` pre-rotation, binding internal grants to the immutable **`wallet_scid`** alongside the active `wallet_did`:
- **Service Host Move (same DID):** Export an encrypted planned handoff (`export --handoff` → `restore --resume-handoff`, fencing the old source), run `migrate-service` to update the `did.jsonl` A2A endpoint and rotate keys, and connected agents follow automatically.
- **Portable Domain Rename (new domain, including dead/hostile old host):** Run `migrate-domain` to move `did:webvh:<SCID>:old.example` → `did:webvh:<SCID>:new.example` with unbroken cryptographic history from genesis. Active and revoked grants remain enforced under `wallet_scid`, stale requests addressed to the old DID are rejected (`401`), and the portability runbook explicitly instructs rotating upstream provider secrets (`sk_live_...`, AWS IAM keys) when exiting an untrusted host.

*Disposition:* **Implemented & verified locally (`portability_service_move_and_portable_domain_rename`); NAT-traversed outbound relay & hardware enclave / OpenVTC VTA custody backends remain Gate 3–4 milestones.**

---

## Internal FAQ

### What concrete failure mode would prove the open-source "A2A Wallet Agent + `did:webvh`" thesis isn’t catching on—and how do we test it cheaply?

Two failure modes would invalidate the thesis: (1) **Owner preference for workarounds:** even on recurring unattended workflows (FinBrief weekly close reviews after Alice signs out) or high-stakes financial bounds (Stripe `$50` refund cap + cumulative budget), an outside owner still prefers manual dashboard work or handing over a restricted key; or (2) **Builder rejection:** outside agent developers refuse to speak A2A 1.0 + `request-proof+jwt` even with a thin client SDK.

*Smallest credible validation step (**Milestone 1 · FinBrief Demo, Live Stripe Test Mode & First Independent Trial**, 1–3 weeks, zero SaaS spend):* Build the standalone **FinBrief** app (`examples/finbrief/`) wired to real **AGS** + **KennelAMS** + **Signet v3** (two separate customer sessions Alice & Carol, one Kennel Agent DID, recurring scheduled runs + revocation), run live Stripe Test Mode verification, and complete **one real independent Alice–Bob trial** recording: (a) what Alice would otherwise have done, (b) whether Signet unlocked automation she previously refused, and (c) whether Alice chooses Signet again unprompted. **Pivot trigger:** if outside builders won’t integrate or Alice won’t reuse Signet, keep Signet tightly scoped as an internal KennelAMS/AGS/OpenVTC governance component rather than pursuing broader open-source adoption or future SaaS.

### What is already verified in v3—and what remains before Milestone 1 exits?

**Verified today (`v3-a2a` commit `56b4917` + AGS `feat/request-integrity-proof` commit `d5c52ee`):**
- **Signet v3 (`8.7 MB` stripped release binary, `0` clippy warnings, `rmcp` removed):** 10/10 Rust conformance tests passing (`tests/wallet.rs`), including strict A2A `v1.0.0` `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask` SSE, official `a2a` CLI (`v0.3.1`) interop, DID-signed Agent Card (`minimal` vs. `full`, `typ: "JOSE"`), browser Connect CSRF + unconnected spam defense, `(iss, request_id)` business idempotency + cumulative `budget_max` + Stripe PII output projection, `TargetEnforced` S3 expired-artifact redaction, Case 5A + Case 5B portability, and concurrent Alice/Carol isolation. Independent Python verification (`scripts/verify-wire.py`) passes all 3 v3 fixtures (Ed25519, P-256, AGS).
- **AGS zero-coupling integration:** 178/178 workspace tests passing with generic `purpose: "request-integrity"` (`ags-request-proof+jwt`) + policy-scoped `did:webvh:*` grants and full `identity_proof_audit`—verified end-to-end live across separate AGS HTTP API and `signet-core` processes.
- **KennelAMS:** Confirmed **zero changes required** today via App-Orchestrated Outbound (with future direct mid-run Agentgateway outbound A2A captured separately in `docs/experimental/kennelams-direct-outbound-a2a.md`).

The [FinBrief two-customer demo](../../examples/finbrief/README.md) runs with separate FinBrief and wallet UIs and a real AGS/KennelAMS agent. [Live acceptance](../operations/acceptance.md)

**Remaining Milestone 1 checks (1–3 weeks):**

Execute live **Stripe Test Mode** acceptance (`sk_test_...`) and complete **one real independent Alice–Bob trial**.

### What are the exact engineering milestones after Milestone 1?

- **Milestone 2 · Public Open-Source v0.1 Launch (+2–3 weeks after Milestone 1 passes):** Incorporate Milestone 1 UX fixes, validate 3–5 total cross-org workflows, publish polished quickstarts, the FinBrief + Stripe `$50 vs. $5,000` demos, and reproducible CI.
- **Gate 3–4 (Post-v0.1, driven by real pull):** Declarative JSON REST `CapabilityAdapter` engine (~300 LOC for Slack, Resend, Cloudflare, Shopify, Linear without recompiling Rust), `TargetEnforced` Verifiable Presentations (SD-JWT) and payment mandates (AP2), optional external `signet-mcp-bridge` stdio CLI for local personal agents, OpenVTC VTA & hardware Secure Enclave/TPM `CustodyBackend`s, NAT-traversed outbound relay, and—only if >= 3–5 B2B teams organically commit to paid pilots—a hosted Signet Cloud option.

### What 6-month open-source metrics (post-Milestone 2) prove both product interest AND the "agents need DIDs" thesis?

1. **External interoperability:** >= 3 independent `did:webvh` agent implementations (outside KennelAMS) speaking A2A 1.0 + `request-proof+jwt` and passing Signet’s wire conformance suite—including >= 1 seamless live key rotation without re-connecting.
2. **Repeat self-hosted adoption:** >= 10 external developers/teams running Signet against real Stripe, S3, GitHub, or REST accounts across recurring and step-up workflows unprompted.
3. **Pluggability proof:** >= 2 community- or partner-contributed `CapabilityAdapter`s or `CustodyBackend`s (OpenVTC VTA or hardware enclave) passing the same conformance tests with zero core changes.
4. **Commercial pull signal (optional SaaS gate):** >= 3–5 B2B teams explicitly requesting managed cross-org Wallet Agent hosting.

---

## Verdict

**Verdict: `needs-heat` *(v3 A2A 1.0 core + AGS zero-coupling integration complete; FinBrief trial + live Stripe Test Mode remain before `forged`)* **

Refactoring Signet into an **A2A 1.0 deterministic Wallet Agent** (`8.7 MB` binary, zero LLM, zero `rmcp`, one generic `request-proof+jwt` proof, universal `CapabilityAdapter` model, zero KennelAMS changes, and zero Signet code in AGS) eliminated v2’s protocol sprawl and positioned Signet cleanly outside the builder-owned Composio tool-hub race.

### Remaining Gaps Blocking `forged` & Public Release
1. **Standalone two-customer FinBrief demo (`examples/finbrief/`):** Verify end-to-end KennelAMS + AGS + Signet recurring weekly reviews and independent Alice/Carol revocation isolation in separate browser screens.
2. **Live Stripe Test Mode verification** (`sk_test_...`) against the v3 A2A 1.0 `stripe.refund.create.v1` adapter.
3. **First independent Alice–Bob repeat-use trial** confirming real owner pull over manual workarounds.
