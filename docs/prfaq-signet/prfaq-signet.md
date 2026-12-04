---
title: "PRFAQ for Signet"
concept_type: "Open-source portable agent wallet and did:webvh delegated-use protocol (hosted SaaS explicitly long-term)"
status: complete
stage: 5
created: "2026-12-02"
updated: "2026-12-02"
inputs:
  - "README.md"
  - "AGENTS.md"
  - "delegated-use.md"
  - "docs/contracts/mvp-v1.md"
  - "docs/operations/acceptance.md"
  - "docs/first-principles-evaluation.md"
  - "User Ignition & revision selections (2026-12-02): beachhead = cross-party delegators (Alice -> external did:webvh agents) & OSS/platform builders; launch model = open-source project & protocol first (hosted Signet Cloud SaaS deferred to long-term); flagship Mode A showcase = Stripe bounded refunds (`stripe.refund.create.v1`) paired with S3 Mode B"
  - "Codex Agent peer reviews (2026-12-02): compound Alice+Bob workflow answering 'why not copy-paste?'; sharpen DID continuity vs initial trust; precise next-call revocation wording; exact evidence boundaries (shared-dev KennelAMS S3, offline GitHub, no OpenVTC agent run yet); separate Milestone 1 (First Independent Trial, 2-4w) from Milestone 2 (Public OSS v0.1 Launch, +2-3w)"
  - "Public 2026 market research: Auth0 for AI Agents (GA Nov 2025, MCP May 2026), Arcade.dev, Okta Cross App Access / MCP EMA (Nov 2025), MCP 2026-07-28 spec"
---

<!--
Stage 1 · Ignition checkpoint (2026-12-02 — revised to Open-Source First + Stripe Bounded Refunds Flagship)
- Concept type: Open-source portable credential wallet (single-binary Rust + SQLite + local custody, Apache-2.0) and open `did:webvh` delegated-use contract. Hosted Signet Cloud SaaS is explicitly deferred to a long-term future phase after OSS adoption and external agent interop are proven.
- Flagship Mode A showcase (upgraded from GitHub issue comment to Stripe bounded refunds):
  - Why GitHub was weak: GitHub already offers repo-scoped fine-grained PATs, low visceral stakes, and easy copy-paste.
  - Why Stripe bounded refunds (`stripe.refund.create.v1`) is 10/10: Stripe restricted API keys (`Refunds: Write`) cannot enforce dollar ceilings (`<= $50`), daily call caps (`max 3/day`), or step-up confirmation above a threshold; prompt injection has instant financial blast radius; Stripe Test Mode enables safe live verification with native `Idempotency-Key` support; pairs naturally with Mode B S3 dispute/receipt reads.
- Dual strategic thesis: Ship a lightweight, portable, hardware-ready open-source delegation wallet AND establish a high-stakes, real-world use case for autonomous agents carrying `did:webvh` identities.
-->

# Signet Launches an Open-Source, User-Owned Credential Wallet for Delegating Narrow, Revocable Access to External AI Agents

## Let an outside AI agent refund up to $50 on Stripe—never $5,000—without ever handing it your Stripe API key

*Hypothetical launch announcement*

Today, Signet launches as an **open-source portable credential wallet and `did:webvh` delegation protocol**, letting an account owner (**Alice**) allow an AI agent operated by someone else (**Bob**) to complete high-stakes, bounded work across her accounts—without ever giving Bob’s infrastructure a reusable API key, password, or broad OAuth token. For example, Alice can let Bob’s external customer-support agent autonomously pull a customer’s receipt from S3 (`auto`, Mode B) and issue Stripe refunds capped at **$50 per charge**, **at most 3 refunds per day**, with **one-tap approval** for anything over $25 (`step_up`, Mode A)—while her AWS keys and Stripe API key never leave her own wallet. Running as a single Apache-2.0 Rust binary with local encrypted custody and SQLite, Signet supports `did:webvh`-enabled agents (including KennelAMS-governed agents and builders using Signet’s standalone signer), binds Stripe’s native `Idempotency-Key` to prevent duplicate payouts on retry, and lets Alice stop the wallet from authorizing the next call—including any refund still waiting for approval—with one click.

When an outside AI agent—run by a support agency, vendor, contractor, or partner—needs to act on your accounts today, native API permissions fail catastrophically. A Stripe restricted key with `Refunds: Write` cannot cap refund amounts at $50, limit calls to 3 per day, or pause for human approval on larger payouts; one prompt injection or compromised vendor server can refund your entire balance. The alternative—refusing to connect the agent and manually pulling receipts and issuing every refund by hand—breaks automated customer support completely. Today’s agent-authentication platforms—including Auth0 for AI Agents, Arcade, Composio, and Okta Cross App Access (XAA)—are built for software vendors and corporate IT departments sharing one identity provider. None gives an independent account owner a user-owned, self-hostable way to enforce dollar-, argument-, and call-level boundaries across organizational walls.

Signet also makes concrete **what an agent DID (`did:webvh`) actually buys Alice**. A DID alone does not prove that Bob operates an agent or that his runtime is behaving safely. Rather, once Alice confirms through a trusted channel that an enrolled agent belongs to Bob, her wallet uses its pinned `did:webvh` history to cryptographically verify that the exact enrolled agent signed every subsequent request (`Ed25519` or hardware-friendly `P-256`)—even across key rotations—without sharing an identity provider or trusting DNS after pairing. Signet then enforces the exact amount ceiling, currency, target, call limit, and expiration Alice set. For services requiring an authenticated API call like Stripe (or GitHub), Signet executes the single approved request from inside Alice’s wallet boundary so Bob’s servers never see her API key. For storage like S3, Signet mints a short-lived, single-object URL that expires in seconds. Revoking a grant stops the wallet from authorizing any further call (already-settled refunds remain settled on Stripe, and already-issued S3 URLs expire at their short TTL). Whenever Alice moves machines—from a laptop to a Linux server, a Raspberry Pi, or a future hardware wallet—an encrypted handoff bundle transfers her wallet, active grants, revocations, and audit receipts while fencing off the old host.

> *[Illustrative maintainer quote]* "A Stripe restricted key still lets a prompt-injected agent refund $500,000. Once you confirm an outside agent belongs to a partner you’re working with, a portable DID lets your Signet wallet verify every request it signs, enforce a hard $50 cap inside your own boundary, and stop future calls with one click—all from one open-source binary."

### How it works

1. **Run one binary in two minutes.** Download the Signet binary (or OCI container) and initialize your local encrypted wallet. Connect accounts such as Stripe (starting safely in free Stripe Test Mode) and S3-compatible storage; secrets stay encrypted inside your local vault.
2. **Confirm and pair Bob’s `did:webvh` agent once.** Verify through your normal trusted channel that the `did:webvh` identifier belongs to Bob’s agent, then complete a one-time pairing challenge in Signet. Signet pins the agent’s verifiable history—supporting key rotation and rejecting history rollbacks—without granting any access yet.
3. **Create exact, revocable grants.** Set narrow rules in the local owner UI—for example: *"Allow Bob’s Support Agent to read dispute receipts under `s3://disputes/case-42/receipt.pdf` automatically (`auto`), and issue Stripe refunds up to $50 USD (max 3/day, `auto` up to $25 and `step_up` approval above $25) for the next 24 hours."*
4. **Enforce on every call.** When Bob’s agent invokes tools over MCP, Signet verifies its signed `Signet-Intent` header against the enrolled `did:webvh`, checks replay nonces, exact arguments, dollar ceilings, and remaining calls, and blocks any out-of-policy attempt (such as a prompt-injected $5,000 refund) before touching `api.stripe.com`. Approved calls execute with an idempotency key and return the receipt so Bob’s agent continues its loop. Click **Revoke** and the wallet refuses the next call—including any refund still waiting for approval.
5. **Move hosts cleanly.** Export an encrypted handoff bundle from macOS to Linux (or to a new server/edge device). The old host is fenced off automatically while your grants, revocations, and receipts move with you.

> *[Illustrative adopter quote]* "We wanted an outside support agent to handle small customer refunds automatically without handing their servers a live Stripe key that could drain our account. We confirmed their agent’s `did:webvh`, ran Signet in one container, capped refunds at $50 with one-tap approval above $25, and watched Signet block a simulated $5,000 prompt-injection attempt cold."

### Getting started

Signet is free and open-source under the Apache-2.0 license. Download the native macOS/Linux binary or arm64/amd64 OCI image, test the Stripe Test Mode refund demo alongside S3 presigning, run the published Ed25519 and P-256 interoperability vectors (verified independently in Rust and Python), or wrap an existing external MCP agent using the standalone signer CLI and wire profile. Contributions for new provider adapters (Cloudflare DNS/WAF, Resend scoped email, Shopify, Slack, Linear), hardware secure-enclave custody backends, and OpenVTC VTA integration are welcome. *(Hosted convenience offerings are intentionally out of scope for v0.1 until the open-source core, wire contract, and external agent ecosystem are proven.)*

<!--
Stage 2 · Press release checkpoint (2026-12-02 — upgraded flagship Mode A showcase to Stripe bounded refunds)
- Decision accepted: Anchor flagship Mode A showcase and Milestone 1 live Mode A validation on Stripe bounded refunds (`stripe.refund.create.v1`) paired with Mode B S3 reads.
- Rationale for moving beyond GitHub as headline showcase: GitHub fine-grained PATs already scope to one repo, comments have low visceral stakes, and single comments are trivial to copy-paste. Stripe restricted keys CANNOT cap dollar amounts, daily counts, or approval thresholds—making Mode A's value viscerally obvious across industries while remaining safely testable live via free Stripe Test Mode with native `Idempotency-Key`.
- Existing offline-tested GitHub Mode A adapter remains in the repo as a secondary developer example.
-->

## Customer FAQ

### Almost none of the AI agents I use today publish a `did:webvh` identity or sign `Signet-Intent` headers. Why should I try Signet now—and why would outside agent builders bother adding `did:webvh`?

Signet targets environments where `did:webvh` agents can be exercised immediately—including KennelAMS-governed agents (already verified on shared dev for Mode B S3 GET) and builders using Signet’s standalone signer CLI—paired with a lightweight open-source MCP signing wrapper so any third-party builder can add `did:webvh` + `Signet-Intent` in minutes without reading DID specifications. Outside builders adopt it not because users ask for DIDs in the abstract, but because no sane business will hand an outside support or ops agent a raw Stripe key—making Signet a clean, standards-based way for an external agent to earn bounded authority.

*Disposition:* **Milestone 1 blocker / Decision pending evidence.** Ship the 10-minute drop-in MCP signing wrapper and run **Milestone 1 (First Independent Trial)** with one outside owner (Alice) and one outside operator (Bob) before scaling to Milestone 2 (public v0.1 launch).

### If Alice has to approve a sensitive refund anyway, why wouldn’t Bob just send her the details to click in the Stripe dashboard?

For one isolated manual action, doing it yourself can be simpler—and Signet should never hide that. Signet earns its keep where manual copy-paste breaks down: (1) **bounded unattended execution (`auto`)**, such as letting Bob’s support agent automatically refund verified small claims (`<= $25`, max 3/day) at 2 AM while blocking anything larger; (2) **compound workflows**, where Bob’s agent autonomously pulls the dispute receipt from S3 (`auto`), validates the charge, hits a one-tap `step_up` confirmation for a $45 refund, and immediately receives the Stripe refund ID to close the customer ticket without Alice logging into S3, Stripe, and the helpdesk; and (3) **cryptographic cross-org auditability** proving exactly which enrolled external agent initiated every payout.

*Disposition:* **Core Milestone 1 test criterion.** Milestone 1 must test a workflow where manual dashboard work is genuinely painful—and explicitly record what Alice would otherwise have done, whether Signet saved real work or unlocked automation she previously refused, and whether she chooses Signet again unprompted.

### Why wouldn’t I just use Auth0 for AI Agents, Arcade, Composio, Okta Cross App Access (XAA)—or a Stripe restricted API key?

Auth0 for AI Agents (Token Vault), Arcade, Composio, and Descope are **agent-vendor-owned** cloud vaults; Okta Cross App Access (XAA) / MCP Enterprise-Managed Authorization is **single-enterprise-IdP-owned**. None lets an independent owner delegate bounded access to an *outside* agent across organizational walls while keeping custody on their own machine. A **Stripe restricted API key** can restrict endpoints to `Refunds: Write`, **but cannot enforce a $50 ceiling, USD-only constraint, 3-call/day quota, or one-tap step-up approval**, and handing that key to Bob still gives Bob’s infrastructure unlimited refund power until revoked. Inside a single enterprise already standardized on Okta + Arcade, those platforms remain simpler; Signet wins on **self-hosted, user-owned custody and argument-level guardrails across trust boundaries**.

*Disposition:* **Accepted trade-off.** Own the open-source, cross-party, user-custody niche rather than competing with Okta/Auth0 on internal enterprise SSO.

### If an outside agent I authorized gets prompt-injected, does Signet actually stop it from draining my account?

No cryptographic signature stops prompt injection inside an `auto` grant’s exact limits: if you grant `auto` approval for up to 3 refunds of <= $25 and Bob’s agent is hijacked, it could still issue 3 malicious $25 refunds (a hard $75 ceiling). Signet delivers **mathematical blast-radius containment and non-spoofable step-up approval**. Even under total compromise of Bob’s agent, it cannot issue a $5,000 refund, cannot touch payouts or customer data, cannot extract your Stripe API key, and stops dead at call #3. Above your `step_up` threshold, Signet displays the exact parsed charge ID, dollar amount, and reason on your own wallet UI (and eventually a physical tap on a hardware/phone BYOW device) before calling `api.stripe.com`.

*Disposition:* **Accepted trade-off** (bounded blast radius for `auto` grants) + **Milestone 1 blocker** (replace raw JSON and Unix timestamps in `templates/owner.html` with clearly formatted fields so subtle injected payloads cannot hide).

### Anyone can mint a `did:webvh` in seconds. How do I know the external agent I’m pairing actually belongs to Bob or Acme—and hasn’t been hijacked since I paired it?

`did:webvh` proves **cryptographic continuity and DNS/CA-hijack resistance after pairing**, not initial reputation or safe runtime behavior. Alice first confirms through a trusted channel that the `did:webvh` belongs to Bob’s agent; Signet then verifies the agent’s domain-anchored `did:webvh` history, requires a live pairing challenge, and pins the agent’s monotonic log version so rollbacks or forks are rejected. To protect against leaked update keys, Signet must generate and check `preRotation` (`nextKeyHashes`) and surface both verified domain and `preRotation` status on the pairing screen (with third-party VC attestation trust lists as a follow-up for domainless personal agents).

*Disposition:* **Milestone 1 blocker** (generate and verify `preRotation` + clear domain/identity attribution at pairing); **Follow-up** (VC attestation trust lists for domainless agents).

### What providers work today—and how do contributors add adapters like Resend email, Cloudflare DNS, Shopify, or Slack safely?

In the current codebase, **Mode B S3 GET is verified live** (standalone P-256 + MinIO, and **shared-dev** KennelAMS + AGS + Agentgateway + MinIO with post-revocation denial), **Mode A GitHub issue comment request construction is verified offline**, and **headless Mode A Stripe bounded refunds (`stripe.refund.create.v1`) is implemented behind the separated `CustodyBackend` / `ProviderAdapter` seams and verified locally against a mock Stripe server** (enforcing pre-flight `GET /v1/charges/{id}` currency verification, cumulative per-charge $50 ceilings, UTC daily limits, `step_up_above_cents`, and lost-response idempotent recovery). **Live Stripe Test Mode verification (`scripts/accept-stripe.py`) and independent Alice–Bob repeat use remain open** as the exit gate for Milestone 1 before expanding to Resend domain-scoped email, Cloudflare DNS/WAF, Shopify, Slack, Linear, and secret-blind WASM community adapters.

*Disposition:* **Milestone 1 exit check** (run live Stripe Test Mode `scripts/accept-stripe.py` + complete first independent Alice–Bob trial); **Follow-up** (additional cross-industry adapters and WASM community sandbox after Milestone 1 repeat-use signal).

### If I turn on "Ask me on each call" (or above $25), what happens if I don’t click approve within 60 seconds or I’m away from my terminal?

Signet separates **intent freshness** (<= 60s JWS `exp` checked on arrival) from the **human approval window** (`approval_ttl`, default 5 minutes up to 24 hours, bounded by grant expiry), broadcasts real-time SSE (`/api/v1/events`) and optional outbound webhook alerts, and returns `202 Accepted` `{ "status": "pending", "attempt_id" }` after a short wait (`step_up_wait_ms`, default 25s) so upstream HTTP/MCP gateways do not time out. If Alice approves after the 5-minute DID cache has gone stale, Signet refreshes the agent’s `did:webvh` projection before completing dispatch, and deterministic `(iss, jti)` attempt IDs plus optional `idempotency_key` deduplication let agents recover lost responses without double-refunding.

*Disposition:* **Implemented locally (`tests/wallet.rs`); validate UX ergonomics in Milestone 1 trial.**

### How hard is it to self-host Signet if external third-party agents need to reach my wallet—and what happens when I move to a new machine or hardware device?

For local or LAN agents (or behind an existing reverse proxy / Cloudflare Tunnel / Tailscale Funnel), running Signet is a single binary or Docker container (`signet-core serve`). Moving between hosts uses an encrypted planned handoff (`export --handoff` → `restore --resume-handoff`)—already verified from native macOS to an arm64 Linux container—while disaster-recovery backups safely revoke imported active grants. Two honest limits today: (1) cross-domain `did:webvh` rotation (moving to a new public hostname without breaking enrolled agents) and (2) an untrusted outbound relay for NAT-traversed phones/Raspberry Pis/hardware BYOW devices are Gate 3–4 milestones.

*Disposition:* **Accepted trade-off** for v0.1 (reverse proxy / tunnel for public reachability, same-hostname handoff); **Follow-up** (Gate 3–4 outbound relay + cross-domain `did:webvh` rotation + audit pruning beyond the 32 MiB bundle cap).

### Can I run Signet on a Raspberry Pi, phone, or hardware secure element—or plug in OpenVTC VTA?

That is a core design invariant (`AGENTS.md`): `signet-core` verifies hardware-native **`ES256` (P-256)** alongside `Ed25519`, runs headless on SQLite without external daemons, separates pure-crypto `CustodyBackend` from `ProviderAdapter` HTTP execution ([ADR-0005](../decisions/0005-api-driven-headless-architecture.md)), and uses a pure-Rust SigV4 presigner (~9.9 MB stripped macOS arm64 release binary; previously 33.6 MB on Linux arm64 when `aws-sdk-s3` and `askama` were linked). Apple Secure Enclave, TPM 2.0, YubiKey/HSM, and OpenVTC VTA (Gate 3; no VTA/agent run recorded yet) plug into `CustodyBackend` without changing the wire contract.

*Disposition:* **Follow-up (Gate 3)** for hardware enclave & OpenVTC VTA adapters.

<!--
Stage 3 · Customer FAQ checkpoint (2026-12-02 — updated for Stripe bounded refunds flagship)
- Re-anchored Customer FAQ around Stripe bounded refunds (`stripe.refund.create.v1`) paired with S3 Mode B, clearly stating Stripe is the Milestone 1 build target (not yet implemented in MVP) while keeping exact MVP evidence boundaries.
- Retained all 9 sharp customer objections including "why wouldn't Bob just send Alice details to click in Stripe?" and native Stripe restricted API key comparison.
-->

## Internal FAQ

### What concrete failure mode would prove that the open-source "agents need DIDs for delegated access" thesis isn’t catching on—and how do we test it cheaply?

Two failure modes would invalidate the thesis: (1) **Owner preference for workarounds:** even on a high-stakes compound workflow (bounded S3 dispute read + Stripe refund capped at $50 with step-up over $25), an outside owner still prefers manual dashboard handling or handing over a restricted API key rather than running Signet; or (2) **Builder rejection:** an outside developer refuses to emit `did:webvh` + `Signet-Intent` even with a 10-minute MCP signing wrapper.

*Smallest credible validation step (**Milestone 1 · First Independent Trial**, 2–4 weeks, zero SaaS spend):* Do **not** build a large multi-provider catalog or hosted SaaS yet. Harden the binary, implement **live Mode A Stripe bounded refunds (`stripe.refund.create.v1`, tested live in Stripe Test Mode)** alongside Mode B S3, add >60s step-up + alerts + 10-minute MCP signing wrapper, and run **one real independent trial**: one outside owner (**Alice**) + one external agent operator (**Bob**) completing a compound S3 + Stripe refund (or bounded real-world ops) workflow. Capture three explicit answers: (a) what Alice would have done without Signet, (b) whether Signet saved real work or unlocked automation she previously refused, and (c) whether Alice chooses Signet again unprompted. **Pivot trigger:** if Bob won’t integrate the wrapper or Alice won’t reuse Signet, keep Signet tightly scoped as an internal KennelAMS/OpenVTC governance component rather than pursuing broader open-source adoption or future SaaS.

### Outside of KennelAMS, how do we spark genuine open-source interest and get the first independent external agents speaking `did:webvh` + Signet?

Developer and cross-industry interest comes from **unforgettable blast-radius demos and frictionless tooling**, not DID evangelism:
1. **Lead with the $50 vs. $5,000 Stripe refund demo:** Show an external `did:webvh` MCP agent pulling a dispute receipt from S3 (`auto`), succeeding on an `$18.50` Stripe Test Mode refund (`auto`), pausing for Alice’s one-tap approval on a `$42.00` refund (`step_up`), and getting blocked cold when prompt-injected to refund `$5,000.00`—all while rotating keys seamlessly via `did:webvh` and passing Stripe’s `Idempotency-Key`.
2. **Ship a 10-minute MCP signing wrapper (Rust/TS/Python):** One command creates a `did:webvh` (with `preRotation`), answers Signet’s enrollment challenge, and attaches `Signet-Intent` headers to any existing MCP agent.
3. **Ground credibility in exact verified evidence:** In shared dev, Signet already verified live KennelAMS + Cognition + Agentgateway 1.4.0 + AGS managed signing for Mode B S3 GET and post-revocation denial (`docs/operations/acceptance.md`). Adding live Stripe Test Mode Mode A and an independent outside trial closes the remaining proof gap (OpenVTC VTA custody integration remains Gate 3; no OpenVTC agent run exists yet).

*Validation step:* Time an outside developer (unfamiliar with Signet or DIDs) wrapping an existing MCP agent and completing an authorized Stripe Test Mode refund call. Target: under 20–30 minutes.

### What security and financial-invariant hardening is in place before Milestone 1—and what remains to verify live?

All high/medium code-review and spec/standards items are now implemented and covered by Rust regression tests (`tests/wallet.rs`):
- **Pre-dispatch Stripe currency & cumulative charge cap:** Pre-flights `GET /v1/charges/{charge}` to verify the charge’s actual currency and cumulative `amount_refunded` before mutating `/v1/refunds`, alongside SQLite cumulative per-charge caps and optional UTC `daily_limit` replenishment.
- **Lost-response idempotency:** Deterministic `(iss, jti)` `attempt_id` (`signet-core attempt-id`) plus optional caller `idempotency_key` deduplicated per `(grant_id, idempotency_key)` prevent double refunds on retry.
- **Delayed step-up freshness:** `approve_attempt` refreshes stale `did:webvh` projections (>5 min) before transitioning `pending -> ready`, and signed `resume_attempt` can complete any `ready` attempt.
- **Account handle isolation, re-enrollment continuity & S3 URL scrubbing:** Disconnecting an account handle atomically revokes its grants; re-enrolling a DID enforces monotonic log continuity; synchronous S3 capability delivery never persists bearer URLs in SQLite; and `runtime::open_with_config` enforces instance locking and `handed-off` fencing for embedded callers as well as the CLI.
- **Surface hardening:** Removed global `dispatch` mutex across network I/O, bounded `/mcp` sessions + rate/concurrency limits, singleflight `did.jsonl` refresh with backoff, loopback Bearer + `Host` Owner Control API (`/api/v1`), `.no_proxy()` + guarded DNS on `EgressClient`, `Zeroizing<String>` secrets, and `0700`/`0600` permissions.

*Remaining Milestone 1 live checks (1–2 weeks):* Run `scripts/accept-stripe.py` against live **Stripe Test Mode**, then run **one real independent Alice–Bob trial** measuring what Alice would otherwise have done and whether she reuses Signet unprompted.

### What are the exact engineering milestones and estimates—separating the first trial from the public open-source launch?

With the headless API-driven core, `stripe.refund.create.v1`, security/spec fixes, pure-Rust SigV4, and `scripts/mcp-signing-proxy.py` implemented locally:

- **Milestone 1 · Live Stripe Test Mode & First Independent Trial (1–2 weeks remaining):**
  1. Execute `scripts/accept-stripe.py` against live Stripe Test Mode (`sk_test_...`) and record observed evidence.
  2. Run **one real independent trial**: one outside owner (**Alice**) + one external operator (**Bob**) completing a compound S3 + Stripe bounded refund workflow, and verify Alice chooses Signet again unprompted.

- **Milestone 2 · Public Open-Source v0.1 Launch (+2–3 engineering weeks after Milestone 1 passes):**
  1. Fix UX and onboarding friction surfaced during Milestone 1.
  2. Validate 3–5 total cross-org workflows (KennelAMS + outside builders/owners) and publish polished docs, the $50 vs. $5,000 Stripe+S3 demo video, and reproducible CI.
  *Explicitly deferred to Gate 3–4 (post-v0.1):* Broader cross-industry adapter catalog (Resend scoped email, Cloudflare DNS/WAF, Shopify, Slack, Linear/OAuth2), OpenVTC VTA custody plugin, WASM community adapter sandbox, hardware Secure Enclave/TPM + outbound NAT relay, cross-domain `did:webvh` wallet rotation, and any hosted Signet Cloud SaaS.

### How do we keep Signet credibly host-neutral and welcoming to open-source contributors while still integrating tightly with KennelAMS and OpenVTC?

Enforce `AGENTS.md`’s north star rigorously:
- **Zero vendor prefixes in the wire spec:** Remove `ags-` from canonical JWS headers; every wire conformance test must run cleanly with the standalone open-source signer and Python verifier (`scripts/verify-wire.py`), with zero KennelAMS dependency.
- **Clean trait seams:** `PolicyStore`, `CustodyBackend`, and `ExecutionMode` stay cleanly separated so contributors can add a new provider adapter (Stripe, Resend, Cloudflare, Shopify), a TPM/Secure Enclave custodian, or OpenVTC VTA without touching core verification logic.
- **Separate public docs and reproducible CI:** Keep all quickstarts, Stripe Test Mode fixtures, and acceptance scripts runnable locally with zero private infrastructure.

### What is the sustainable long-term path—and when would we actually justify building Signet Cloud SaaS?

Open-source momentum first protects us from building expensive hosted infrastructure (multi-tenant KMS, SOC 2, Google CASA OAuth audits) before proving real demand. **Clear graduation gate for considering Signet Cloud later:**
- Only consider hosted SaaS if post-v0.1 OSS usage demonstrates **recurring B2B cross-org demand**—specifically, teams repeatedly asking for hosted 24/7 `did:webvh` endpoints, pre-verified OAuth apps, multi-approver step-up quorums, and compliance audit retention—and at least 3–5 teams are willing to commit to paid pilots ($50–$500/mo range). Until then, stay lean, single-binary, and open-source.

### What exact 6-month open-source metrics (after Milestone 2 launch) prove both product interest AND the "agents need DIDs" technical thesis?

Track real usage and interoperability—not vanity star counts:
1. **External interoperability (proves the DID thesis):** >= 3 independent open-source or partner agent implementations (outside KennelAMS) publishing `did:webvh` with `preRotation` and passing Signet’s wire conformance suite—including >= 1 seamless live key rotation without re-enrollment.
2. **Real-world self-hosted repeat adoption:** >= 10 external developers/teams running Signet against real Stripe, S3, GitHub, or other SaaS accounts across multiple workflows (repeat use without prompting), exercising both `auto` bounded grants and `step_up` approvals/revocations.
3. **Ecosystem pull & pluggability proof:** >= 2 community- or partner-contributed provider adapters (e.g., Resend email, Cloudflare DNS, Shopify) or custody backends (OpenVTC VTA or hardware enclave) passing the same conformance tests without core contract changes.
4. **Future commercial signal (optional trigger):** >= 3 B2B teams explicitly requesting managed/hosted team governance for cross-org external agents.

<!--
Stage 4 · Internal FAQ checkpoint (2026-12-02 — updated for Stripe bounded refunds flagship)
- Anchored Milestone 1 live Mode A proof and public demo on `stripe.refund.create.v1` (live Stripe Test Mode, native `Idempotency-Key`, dollar ceiling + count cap + step-up threshold).
- Preserved exact evidence boundaries and clean Milestone 1 (2-4w) vs Milestone 2 (+2-3w) separation.
-->

## Verdict

**Verdict: `needs-heat` *(one 2–4 week Milestone 1 sprint away from `forged`)* **

Anchoring Signet’s open-source launch on **Stripe bounded refunds (`stripe.refund.create.v1`) paired with S3 Mode B** dramatically elevates the value proposition over GitHub issue comments. Native Stripe restricted keys cannot enforce dollar ceilings, call caps, or approval thresholds—making the need for a user-owned, `did:webvh`-verified delegation wallet immediately obvious across finance, e-commerce, customer support, and developer audiences alike.

### Strengths
- **Verified working core (exact boundaries):** ~1,400 lines of clean Rust already prove Ed25519 + P-256 `did:webvh` verification, independent Python interoperability, standalone P-256 + MinIO Mode B, macOS-to-arm64 Linux encrypted handoff, offline GitHub Mode A request validation, and live **shared-dev** KennelAMS + AGS + Agentgateway + MinIO S3 GET and post-revocation denial (`docs/operations/acceptance.md`).
- **High-stakes Mode A wedge:** Moving the flagship showcase to Stripe bounded refunds eliminates the *"just use a fine-grained PAT / just copy-paste"* dismissal, showcases native `Idempotency-Key` safety, and tests safely live in free Stripe Test Mode with zero OAuth app review overhead.
- **Clear open-source white space (2026):** Auth0 for AI Agents, Arcade, Composio, and Okta Cross App Access (EMA) are all cloud-vendor or corporate-IdP platforms. Nobody owns the lightweight, single-binary, hardware-ready, user-owned delegation wallet for cross-org external agents.
- **Concrete, honest DID thesis:** `did:webvh` has an exact, defensible job—once Alice confirms through a trusted channel that an agent belongs to Bob, her wallet verifies every subsequent signed request across key rotations without sharing a corporate IdP or trusting DNS after pairing.

### Remaining Gaps Blocking Milestone 1 Completion & Public Launch
1. **Live Stripe Test Mode verification:** The headless wallet, `stripe.refund.create.v1` (with pre-flight currency check, cumulative per-charge cap, daily quota, and lost-response idempotent recovery), hybrid step-up, and `scripts/mcp-signing-proxy.py` are verified locally against a mock Stripe server (`tests/wallet.rs`); running `scripts/accept-stripe.py` against live Stripe Test Mode (`sk_test_...`) remains open.
2. **The "why not manual / copy-paste?" adoption test:** No outside owner (Alice) and outside agent operator (Bob) have yet completed a real compound workflow and chosen Signet again unprompted.

### Two-Milestone Path to `forged` & Public Release
- **Milestone 1 · Live Stripe Test Mode & First Independent Trial (1–2 weeks remaining):** Run `scripts/accept-stripe.py` against live Stripe Test Mode, then run **one real Alice+Bob compound trial** using the hardened headless wallet and 10-minute MCP signing wrapper—recording what Alice would otherwise have done and whether she chooses Signet again unprompted.
- **Milestone 2 · Public Open-Source v0.1 Launch (+2–3 weeks after Milestone 1 passes):** Fix Milestone 1 onboarding friction, expand to 3–5 total cross-org workflows, publish polished docs and the $50 vs. $5,000 Stripe+S3 demo, and release v0.1 publicly—keeping broader adapters (Resend, Cloudflare, Shopify, Slack, Linear), OpenVTC VTA, WASM sandboxing, hardware BYOW, and any future Signet Cloud SaaS gated on real post-launch pull.

<!--
Stage 5 · Verdict & handoff checkpoint (2026-12-02 — updated for Stripe bounded refunds flagship)
- Verified full alignment between `docs/prfaq-signet/prfaq-signet.md` and `docs/prfaq-signet/prfaq-signet-distillate.md` on:
  1. Flagship Mode A showcase: Stripe bounded refunds (`stripe.refund.create.v1`) paired with Mode B S3 reads
  2. Exact MVP evidence boundaries (Stripe explicitly marked as Milestone 1 target; GitHub offline-tested; KennelAMS shared-dev S3 live; no OpenVTC agent run yet)
  3. Separated Milestone 1 (First Independent Trial, 2-4w) and Milestone 2 (Public OSS v0.1 Launch, +2-3w)
  4. Precise DID continuity and next-call revocation claims.
-->
