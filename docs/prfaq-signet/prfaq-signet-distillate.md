---
title: "PRD Distillate for Signet"
type: llm-distillate
source: "prfaq-signet.md"
created: "2026-12-02"
---

# Signet · PRD Distillate

## Verdict and Readiness

- **Readiness verdict:** `needs-heat` *(headless core + Stripe mock flow implemented; live Stripe Test Mode + first Alice–Bob trial remain before `forged`)*.
- **Headline hook:** *"Let an outside AI agent refund up to $50 on Stripe—never $5,000—without ever handing it your Stripe API key."*
- **Most important unresolved decision:** Whether **one outside owner (Alice)** and **one external agent operator (Bob)** will complete a real compound workflow where manual execution breaks down (e.g., autonomous bounded S3 receipt read + bounded/step-up Stripe refund)—and whether Alice chooses Signet again unprompted over her existing workflow.

## Target Concept, Niche, and Positioning

- **Concept type (confirmed):** Apache-2.0 open-source single-binary portable credential wallet (`signet-core`, Rust + SQLite + local encrypted custody) and open `did:webvh` delegated-use contract. **Hosted Signet Cloud SaaS is explicitly deferred to long-term**, gated strictly on organic B2B team pull after open-source adoption is proven.
- **Flagship Mode A showcase (updated from GitHub to Stripe):** **Alice owns the Stripe and S3 accounts; Bob operates an external support/dispute agent.** Alice grants Bob’s confirmed `did:webvh` agent bounded autonomous S3 receipt reads (`auto`, Mode B) and Stripe refunds (`stripe.refund.create.v1`, Mode A) capped at **$50 USD**, **max 3/day**, with **`auto` up to $25** and **one-tap `step_up` above $25**, plus Stripe’s native `Idempotency-Key` bound to Signet’s attempt ID.
  - *Why Stripe beats GitHub as flagship:* Stripe restricted keys (`Refunds: Write`) cannot enforce dollar limits, daily caps, or approval thresholds; prompt-injection financial risk is viscerally obvious across industries (finance, e-commerce, support, SaaS); and free **Stripe Test Mode** enables safe live verification with zero OAuth app review overhead.
- **Cross-industry expansion wedge (post-Milestone 1):** Finance/billing (Stripe, QuickBooks), scoped outbound email (Resend/Postmark domain allowlists), cloud/SecOps (Cloudflare DNS/WAF), e-commerce (Shopify bounded discounts/returns), regulated data rooms (S3/FHIR), and local hardware/IoT BYOW.
- **Precise DID value proposition (confirmed):** A DID alone does not prove Bob owns the agent initially or that Bob’s runtime is behaving safely. Once Alice confirms through a trusted channel that an enrolled agent belongs to Bob, `did:webvh` lets her wallet cryptographically verify that the exact enrolled agent signed every subsequent request across key rotations—without a shared corporate IdP or post-pairing DNS trust.
- **Precise revocation semantics (confirmed):** Revoking a grant stops the wallet from authorizing the next call (including any action still waiting for approval). Already-settled Stripe refunds remain settled on Stripe, and already-issued S3 presigned URLs remain usable until their short TTL expires.
- **Competitive positioning (verified against 2026 landscape):** Auth0 for AI Agents (Token Vault, GA Nov 2025, MCP May 2026), Arcade, Composio, and Descope are **agent-vendor-owned** cloud vaults; Okta Cross App Access (XAA) / MCP Enterprise-Managed Authorization (EMA, Nov 2025) is **single-enterprise-IdP-owned**. Signet owns the **open-source, self-hosted, user-owned custody** niche across organizational boundaries.
- **Explicit non-goals for Milestones 1–2:** No multi-tenant hosted SaaS billing, no consumer travel/shopping wallet marketing, no competing with Okta XAA/Arcade for internal enterprise SSO, and no large multi-provider SaaS catalog before Milestone 1 proves repeat use.

## Key Decisions and Rejected Alternatives

- **Accepted — Stripe bounded refunds (`stripe.refund.create.v1`) as flagship Mode A integration:** Replaces GitHub issue comments as the primary showcase (existing offline-tested GitHub adapter remains as a secondary dev example).
- **Accepted — Open-Source First:** Focus initial milestones strictly on the open-source single binary, wire contract, and real cross-org adoption; defer Signet Cloud SaaS to long-term.
- **Accepted — Compound Alice+Bob story over single-shot manual approval:** Single manually approved text actions lose to copy-paste/dashboard clicks; compound (`auto` S3 read + `auto <= $25` / `step_up <= $50` Stripe refund) demonstrates clear ergonomic and security wins.
- **Accepted — Option A launch scope:** Target `did:webvh`-enabled external agents explicitly (KennelAMS shared-dev integration, standalone Signet signers, plus a 10-minute open-source MCP signing wrapper) rather than over-claiming compatibility with "any outside agent."
- **Accepted — Hybrid Mode A + Mode B under one contract:** Mode A (secret-injecting egress proxy inside the wallet boundary) handles coarse API-key and OAuth2 SaaS APIs; Mode B (bounded capability minting) handles S3 presigning and future holder-bound VC presentations.
- **Accepted — `did:webvh` specifically:** Avoids generic DID fragmentation and ledger infrastructure while delivering SCID genesis binding, DNS/CA-hijack resistance, verifiable key rotation, and `portable: true` host migration.

## Scope, Milestones, and Candidate Requirements Signals

### Already verified in codebase (exact boundaries)
- Headless, API-driven single-binary Rust wallet (`signet-core`, [ADR-0005](../decisions/0005-api-driven-headless-architecture.md); ~9.9 MB stripped macOS arm64 release binary vs. earlier 33.6 MB Linux arm64 artifact before dropping `aws-sdk-s3` and `askama`) with `PolicyStore` (SQLite), pure-crypto `CustodyBackend` (`age` vault with `Zeroizing<String>` secrets), and `ProviderAdapter`/`ProviderRegistry` + hardened `EgressClient` (`.no_proxy()`, `https_only`, `redirect(none)`, `guarded_dns_resolver`).
- Direct Ed25519 (`verify_strict`) and P-256 (`ES256`) Compact JWS verification, `did:webvh` `preRotation` (`nextKeyHashes`) generation, host-neutral `signet-enroll+jwt` (plus legacy `ags-` alias), cached verified DID projections, singleflight `did.jsonl` refresh with failure backoff, monotonic re-enrollment continuity, and independent Python verification (`scripts/verify-wire.py`).
- **Mode A Stripe (`stripe.refund.create.v1`) implemented and verified locally against a mock Stripe server (`tests/wallet.rs`):** Pre-flight `GET /v1/charges/{charge}` currency and `amount_refunded` verification before mutation, cumulative per-charge $50 cap, UTC `daily_limit` + lifetime `limit`, `step_up_above_cents` hybrid `202 pending` + SSE/webhook + delayed-approval DID refresh, deterministic `(iss, jti)` `attempt_id` + `idempotency_key` lost-response recovery, and non-blocking revocation during slow provider HTTP. **Live Stripe Test Mode (`scripts/accept-stripe.py`) remains open.**
- **Live Mode B S3 GET previously verified (`docs/operations/acceptance.md`):** Standalone P-256 CLI + disposable MinIO, and **shared-dev** KennelAMS + Cognition + Agentgateway 1.4.0 + AGS managed signing + disposable MinIO, including post-revocation denial. Synchronous S3 delivery scrubs bearer URLs from SQLite (`tests/wallet.rs`).
- **Mode A GitHub verified offline:** Request construction verified against origin, method, path, header, and body.
- **Portability & isolation:** Disconnecting an account handle atomically revokes its grants; `runtime::open_with_config` enforces single-instance locking and `handed-off` source fencing for embedded callers as well as CLI; legacy vaults with invalid credentials still open for repair/export; 10-minute external MCP signing wrapper (`scripts/mcp-signing-proxy.py`) verified locally.
- **OpenVTC status:** Uses `didwebvh-rs` library inside Signet; **no OpenVTC VTA or OpenVTC agent run is recorded yet** (Gate 3).

### Milestone 1 · Remaining Live Validation (1–2 weeks, candidate PRD P0)
- Run `scripts/accept-stripe.py` against live **Stripe Test Mode** (`sk_test_...`) and record observed evidence.
- **Milestone 1 exit gate:** One outside owner (**Alice**) + one external operator (**Bob**) complete a real compound workflow (S3 + Stripe bounded refund), answering what Alice would otherwise have done, whether Signet saved real work, and whether Alice chooses Signet again unprompted.

### Milestone 2 · Public Open-Source v0.1 Launch (+2–3 engineering weeks after Milestone 1 passes, candidate PRD P1)
- Incorporate UX and onboarding fixes surfaced during Milestone 1.
- Validate 3–5 total cross-org workflows (KennelAMS + outside owners/builders).
- Publish polished public docs, the $50 vs. $5,000 Stripe+S3 prompt-injection demo, and reproducible CI.

### Post-v0.1 Follow-ups (Gate 3–4, candidate PRD P2)
- Broader cross-industry adapter catalog (Resend domain-scoped email, Cloudflare DNS/WAF, Shopify bounded discounts/returns, Slack, Linear/OAuth2 refresh) once repeat cross-org usage is confirmed.
- OpenVTC VTA pluggable `CustodyBackend` (VC presentations + hosted/enterprise custody) and optional upstream OAuth/HTTP-execute drivers.
- Secret-blind community WASM adapter sandbox (`Wasmtime`/`Extism`) with declared egress host allowlists.
- Hardware BYOW profiles: Apple Secure Enclave / Android StrongBox / TPM 2.0 `ES256` custody, untrusted outbound encrypted relay for NAT traversal, physical tap step-up, and Tier-2 constrained hardware signers.
- Cross-domain `did:webvh` wallet rotation (Gate 4) and audit/replay pruning beyond the 32 MiB SQLite bundle cap.
- Third-party VC attestation trust lists for domainless personal agents.
- **Long-term (gated on organic OSS pull):** Hosted Signet Cloud SaaS for B2B cross-org teams (24/7 `did:webvh` hosting, pre-verified OAuth apps, multi-approver quorums, compliance retention).

## Constraints, Dependencies, and Traceable Evidence

- **Core repo evidence:** `README.md` (v2 proposal & gates), `AGENTS.md` (north star), `delegated-use.md` (contract), `docs/contracts/mvp-v1.md` (v1 wire profile), `docs/operations/acceptance.md` (2 Dec 2026 shared-dev KennelAMS/AGS/MinIO/handoff/offline-GitHub evidence), `docs/first-principles-evaluation.md`, and `src/*.rs` security review findings.
- **External dependencies:** `didwebvh-rs` (`=0.7.0`), `rmcp`, Stripe REST API (`https://api.stripe.com/v1/refunds`, free Test Mode for live verification), KennelAMS/AGS integration branch (`codex/signet-mvp` revisions tracked in `docs/operations/acceptance.md`), OpenVTC VTA (`VTI-Fig-R1`, Apache-2.0) for Gate 3.
- **Governance & neutrality constraint:** Core repo, fixtures, and conformance suite stay Apache-2.0 and fully runnable without KennelAMS or OpenVTC infrastructure.

## Resource and Timing Assumptions

- **Milestone 1 (Remaining Live Validation) estimate (assumption):** 1–2 weeks for live Stripe Test Mode acceptance (`scripts/accept-stripe.py`) and executing the first outside Alice+Bob trial.
- **Milestone 2 (Public OSS v0.1 Launch) estimate (assumption):** +2–3 engineering weeks after Milestone 1 passes (trial fixes, 3–5 total workflows, polished docs/demo/CI).
- **Hosted SaaS cost explicitly avoided in Milestones 1–2:** $0 spent on multi-tenant billing, SOC 2, or Google CASA audits until OSS adoption produces recurring B2B team pull.

## Open Decisions and Validation Steps

1. **Milestone 1 · First independent Alice+Bob trial (Highest priority):** One outside owner (**Alice**) + one external agent operator (**Bob**) run a real compound workflow (bounded S3 read + Stripe bounded refund). Explicitly record: (a) what Alice would otherwise have done, (b) whether Signet saved real work or unlocked previously blocked automation, and (c) whether Alice chooses Signet again unprompted. *Pivot trigger:* if Bob won’t integrate the wrapper or Alice won’t reuse Signet, keep Signet scoped as an internal KennelAMS/OpenVTC governance component.
2. **External developer friction test:** Time 1–2 outside engineers (unfamiliar with Signet or DIDs) wrapping an existing MCP agent with `did:webvh` + `Signet-Intent` to execute a Stripe Test Mode refund. *Target:* < 20–30 minutes end-to-end.
3. **Milestone 2 · Public OSS v0.1 validation:** Expand to 3–5 real cross-org workflows after Milestone 1 passes before publishing v0.1 widely.
4. **6-month proof-of-thesis bar (post-Milestone 2):** >= 3 independent `did:webvh` agent implementations passing conformance (including >= 1 seamless live key rotation without re-enrollment), >= 10 external self-hosted wallets in repeat real use, and >= 2 community/partner adapters (e.g., Resend, Cloudflare, Shopify) or custody backends (OpenVTC VTA or hardware enclave).
5. **Long-term SaaS graduation gate:** Only evaluate building Signet Cloud if >= 3–5 B2B teams organically request hosted cross-org team governance (24/7 endpoints, pre-verified OAuth apps, multi-approver quorums, audit retention) and are willing to commit to paid pilots.
