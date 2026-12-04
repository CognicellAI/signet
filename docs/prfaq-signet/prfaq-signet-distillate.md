---
title: "PRD Distillate for Signet (v3)"
type: llm-distillate
source: "prfaq-signet.md"
created: "2026-12-02"
updated: "2026-12-04"
---

# Signet · PRD Distillate (v3 · A2A 1.0 Wallet Agent)

## Verdict and Readiness

- **Readiness verdict:** `needs-heat` *(v3 A2A 1.0 core + AGS zero-coupling integration implemented and tested; FinBrief two-customer demo + live Stripe Test Mode + first independent Alice–Bob trial remain before `forged`)*.
- **One-line technical definition:** *"Signet is an owner-controlled Wallet Agent: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy that external agents negotiate with over A2A 1.0."*
- **Headline hook:** *"Let outside AI agents run bounded actions across your accounts and data—with hard limits, one-tap approval, and instant revocation—without ever handing over your keys."*
- **Most important unresolved decision:** Whether **one outside owner (Alice)** and **one external agent operator (Bob)** complete a recurring or compound workflow (e.g., FinBrief scheduled weekly close review or S3 receipt + bounded Stripe refund) and Alice chooses Signet again unprompted over manual workarounds.

## Target Concept, Niche, and Positioning

- **Concept type:** Apache-2.0 open-source single-binary deterministic Wallet Agent (`signet-core`, `8.7 MB` stripped Rust binary, SQLite + local `age` custody, zero LLM in trust path, zero `rmcp`) speaking strict **A2A `v1.0.0` JSON-RPC** and **`did:webvh`**. Hosted Signet Cloud SaaS remains explicitly deferred to long-term.
- **Category shift (not Composio-shaped):** Auth0 Token Vault, Arcade, and Composio are *agent-vendor-owned* MCP/tool hubs; Okta Cross App Access (XAA) is *single-enterprise-IdP-owned*. Signet is an **owner-controlled, cross-org A2A 1.0 Wallet Agent**—enabling 1 external agent to serve 10,000 independent customer wallets without mounting per-customer MCP servers or centralizing customer secrets.
- **Flagship showcases:**
  1. **FinBrief recurring weekly close review (`s3.presign.get.v1`, `TargetEnforced`):** Alice connects her wallet to FinBrief via browser-mediated Connect, approves 4 weekly downloads over 30 days, signs out while Bob’s KennelAMS + AGS agent runs scheduled reviews, and cuts off Alice’s next run with one click while Carol’s authorized run keeps succeeding.
  2. **Stripe bounded refunds (`stripe.refund.create.v1`, `WalletExecuted`):** Per-call `$50` cap, cumulative `budget_max`, `auto <= $25`, `TASK_STATE_AUTH_REQUIRED` step-up above `$25`, pre-flight charge currency/refund verification, deterministic `Idempotency-Key` from `SHA-256(wallet_scid || iss || request_id)`, and PII-stripped output allowlist.
- **Zero host coupling:** **KennelAMS requires 0 changes** (App-Orchestrated Outbound today; future direct mid-run Agentgateway outbound A2A captured in `docs/experimental/kennelams-direct-outbound-a2a.md`). **AGS requires 0 Signet-specific code**—only generic `purpose: "request-integrity"` (`ags-request-proof+jwt`) and policy-scoped `did:webvh:*` grants.

## Key Architecture Decisions (ADR-0007 · `v3-a2a`)

- **Strict A2A `v1.0.0` JSON-RPC primary surface (`src/a2a.rs`):** `/.well-known/did.json`, `/.well-known/did.jsonl`, DID-signed `/.well-known/agent-card.json` (`supportedInterfaces`, `capabilities.extensions`, `httpAuthSecurityScheme`, `securityRequirements`, `typ: "JOSE"`, configurable `agent_card_visibility: "minimal" | "full"`), and `POST /a2a` (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask` SSE).
- **MCP deferred out of v3 core:** Removed `src/mcp.rs` and `rmcp`; Layer 2 (`WalletService`) stays transport-agnostic so a local `signet-mcp-bridge` stdio CLI can be added later without changing `signet-core`.
- **One Signet-agnostic proof contract (`Authorization: SignetProof <jws>`):** Accepts `request-proof+jwt` and `ags-request-proof+jwt` (`EdDSA` + `ES256`, `purpose: "request-integrity"`, `content_sha256` over exact raw HTTP request body bytes), binding all A2A 1.0 methods identically while staying immune to reverse-proxy/tunnel header rewriting.
- **Browser-mediated, account-bound Connect:** Initiated from Alice’s authenticated browser session in Bob’s app, confirmed inside Alice’s authenticated Owner UI (`/api/v1/connect/inspect` → `/api/v1/connect/confirm`) showing verified `app_origin`, `agent_did`, and `account_label`; unconnected `/a2a` callers fail `403` with zero queue spam.
- **Unified `TaskEngine` + 5-table SQLite (`settings`, `agents`, `grants`, `tasks`, `nonces`):** Replaces v2’s dual `attempts` + `access_requests` lifecycles and 30-method store with a 14-method `PolicyStore`, `UNIQUE(iss, request_id)` business idempotency, reserve-before-dispatch quota + cumulative `budget_max`, and expired `TargetEnforced` artifact redaction (`expired: true`, URL omitted).
- **Universal `CapabilityAdapter` (retiring Mode A / Mode B):** Single trait declaring `EnforcementBoundary::WalletExecuted` vs. `EnforcementBoundary::TargetEnforced { max_ttl_secs }`, `supports_idempotency_key`, optional `budget_field`, strict input JSON Schemas, and strict output allowlist projection.
- **Two-case `did:webvh` portability:** `portable: true` + `nextKeyHashes` pre-rotation, grants bound to immutable `wallet_scid`, supporting both **Case 5A** (Service Host Move, same DID) and **Case 5B** (Portable Domain Rename, new DID, same SCID, dead-host continuity verification, old-DID `aud` rejection).

## Verified Evidence & Next Milestones

### Already verified (`v3-a2a` `56b4917` + AGS `feat/request-integrity-proof` `d5c52ee`)
- `signet-core` (`8.7 MB` release binary, `0` clippy warnings): 10/10 Rust integration tests passing (`tests/wallet.rs`), including `a2a` CLI (`v0.3.1`) interop, `SubscribeToTask` / `SendStreamingMessage` SSE, Stripe idempotency + cumulative budget + PII projection, S3 expired-artifact redaction, Case 5A + Case 5B portability, simultaneous Alice/Mallory Connect CSRF test, and concurrent Alice/Carol isolation.
- `scripts/verify-wire.py`: Independent Python verification of Ed25519, P-256, and AGS `request-proof+jwt` fixtures.
- `AgentGovernanceSystem` (`d5c52ee`): 178/178 tests passing, clean `rustfmt`/`clippy`, plus live cross-process AGS HTTP API (`did:webvh:*` + `request-integrity`) ↔ Signet v3 A2A `1.0` end-to-end verification.

[FinBrief](../../examples/finbrief/README.md) passed the two-customer dev run with real AGS and KennelAMS. [Live acceptance](../operations/acceptance.md)

### Milestone 1 · Remaining Live Validation (1–3 weeks, P0)

Run live **Stripe Test Mode** acceptance (`sk_test_...`) and complete **one independent Alice–Bob trial**.

### Milestone 2 · Public Open-Source v0.1 Launch (+2–3 weeks after Milestone 1)
- Incorporate Milestone 1 UX fixes, validate 3–5 cross-org workflows, publish FinBrief + Stripe demos and reproducible CI.

### Gate 3–4 (Post-v0.1, P2)
- Declarative JSON REST `CapabilityAdapter` engine (~300 LOC, zero Rust recompile for Slack/Resend/Cloudflare/Shopify/Linear).
- `TargetEnforced` Verifiable Presentations (SD-JWT) and payment mandates (AP2).
- Optional standalone `signet-mcp-bridge` stdio CLI for local personal coding agents.
- OpenVTC VTA & hardware Secure Enclave/TPM `CustodyBackend`s + NAT-traversed outbound relay.
- Long-term (gated on >= 3–5 B2B teams committing to paid pilots): hosted Signet Cloud.
