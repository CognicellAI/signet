# Signet Core Engine Architecture (`signet-core`)

> **Status:** Reference Architecture (`Implemented` v3 Core + OTel vs. `Proposed` Declarative Proxy & PEP/PDP)  
> **Date:** December 2026  
> **Related:** [`AGENTS.md`](../../AGENTS.md) · [C4 Containers](c4-containers.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [ADR-0009 (Proposed)](../decisions/0009-declarative-capability-manifests.md) · [ADR-0010 (Proposed)](../decisions/0010-pluggable-pep-pdp-boundary.md) · [Declarative Proxying Proposal](../proposals/declarative-third-party-capability-proxying.md) · [PEP/PDP Proposal](../proposals/pluggable-pep-pdp-policy-engine.md)

---

## 1. Big-Picture Engine Model

`signet-core` is a **deterministic, zero-LLM cryptographic Wallet Agent engine** (`9.0 MB` single Rust binary, `<10 MB` best-effort target, zero external daemons). It turns an owner’s portable `did:webvh` identity, sealed credentials, and bounded grants into a self-contained authorization and execution lock across five strict internal seams:

```text
  External A2A Agent ──▶ [1. InboundTransport] ──▶ [2. WalletService (PEP) + PolicyStore + PDP]
   (or local MCP bridge)    (A2A 1.0 / Owner API)     │            │                    │
                                                      ▼            ▼                    ▼
                                             [3. Capability]  [4. Custody]        [5. Telemetry]
                                              Adapter + Egress   Backend             Sink (OTel)
                                                │       ▲        │  (vault/HSM/VTA)   │
                                                ▼       │        ▼                    ▼
                                      3rd-Party REST/MCP   Crypto Artifacts      OTLP / OpenMetrics
                                       (WalletExecuted)    (TargetEnforced)     + UI Story Ring
```

---

## 2. The Five Engine Seams (Current vs. Target State)

| Seam | Responsibilities & Boundary | Implemented Today (`feat/otel-observability`) | Proposed Engine Target (`ADR-0009` + Proposals) |
|---|---|---|---|
| **1. `InboundTransport`** (`src/a2a.rs`, `src/owner.rs`) | Thin HTTP/JSON-RPC/SSE edge. Parses W3C `traceparent`, enforces `Host`/CSRF/bearer/IP rate limits, translates wire envelopes to Layer-2 calls. | **Implemented:** Public A2A 1.0 (`/.well-known/*`, `POST /a2a`) + loopback Owner Control API (`:8091`, `/api/v1/*`, `/events/recent`, `/metrics`). | **Proposed:** Separate optional local `signet-mcp-bridge` stdio CLI translating desktop MCP `tools/call` into signed A2A 1.0 `SendMessage` calls. |
| **2. Authorization: `PolicyStore` (PEP) + `PolicyDecisionPoint` (PDP)** (`src/runtime.rs`, `src/policy.rs`) | **PEP (`WalletService` + `PolicyStore`):** verifies `did:webvh` + `SignetProof` (`content_sha256`), enforces `jti` anti-replay, `(iss, request_id)` business idempotency, atomic `used_calls`/`budget_spent` reservation, cooldowns, and `TASK_STATE_AUTH_REQUIRED` owner consent. **PDP:** evaluates declarative rule overlays (`Allow \| StepUp \| Deny`). | **Implemented:** Stateful SQLite PEP (`5` tables bound to immutable `wallet_scid`) + deterministic target/quota/budget rules inside `CapabilityAdapter::evaluate_grant`. | **Proposed ([ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md)):** Extract pluggable `PolicyDecisionPoint` trait (`LocalGrantPdp` default + built-in OpenID AuthZEN 1.0; feature-gated `regorus`/`cedar-policy`) with narrow-only meet (`OwnerGrant ⊓ PolicyOverlay`), pin `manifest_sha256` on `manifests` + `grants`, and run background `sweep_expired` + nonce GC. |
| **3. Execution: `CapabilityAdapter` + `EgressClient`** (`src/providers/*`) | Enforces grant bounds at execution time. **`TargetEnforced`** mints pure cryptographic artifacts enforced by verifiers; **`WalletExecuted`** builds upstream HTTP calls from scratch (`EgressClient`), injects credentials only at dispatch, and projects strictly allowlisted outputs. | **Implemented:** Hardened `EgressClient` (`.no_proxy()`, `https_only`, `redirect(none)`, `guarded_dns_resolver`), `s3.presign.get.v1` (`TargetEnforced`), and compiled `stripe.refund.create.v1` + `github.issue.comment.v1` (`WalletExecuted`). | **Proposed ([ADR-0009](../decisions/0009-declarative-capability-manifests.md)):** Keep only **protocol crypto primitives** (`SigV4`, `SD-JWT`/VPs, payment mandates) compiled in Rust; move vendor SaaS integrations into **hash-pinned `CapabilityManifest`s** executed by `DeclarativeHttpAdapter` (with 1-hop `preflight`) and `DeclarativeMcpAdapter` compiled offline from OpenAPI/MCP (`signet-import`), plus optional WASM plugin escape hatch. |
| **4. Custody: `CustodyBackend`** (`src/custody.rs`, `src/vault.rs`, `src/transfer.rs`) | Owns `did:webvh` signing/pre-rotation, sealed credentials, pure crypto signing (`SigV4`), and encrypted offline `export`/`restore` portability. Never leaks raw keys or tokens outside custody. | **Implemented:** `LocalCustody` (`age` + `zeroize`), `Credential::{Stripe, Github, S3}`, `sign_jws`, `sign_agent_card`, `inject_bearer`, `presign_s3_get`, `migrate-service`, `migrate-domain`, `export`/`restore`. | **Proposed:** Generic `Credential::HttpAuth` (`bearer`, `header_key`, `basic`, `oauth2` with vault-contained singleflight refresh via `EgressClient::hardened()`), Owner UI PKCE `S256` + RFC 9728 connect, `did:webvh` emergency deactivation, and optional HSM/OpenVTC VTA/hardware-companion backends. |
| **5. Observability: `TelemetrySink`** (`src/telemetry.rs`) | Stateless 5-Ws security audit & OTLP producer. Zero long-term audit storage in `policy.sqlite`; strictly allowlisted metadata (never credentials, `proof_jws`, `owner.token`, `presigned_url`s, or raw upstream payloads). | **Implemented ([ADR-0008](../decisions/0008-wallet-security-observability.md)):** OTLP/HTTP JSON (`/v1/traces`, `/v1/logs` w/ `eventName`, `/v1/metrics`), OpenMetrics `/api/v1/metrics`, JSON stdout, `service.instance.id` + `(instance_id, seq)`, two-tier flood-isolated queues (`Critical` vs `Perimeter`), full 5-Ws + `target_ref` + perimeter guard events, and `--audit-checkpoints` (`did:webvh`-signed batch digests). | *(Engine observability scope complete; future optional `rpc.server.call.duration` metric or hardware-enclave attestation extensions plug into existing sink.)* |

---

## 3. Surrounding Product Ecosystem (Explicitly Outside `signet-core`)

Keeping these outside the core binary preserves single-binary portability and zero host coupling:
- **Owner Push & UIs:** Mobile/PWA/WebPush/messaging approval frontends consuming `:8091` (`/api/v1/*` + SSE).
- **Inbound Reachability:** NAT-traversal tunnels/relays (Cloudflare Tunnel, Tailscale Funnel, edge proxy) fronting `:8090` for home/Pi/mobile wallets.
- **Offline Tooling & Catalogs:** `signet-import` (OpenAPI 3.0–3.2 / MCP snapshot compiler), curated provider manifest packs, and `signet-mcp-bridge` local stdio shim.
- **External Agent Platforms:** KennelAMS, AGS, Cognition, `a2a-python`, LangGraph, CrewAI, ADK—all interacting strictly via A2A 1.0, `did:webvh`, and generic `request-integrity` proofs.
