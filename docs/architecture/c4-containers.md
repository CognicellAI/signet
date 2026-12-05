# Wallet containers (v3 · A2A 1.0 Wallet Agent)

**Accepted (`v3-a2a` + `ADR-0008`) · For wallet implementers, UI builders, hardware builders, and operators.** This view expands the portable single-binary Signet Wallet Agent (`~9.0 MB` release binary, `<10 MB` best-effort target; [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [Core Engine Architecture](core-engine.md)). Three clean layers run inside one Rust binary with **zero LLMs and zero `rmcp`**: thin headless Layer-3 HTTP surfaces, a transport-agnostic Layer-2 `WalletService` / unified `TaskEngine` + `TelemetrySink`, and swappable Layer-1 traits (`PolicyStore`, `CustodyBackend`, and `CapabilityRegistry` + `EgressClient`). [System context](c4-context.md) · [Runtime](c4-dynamic-credential-use.md) · [A2A Wire Contract](../contracts/a2a-v1.md)

```mermaid
C4Container
  title Container view of the Signet v3 A2A 1.0 Wallet Agent
  System_Ext(ui, "Owner Wallet UI / CLI / Mobile", "External interfaces consuming loopback /api/v1 + SSE")
  System_Ext(caller, "External A2A 1.0 Agent App", "Sends A2A 1.0 JSON-RPC + Authorization: SignetProof <jws>")
  System_Ext(saas, "Upstream SaaS / REST Provider", "Receives WalletExecuted secret-injected requests")
  System_Ext(otel, "OTel Collector / SIEM Backend", "Receives OTLP/HTTP JSON traces, 5-Ws logs, metrics & signed checkpoints")
  System_Boundary(wallet, "Signet headless wallet binary (~9.0 MB · Cloud, Edge/Pi, Phone, or Hardware)") {
    Container(owner_api, "Owner Control API", "Layer 3 · Loopback Axum JSON + SSE", "Bearer + Host/Origin auth; /api/v1/wallet, accounts, connect, grants, tasks, events, events/recent, metrics")
    Container(a2a_api, "Public A2A 1.0 Agent Surface", "Layer 3 · Public Axum JSON-RPC + SSE", "/.well-known/did.json + did.jsonl + signed agent-card.json; POST /a2a (SendMessage, SendStreamingMessage, GetTask, CancelTask, SubscribeToTask)")
    Container(service, "WalletService & TaskEngine", "Layer 2 · signet-core (Rust · Zero LLM)", "did:webvh verify, request-proof+jwt, unified Task state machine, (iss, request_id) idempotency, ApprovalNotifier")
    Container(telemetry, "TelemetrySink (OTel Producer)", "Layer 2 · Non-blocking two-tier exporter", "W3C traceparent, 5-Ws OTLP/HTTP JSON, OpenMetrics, flood-isolated queues, optional --audit-checkpoints")
    ContainerDb(store, "Policy store", "Layer 1 · PolicyStore trait", "5-table SQLite default: settings, agents, grants (wallet_scid + budget_max), tasks, nonces")
    Container(custody, "Custody backend", "Layer 1 · CustodyBackend trait", "Pure keys & secrets: LocalCustody (age + zeroize), Enclave/TPM, or OpenVTC VTA")
    Container(caps, "CapabilityRegistry & EgressClient", "Layer 1 · CapabilityAdapter trait", "WalletExecuted (Stripe, GitHub) & TargetEnforced (S3 SigV4); shared hardened EgressClient")
  }
  Rel(ui, owner_api, "Bearer JSON + SSE + /metrics", "Loopback HTTP")
  Rel(caller, a2a_api, "A2A 1.0 JSON-RPC + SignetProof", "HTTPS")
  Rel(owner_api, service, "Typed owner commands", "In-process")
  Rel(a2a_api, service, "Verify proof & dispatch Task", "In-process")
  Rel(service, telemetry, "Record spans, 5-Ws events & metrics", "try_send")
  Rel(owner_api, telemetry, "Read recent timeline & OpenMetrics", "In-process")
  Rel(telemetry, otel, "OTLP/HTTP JSON + signed checkpoints", "Async HTTPS")
  Rel(service, store, "Atomic nonce, idempotency, quota & budget tx", "Trait / SQL tx")
  Rel(service, custody, "Sign Agent Card / connect_proof, unseal or presign", "Trait")
  Rel(service, caps, "Validate schema & execute CapabilityAdapter", "Trait")
  Rel(caps, custody, "Scoped secret access at dispatch only", "Trait")
  Rel(caps, saas, "WalletExecuted: single approved request", "Allowlisted HTTPS (.no_proxy)")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

- **Layer 3 (Thin HTTP Surfaces):** `Owner Control API` (`127.0.0.1:8091`, Bearer + `Host`/CSRF auth, exposing `/api/v1/*`, SSE `/api/v1/events`, `/api/v1/events/recent`, and OpenMetrics `/api/v1/metrics`) and `Public A2A 1.0 Agent Surface` (`:8090`, serving `/.well-known/did.json`, `/.well-known/did.jsonl`, DID-signed `/.well-known/agent-card.json` with configurable `minimal`/`full` visibility, and strict A2A `v1.0.0` `POST /a2a`, protected by host checks, IP rate limiting, concurrency caps, and 64 KiB body caps).
- **Layer 2 (`WalletService`, Unified `TaskEngine`, & `TelemetrySink`):** Transport-agnostic Rust core owning `did:webvh` verification (singleflight refresh, monotonic log pinning, cached active keys), `Authorization: SignetProof` verification (`request-proof+jwt` & `ags-request-proof+jwt`), browser-mediated Connect confirmation, reserve-before-dispatch `(iss, request_id)` business idempotency, unified A2A `Task` lifecycle, `ApprovalNotifier`, and stateless two-tier 5-Ws OTel observability (`TelemetrySink`, [ADR-0008](../decisions/0008-wallet-security-observability.md)).
- **Layer 1 (Three Swappable Traits):** `PolicyStore` (SQLite tables bound to immutable `wallet_scid`), `CustodyBackend` (pure key/secret operations—never arbitrary HTTP—so LocalCustody, Secure Enclave/TPM, or OpenVTC VTA plug in cleanly), and `CapabilityRegistry` + hardened `EgressClient` (`.no_proxy()`, `https_only`, `redirect(none)`, `guarded_dns_resolver`). *(Long-term evolution toward declarative OpenAPI/MCP capability manifests and a pluggable `PolicyDecisionPoint` is proposed in [ADR-0009](../decisions/0009-declarative-capability-manifests.md), [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md), and [Core Engine Architecture](core-engine.md).)*
