# Wallet containers

**Proposed (v2 · API-driven headless) · For wallet implementers, UI builders, hardware builders, and operators.** This view expands the portable Signet wallet deployment ([ADR-0005](../decisions/0005-api-driven-headless-architecture.md)). Three clean layers run inside one Rust binary: thin headless Layer-3 HTTP APIs, a transport-agnostic Layer-2 `WalletService`, and three swappable Layer-1 traits (`PolicyStore`, `CustodyBackend`, and `ProviderRegistry` + `EgressClient`). [Visual diagram](c4-containers.html) · [System context](c4-context.md) · [Runtime](c4-dynamic-credential-use.md)

```mermaid
C4Container
  title Container view of the headless, API-driven Signet wallet (v2)
  System_Ext(ui, "Owner UI / CLI / Mobile", "External interfaces consuming /api/v1 + SSE")
  System_Ext(caller, "Agent host or Mode B connector", "Submits did:webvh Compact JWS intents")
  System_Ext(saas, "SaaS / REST provider", "Receives Mode A secret-injected requests")
  System_Boundary(wallet, "Signet headless wallet binary (Cloud, Edge/Pi, Phone, or Hardware)") {
    Container(owner_api, "Owner Control API", "Layer 3 · Loopback Axum JSON + SSE", "Bearer + Host auth; /api/v1/wallet, accounts, agents, grants, attempts, events")
    Container(agent_api, "Agent API & MCP", "Layer 3 · Public Axum + rmcp", "POST /v1/invoke, /v1/attempts/{id}/result, dynamic /mcp; rate/concurrency limits")
    Container(service, "WalletService", "Layer 2 · signet-core (Rust)", "Transport-agnostic orchestration, did:webvh verify, policy, hybrid step-up, ApprovalNotifier")
    ContainerDb(store, "Policy store", "Layer 1 · PolicyStore trait", "SQLite (BYOW) or PostgreSQL (hosted): pins, grants, replay index, attempts")
    Container(custody, "Custody backend", "Layer 1 · CustodyBackend trait", "Pure keys & secrets: LocalVault, Enclave/TPM, or OpenVTC VTA (no arbitrary HTTP)")
    Container(providers, "ProviderRegistry & EgressClient", "Layer 1 · ProviderAdapter trait", "Self-contained adapters (Stripe, GitHub, S3); shared hardened egress client")
  }
  Rel(ui, owner_api, "Bearer JSON + SSE", "Loopback HTTP")
  Rel(caller, agent_api, "Signed JWS intent", "HTTPS, IPC/USB/BLE, or relay")
  Rel(owner_api, service, "Typed owner commands", "In-process")
  Rel(agent_api, service, "invoke / resume", "In-process")
  Rel(service, store, "Atomic pin, replay & grant checks", "Trait / SQL tx")
  Rel(service, custody, "Mode B mint / present or account metadata", "Trait")
  Rel(service, providers, "Validate args & dispatch Mode A or Mode B", "Trait")
  Rel(providers, custody, "Scoped secret access at dispatch only", "Trait")
  Rel(providers, saas, "Mode A: single approved request with injected auth", "Allowlisted HTTPS (.no_proxy)")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

- **Layer 3 (Thin HTTP Surfaces):** `Owner Control API` (`127.0.0.1:8091`, Bearer + `Host` auth, no embedded HTML or browser cookies) and `Agent API & MCP` (`:8090`, `POST /v1/invoke`, `POST /v1/attempts/{id}/result`, and dynamic `/mcp` reading tool schemas directly from `ProviderRegistry`, bounded by rate/concurrency/session limits).
- **Layer 2 (`WalletService`):** Transport-agnostic Rust core owning `did:webvh` verification (singleflight refresh, monotonic log pinning, cached active keys), atomic policy/quota evaluation, decoupled hybrid step-up approval, and `ApprovalNotifier` (SSE + outbound webhooks). Directly embeddable via Rust/UniFFI on mobile or hardware devices without running HTTP.
- **Layer 1 (Three Swappable Traits):** `PolicyStore` (SQLite default, PostgreSQL later), `CustodyBackend` (pure key/secret operations only—never executes provider HTTP calls—allowing LocalVault, Secure Enclave/TPM, or private OpenVTC VTA to plug in cleanly), and `ProviderRegistry` + shared hardened `EgressClient` (`.no_proxy()`, `https_only`, `redirect(none)`, `guarded_dns_resolver`). [ADR-0005](../decisions/0005-api-driven-headless-architecture.md) · [Delegated-use contract](../../delegated-use.md)
