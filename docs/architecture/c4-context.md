# System context (v3 · A2A 1.0 Wallet Agent)

**Implemented on main · For owners, UI builders, integrators, and architects.** This view centers on the headless, deterministic **A2A 1.0 Signet Wallet Agent** ([ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md)). Owner interfaces (CLI, web/mobile Wallet UIs, hardware companions) talk to the loopback Owner Control JSON API (`/api/v1/...` + SSE + browser-mediated Connect), while external `did:webvh` agent apps negotiate over strict **A2A `v1.0.0` JSON-RPC** (`POST /a2a` with `Authorization: SignetProof <jws>`). [v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [A2A Wire Contract](../contracts/a2a-v1.md) · [Containers](c4-containers.md)

```mermaid
C4Context
  title System context for the Signet v3 A2A 1.0 Deterministic Wallet Agent
  Person(owner, "Owner & Wallet UI", "CLI, Web/Mobile Wallet UI, or hardware tap via loopback /api/v1 + SSE")
  System(wallet, "Signet Wallet Agent (did:webvh · Zero LLM)", "Deterministic A2A 1.0 endpoint, Owner Control API, WalletExecuted proxy & TargetEnforced capability minter")
  System_Ext(app, "External agent runtime", "Standalone agent or application-hosted agent")
  System_Ext(ags, "Signing Authority (optional, e.g. AGS)", "Holds agent did:webvh keys; signs generic purpose=request-integrity JWS (0% Signet code)")
  System_Ext(saas, "WalletExecuted Provider", "Service accepting an authorized REST or MCP operation")
  System_Ext(target, "TargetEnforced Provider or Verifier", "S3/R2/GCS presigned storage, future VC verifiers & payment rails")
  Rel(owner, wallet, "Connects accounts, confirms browser Connect, approves/narrows tasks, revokes", "Loopback /api/v1 + SSE")
  Rel(app, ags, "Requests generic content_sha256 proof (ags-request-proof+jwt)", "Operator API")
  Rel(app, wallet, "Sends A2A 1.0 SendMessage / GetTask / CancelTask / SubscribeToTask", "HTTPS /a2a + SignetProof")
  Rel(wallet, saas, "WalletExecuted: executes an approved operation with scoped inputs", "Allowlisted HTTPS (.no_proxy)")
  Rel(app, target, "TargetEnforced: redeems short-lived capability/artifact directly", "Provider protocol (e.g. S3 SigV4)")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

The caller’s runtime obtains a short-lived proof bound to the exact A2A request body. The wallet verifies the signature and applies the owner’s grant. For a wallet-executed operation, the wallet calls the provider via its chosen connector. For a target-enforced capability, the caller redeems the artifact directly. [Visual diagram](c4-context.html) · [Transport decision](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md) · [Approved provider call](c4-dynamic-credential-use.md)
