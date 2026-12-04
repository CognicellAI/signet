# System context (v3 · A2A 1.0 Wallet Agent)

**Accepted (`v3-a2a`) · For owners, UI builders, integrators, and architects.** This view centers on the headless, deterministic **A2A 1.0 Signet Wallet Agent** ([ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md)). Owner interfaces (CLI, web/mobile Wallet UIs, hardware companions) talk to the loopback Owner Control JSON API (`/api/v1/...` + SSE + browser-mediated Connect), while external `did:webvh` agent apps negotiate over strict **A2A `v1.0.0` JSON-RPC** (`POST /a2a` with `Authorization: SignetProof <jws>`). [v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [A2A Wire Contract](../contracts/a2a-v1.md) · [Containers](c4-containers.md)

```mermaid
C4Context
  title System context for the Signet v3 A2A 1.0 Deterministic Wallet Agent
  Person(owner, "Owner & Wallet UI", "CLI, Web/Mobile Wallet UI, or hardware tap via loopback /api/v1 + SSE")
  System(wallet, "Signet Wallet Agent (did:webvh · Zero LLM)", "Deterministic A2A 1.0 endpoint, Owner Control API, WalletExecuted proxy & TargetEnforced capability minter")
  System_Ext(app, "External Agent App Backend", "e.g., FinBrief / KennelAMS caller (App-Orchestrated Outbound, 0 KennelAMS changes)")
  System_Ext(ags, "Signing Authority (optional, e.g. AGS)", "Holds agent did:webvh keys; signs generic purpose=request-integrity JWS (0% Signet code)")
  System_Ext(saas, "WalletExecuted Provider", "Coarse-credential APIs: Stripe, GitHub, SaaS/REST")
  System_Ext(target, "TargetEnforced Provider or Verifier", "S3/R2/GCS presigned storage, future VC verifiers & payment rails")
  Rel(owner, wallet, "Connects accounts, confirms browser Connect, approves/narrows tasks, revokes", "Loopback /api/v1 + SSE")
  Rel(app, ags, "Requests generic content_sha256 proof (ags-request-proof+jwt)", "Operator API")
  Rel(app, wallet, "Sends A2A 1.0 SendMessage / GetTask / CancelTask / SubscribeToTask", "HTTPS /a2a + SignetProof")
  Rel(wallet, saas, "WalletExecuted: executes single approved call with injected secret", "Allowlisted HTTPS (.no_proxy)")
  Rel(app, target, "TargetEnforced: redeems short-lived capability/artifact directly", "Provider protocol (e.g. S3 SigV4)")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

External agent applications obtain a generic, Signet-agnostic content-bound JWS (`request-proof+jwt` or AGS’s `ags-request-proof+jwt`, `EdDSA` or `ES256`) over the exact raw HTTP A2A 1.0 JSON-RPC request bytes and send it in `Authorization: SignetProof <jws>`. For coarse API-key and OAuth2 providers (**`WalletExecuted`**—Stripe, GitHub, REST APIs), Signet constructs the single approved HTTP request from scratch inside the owner’s wallet boundary so raw secrets never leave and outputs are strictly projected. For provider-enforced capabilities (**`TargetEnforced`**—S3 60s SigV4 links, future VPs/mandates), Signet mints a short-lived cryptographic artifact directly and redacts it once expired.
