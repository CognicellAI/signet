# System context

**Proposed (v2 · API-driven headless) · For owners, UI builders, integrators, and architects.** This view centers on the headless, API-driven `did:webvh` Signet wallet ([ADR-0005](../decisions/0005-api-driven-headless-architecture.md)). Owner interfaces (CLI, future web/mobile dashboards, hardware companions) talk to the loopback Owner Control JSON API (`/api/v1/...` + SSE), while own or third-party `did:webvh` agent hosts invoke the public Agent API (`POST /v1/invoke` or `/mcp`). [Visual diagram](c4-context.html) · [Proposal](../../README.md) · [Containers](c4-containers.md)

```mermaid
C4Context
  title System context for the headless, API-driven Signet wallet (v2)
  Person(owner, "Owner & UI clients", "CLI, future Web/Mobile UI, or hardware tap via Owner API")
  System(wallet, "Signet wallet (did:webvh)", "Headless core: Owner JSON API, Agent API/MCP, Mode A PEP, Mode B minting")
  System_Ext(host, "Agent host (did:webvh)", "Own or third-party host controlling the agent signer")
  System_Ext(connector, "Mode B connector (optional)", "External MCP or capability-consuming service")
  System_Ext(saas, "SaaS / REST provider", "Mode A: Stripe, GitHub, OAuth2 & API-key services")
  System_Ext(cap_provider, "Capability provider or verifier", "Mode B: S3 presigning and VC verifiers")
  Rel(owner, wallet, "Manages accounts/grants & approves step-up", "Owner JSON API (/api/v1) + SSE")
  Rel(host, wallet, "Sends signed Compact JWS intent", "POST /v1/invoke, /mcp, IPC/BLE, or relay")
  Rel(wallet, saas, "Mode A: executes approved request with injected auth", "Allowlisted HTTPS")
  Rel(host, connector, "Requests tool action with signed intent", "MCP or other tool protocol")
  Rel(connector, wallet, "Mode B: authenticates and requests bounded capability", "Authenticated HTTPS")
  Rel(connector, cap_provider, "Mode B: exercises presigned URL or VC presentation", "Provider protocol")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

The agent host signs an immutable, transport-agnostic Compact JWS intent under its `did:webvh` key (`EdDSA` or `ES256`). For coarse API-key and OAuth2 providers (**Mode A**—such as Stripe, GitHub, Resend, or Cloudflare), the wallet executes the single approved HTTP request through its internal egress proxy so broad secrets never leave the wallet boundary. For capability-native providers (**Mode B**—such as S3 presigning or holder-bound Verifiable Credentials), the wallet mints a bounded capability for the host or an authenticated external connector. Any owner UI (CLI, web, mobile, hardware) connects to the loopback `/api/v1/...` control API and receives real-time step-up prompts over SSE or outbound webhooks.
