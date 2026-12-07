# Signet containers and storage

**Implementation view.** For operators and integrators, this view shows the wallet process, its local stores, and its external connections. Embedded Rego evaluation, grant enforcement, custody, and telemetry export run inside the wallet process. [HTML diagram](c4-containers.html) · [PNG diagram](c4-containers.png) · [System context](c4-context.md) · [Core components](core-engine.md)

```mermaid
C4Container
  title Signet wallet containers
  System_Ext(agent, "Agent runtime", "signet-client, ADK/Cognition adapters, or hosted DID client")
  System_Ext(ui, "Owner interface", "Installs packs, pairs agents and approves operations")
  System_Boundary(signet, "Owner-controlled wallet") {
    Container(core, "Signet core", "Rust process", "Evaluates Rego and enforces grants and approvals")
    ContainerDb(store, "Policy state", "SQLite", "Installed Rego policies, pack receipts, manifests, grant pins, listings and tasks")
    ContainerDb(files, "Custody and connector files", "Owner-only filesystem", "Encrypted vault and installed manifest files")
  }
  System_Ext(authzen, "AuthZEN policy service (optional)", "External policy decisions")
  System_Ext(provider, "Provider service", "Executes the authorized provider operation")
  System_Ext(collector, "Telemetry backend", "Stores wallet security signals")
  Rel(agent, core, "Invokes and collects tasks", "Signed A2A over HTTPS")
  Rel(ui, core, "Installs packs and manages accounts and approvals", "Loopback HTTP")
  Rel(core, store, "Loads installed policies and enforces grant limits", "SQL transactions")
  Rel(core, files, "Uses sealed credentials and reads pinned definitions", "Local files")
  Rel(core, authzen, "Requests a policy decision when configured", "AuthZEN 1.0 over HTTPS")
  Rel(core, provider, "Executes a reviewed operation", "REST or MCP over HTTPS")
  Rel(core, collector, "Exports security events and traces", "OTLP")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

The wallet directory holds `policy.sqlite`, `wallet.age`, and digest-named connector files. SQLite holds the installed Rego modules and their digests. When the owner configures AuthZEN, the wallet can also request a policy decision over HTTPS. Signet still enforces grant limits and owner approval before execution. Grants reference a credential handle and pin the reviewed manifest for declarative operations. Per-agent `operation_listings` and active grants control what `GetExtendedAgentCard` exposes to a connected caller. A caller receives only the projected result or a bounded artifact. The owner’s provider credential stays under wallet custody. [SQLite schema](../../migrations/001_wallet.sql) · [Wallet policy configuration](../operations/wallet-policy.md) · [Manifest installation](../../src/manifests.rs) · [Execution and handoff](c4-dynamic-credential-use.md) · [SDK & runtime adapters](../../sdk/python/README.md)

SQLite stores the latest pack receipt in `connector_packs` and the canonical definitions and individual operation digests in `manifests`. Digest-named files in the wallet directory are checked against those records. On startup the wallet rebuilds its in-memory capability registry from installed definitions. The separate `signet-import` binary runs on the maintainer’s machine during authoring. [Pack lifecycle](c4-dynamic-connector-pack.md) · [Install and startup code](../../src/manifests.rs)
