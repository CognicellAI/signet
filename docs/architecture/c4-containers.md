# Signet containers and storage

**Implemented on main.** For operators and integrators, this view shows the wallet process, its local stores, and its external connections. The policy service, custody backend, adapters, and telemetry exporter are components inside that process. [Visual diagram](c4-containers.html) · [System context](c4-context.md) · [Core components](core-engine.md)

```mermaid
C4Container
  title Signet wallet containers
  System_Ext(agent, "Agent runtime", "Signs requests for the connected DID")
  System_Ext(ui, "Owner interface", "Pairs agents and approves operations")
  System_Boundary(signet, "Owner-controlled wallet") {
    Container(core, "Signet core", "Rust process", "Enforces grants and executes capabilities")
    ContainerDb(store, "Policy state", "SQLite", "Agents, grants, tasks, nonces and digest pins")
    ContainerDb(files, "Custody and connector files", "Owner-only filesystem", "Encrypted vault and installed manifest files")
  }
  System_Ext(provider, "Provider service", "Executes the authorized provider operation")
  System_Ext(collector, "Telemetry backend", "Stores wallet security signals")
  Rel(agent, core, "Invokes and collects tasks", "Signed A2A over HTTPS")
  Rel(ui, core, "Administers accounts and approvals", "Loopback HTTP")
  Rel(core, store, "Checks grants and records task state", "SQL transactions")
  Rel(core, files, "Uses sealed credentials and reads pinned definitions", "Local files")
  Rel(core, provider, "Executes a reviewed operation", "REST or MCP over HTTPS")
  Rel(core, collector, "Exports security events and traces", "OTLP")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

The wallet directory holds `policy.sqlite`, `wallet.age`, and digest-named connector files. Grants reference a credential handle and pin the reviewed manifest for declarative operations. A caller receives only the projected result or a bounded artifact. The owner’s provider credential stays under wallet custody. [SQLite schema](../../migrations/001_wallet.sql) · [Manifest installation](../../src/manifests.rs) · [Execution and handoff](c4-dynamic-credential-use.md)
