# Signet architecture decision records

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-implementation-decisions.md) | Record Signet implementation decisions in ADRs | Accepted |
| [0002](0002-first-gateway-mcp-integration.md) | Use a DID-enabled outbound gateway for the first signed MCP integration (historical v2 note) | Superseded by [0007](0007-a2a-wallet-agent-architecture.md) / [0011](0011-a2a-wallet-ingress-and-provider-transports.md) |
| [0003](0003-mvp-wallet-stack.md) | Package the MVP wallet as one Rust service with SQLite and local custody | Superseded in part by [0005](0005-api-driven-headless-architecture.md) |
| [0004](0004-offline-wallet-transfer.md) | Transfer a stopped software wallet in an encrypted bundle | Accepted · implemented (`tests/wallet.rs` portability cases) |
| [0005](0005-api-driven-headless-architecture.md) | Make Signet headless and API-driven with separated core, custody, and adapter seams | Accepted (refined by [0007](0007-a2a-wallet-agent-architecture.md)) |
| [0006](0006-access-requests-and-task-continuation.md) | Request wallet access during an agent task and continue it after approval | Superseded by [0007](0007-a2a-wallet-agent-architecture.md) |
| [0007](0007-a2a-wallet-agent-architecture.md) | A2A 1.0 Deterministic Wallet Agent Architecture | Accepted |
| [0008](0008-wallet-security-observability.md) | Export wallet security decisions through OpenTelemetry | Accepted |
| [0009](0009-declarative-capability-manifests.md) | Declarative Capability Manifests and Generic HTTP Custody | Superseded in part by [0019](0019-authoritative-pdp.md) |
| [0010](0010-pluggable-pep-pdp-boundary.md) | Pluggable PEP/PDP Authorization Boundary (`PolicyDecisionPoint`) | Superseded by [0019](0019-authoritative-pdp.md) |
| [0011](0011-a2a-wallet-ingress-and-provider-transports.md) | Use A2A for agent calls to Signet and defer the experimental local MCP bridge | Accepted |
| [0012](0012-authenticated-operation-discovery.md) | Discover caller-specific operations through a signed A2A extended card | Accepted |
| [0013](0013-python-sdk-and-a2a-interoperability.md) | Python Client SDK, Wire Normalization, and Runtime Adapter Seam | Accepted |
| [0014](0014-manifest-pack-installation.md) | Install manifest packs atomically and publish additive registry snapshots | Accepted · [PR #11](https://github.com/CognicellAI/signet/pull/11) |
| [0015](0015-rfc9421-http-message-signatures.md) | Adopt RFC 9421 + RFC 9530 as the primary `/a2a` proof profile | Accepted |
| [0016](0016-mcp-revisions-and-inspection-summaries.md) | Support live MCP revisions (`2025-03-26`, `2025-06-18`) and plain-language inspection summaries | Accepted · [PR #49](https://github.com/CognicellAI/signet/pull/49) |
| [0018](0018-size-optimized-release-profile.md) | Size-optimize the release profile | Proposed |
| [0019](0019-authoritative-pdp.md) | One local Cedar policy decision point | Accepted |
| [0020](0020-provider-network-trust.md) | Owner-controlled provider network trust | Accepted |
| [0021](0021-standing-delegation.md) | Explicit standing delegation | Accepted |
| [0022](0022-signed-decisions.md) | Relay consent through untrusted bridges | Proposed · implementation under test |
| [0023](0023-provider-packs-only.md) | Provider operations come from installed packs | Accepted for development |
| [0024](0024-reviewed-operator-plans.md) | Review one authorization change at a time | Accepted for development |
| [0025](0025-local-unix-socket-transports.md) | Unix domain sockets for local wallet management and isolated bridges | Accepted |

The [v3 proposal](../v3-a2a-wallet-agent-proposal.md) and [A2A wire contract](../contracts/a2a-v1.md) define the architecture and delivery gates. The [delegated-use contract](../../delegated-use.md) defines behavior shared by implementations.
