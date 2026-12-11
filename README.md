# Signet architecture decision records

## Watch a wallet govern a call

https://github.com/user-attachments/assets/65eafed7-f9b2-4387-844c-28f5cdc3acee

*Anatomy of a bounded call* — one A2A 1.0 invocation followed at the protocol layer: `did:webvh` identities, RFC 9421 content-bound proofs over exact bytes, grant math and fail-closed Rego, reserve-before-dispatch metering, projected responses, idempotent retries, the deterministic 403, and the 5-Ws audit trail. Every fragment verbatim from a recorded wallet trace. A 64-second overview for decision makers lives on the [videos page](https://cognicellai.github.io/signet/videos/).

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
| [0009](0009-declarative-capability-manifests.md) | Declarative Capability Manifests and Generic HTTP Custody | Accepted |
| [0010](0010-pluggable-pep-pdp-boundary.md) | Pluggable PEP/PDP Authorization Boundary (`PolicyDecisionPoint`) | Accepted |
| [0011](0011-a2a-wallet-ingress-and-provider-transports.md) | Use A2A for agent calls to Signet and defer the experimental local MCP bridge | Accepted |
| [0012](0012-authenticated-operation-discovery.md) | Discover caller-specific operations through a signed A2A extended card | Accepted |
| [0013](0013-python-sdk-and-a2a-interoperability.md) | Python Client SDK, Wire Normalization, and Runtime Adapter Seam | Accepted |
| [0014](0014-manifest-pack-installation.md) | Install manifest packs atomically and publish additive registry snapshots | Accepted · [PR #11](https://github.com/CognicellAI/signet/pull/11) |
| [0015](0015-rfc9421-http-message-signatures.md) | Adopt RFC 9421 + RFC 9530 as the primary `/a2a` proof profile | Accepted |
| [0016](0016-mcp-revisions-and-inspection-summaries.md) | Support live MCP revisions (`2025-03-26`, `2025-06-18`) and plain-language inspection summaries | Accepted · [PR #49](https://github.com/CognicellAI/signet/pull/49) |
| [0018](0018-size-optimized-release-profile.md) | Size-optimize the release profile | Proposed |

The [v3 proposal](../v3-a2a-wallet-agent-proposal.md) and [A2A wire contract](../contracts/a2a-v1.md) define the architecture and delivery gates. The [delegated-use contract](../../delegated-use.md) defines behavior shared by implementations.
