# Signet architecture decision records

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-implementation-decisions.md) | Record Signet implementation decisions in ADRs | Accepted |
| [0002](0002-first-kennelams-mcp-integration.md) | Use a DID-enabled KennelAMS agent for the first signed MCP integration | Proposed |
| [0003](0003-mvp-wallet-stack.md) | Package the MVP wallet as one Rust service with SQLite and local custody | Superseded in part by [0005](0005-api-driven-headless-architecture.md) |
| [0004](0004-offline-wallet-transfer.md) | Transfer a stopped software wallet in an encrypted bundle | Proposed |
| [0005](0005-api-driven-headless-architecture.md) | Make Signet headless and API-driven with separated core, custody, and adapter seams | Accepted |
| [0006](0006-access-requests-and-task-continuation.md) | Request wallet access during an agent task and continue it after approval | Accepted |

The [v2 proposal](../../README.md) defines the architecture and delivery gates. The [delegated-use contract](../../delegated-use.md) defines behavior shared by implementations.
