# ADR-0011 · Use A2A for agent calls to Signet

**Accepted · 5 December 2026** · Refines [ADR-0007](0007-a2a-wallet-agent-architecture.md) and [ADR-0009](0009-declarative-capability-manifests.md).

## Decision

An agent calls the wallet directly over signed A2A. The wallet enforces the owner’s grant or pauses the task for approval. For a wallet-executed operation, the installed connector defines how Signet calls the provider. A provider may offer an HTTP API or a remote MCP tool. Choosing MCP for this outbound call leaves the agent-facing interface and grant semantics unchanged.

The optional local stdio MCP bridge has experimental status. Work to promote it to a supported client integration is deferred. The normal wallet build instructions, architecture diagrams, and live acceptance path assume an A2A caller. The bridge prototype, its limits, and its local test live in a separate [experimental note](../experimental/local-mcp-bridge.md).

## Rationale and consequences

Making the bridge a prerequisite would add another process, local identity configuration, and an extra translation to clients that already speak A2A. Making provider-side MCP experimental as well would misstate the implementation. The staging agent invoked Signet over A2A, and Signet successfully created and read a Linear issue through Linear’s MCP service using the owner’s OAuth credential. These are independent protocol choices at opposite ends of the wallet. [Verified execution and app handoff](../operations/acceptance.md#declarative-connectors-on-main)
