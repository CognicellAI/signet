# ADR-0002 · Use a DID-enabled outbound gateway for the first signed MCP integration

**Proposed (superseded by [ADR-0007](0007-a2a-wallet-agent-architecture.md) and [ADR-0011](0011-a2a-wallet-ingress-and-provider-transports.md)) · 2 December 2026**

## Decision

For a Signet-enabled MCP Connection in the v2 prototype, request the signature inside an **outbound gateway processor’s `ExtMcp.CheckRequest`**, immediately after policy authorization returns a durably allowed attempt and before the processor returns `Pass` to Agentgateway. Perform the private-key operation in an **external DID identity service**, which owns the agent’s DID authentication key. This is the first point with all three inputs together: the platform-authorized agent binding, the resolved native tool and arguments, and the admission decision. A later gateway check can still deny dispatch.

The first operation was posting an approved comment to one GitHub issue through Signet’s v2 endpoint. Alice enrolls the agent using its Agent Card and a fresh challenge, connects the provider credential to Signet, and approves a grant. The ordinary MCP call uses a fresh signed v2 intent. The enrollment challenge, platform tool admission, and Alice’s wallet grant each serve a distinct purpose. [Signet contract](../../delegated-use.md#enrollment-and-grant-approval)

## Traced call path (v2 gateway architecture)

1. **Agent runtime → Agentgateway.** The workload-authenticated MCP client sends the tool call to the Connection-specific `/mcp/{connectionId}` route. Its trusted-context interceptor overwrites per-call headers from protected runtime state, including the runtime agent, revision, effective scope, and MCP server identity.
2. **Route authorization → Connection Service.** Agentgateway validates the workload JWT and supplies route identity and runtime context to an external authorization hook (`/ext-authz`). The lookup matches the runtime agent and revision, organization, tenant, effective scope, definition, and current credential and authorization generations. On governed routes the returned grant header identifies the logical agent, target, policy revision, and permitted tools.
3. **Resolved `tools/call` → Outbound processor.** On a governed backend, Agentgateway resolves one target and its native tool name, sends the serialized MCP `params` and gateway-derived metadata to `CheckRequest`, checks the target and scope, passes `name` and `arguments` to policy admission, and returns `Pass` with the attempt ID in a per-request header mutation. Signet requires a DID-verifiable JWS.
4. **Backend authorization → remote MCP server.** Native MCP authorization and the backend Connection Service check remain on the dispatch path before releasing connector-facing credentials. Agentgateway strips internal context and sends Streamable HTTP to the configured TLS destination.

## Implementation by system

| System | Change for the first call |
|---|---|
| Control plane & Connection Service | Add an opt-in signing profile to the governed Connection/Binding projection. Pin the destination and wallet DID, bind the wallet grant reference to the logical agent and Binding, and map each native tool to a versioned Signet operation and argument schema. |
| Agentgateway configuration | Use the fail-closed `tools/call` hook. Reserve a per-call HTTP header (`Signet-Intent`), strip caller-supplied copies, and allow only the processor’s replacement to reach the pinned wallet. Enforce transport size limits, prevent forwarding on redirect or to another target, and redact the header from logs and traces. |
| Outbound processor | After durable allow, use the trusted profile and admitted logical agent, target, native operation and typed arguments to request the JWS. Return the proof alongside the attempt header on `Pass`, preserving the original MCP arguments. Fail closed on missing context, signing failure, or an oversized proof. |
| External identity signer | Provide a private, workload-authenticated, purpose-scoped signing operation that verifies processor authority, selects the agent’s active authentication key inside custody, and constructs the protected JWS input. |
| Signet | Specify the MCP carrier, maximum intent size and shared test vectors. Verify `typ`, `alg`, `kid`, signature, enrolled issuer, exact wallet audience, grant reference, versioned operation, typed arguments, timestamps and unique `jti` under the [delegated-use contract](../../delegated-use.md#one-invocation). |
| Agent runtime and provider | Use a generic workload-authenticated MCP client and trusted-context interceptor. GitHub receives an ordinary authenticated API request from Signet with zero Signet-specific runtime API or provider extension. |
