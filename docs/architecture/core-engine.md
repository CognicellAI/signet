# Signet core engine

**Implemented on main.** This reference is for wallet implementers and connector authors. The wallet runs as one Rust process. Its public agent interface is signed A2A. Its local owner interface manages accounts, pairing, grants, and approvals. [System context](c4-context.md) · [Container view](c4-containers.md) · [Runtime flow](c4-dynamic-credential-use.md)

## Inside the wallet

| Boundary | Responsibility | Implementation |
|---|---|---|
| Inbound transport | The public listener accepts A2A JSON-RPC requests and signed agent proofs. The loopback listener serves the headless owner API, OAuth callback, events, and metrics. | [A2A](../../src/a2a.rs) · [Owner API](../../src/owner.rs) · [OAuth](../../src/oauth.rs) |
| Wallet service and policy store | Verify identity and request integrity, detect replay, recover an existing task on identical retry, enforce grants, request approval, and reserve quota or spend before dispatch. The store checks the installed manifest digest against the grant. | [Runtime](../../src/runtime.rs) · [Policy](../../src/policy.rs) · [Manifest store](../../src/manifests.rs) |
| Capability adapter and egress client | A wallet-executed adapter constructs the approved provider operation, which can use HTTP or MCP. A declarative manifest pins limits and output fields. A target-enforced adapter can instead mint a bounded artifact for the caller to redeem directly. S3 signing, plus the original compiled GitHub and Stripe adapters, remain available. | [Providers](../../src/providers/mod.rs) · [Declarative executor](../../src/providers/declarative/mod.rs) · [MCP session transport](../../src/providers/declarative/mcp.rs) |
| Custody backend | Local custody signs proofs and artifacts and keeps provider credentials encrypted at rest. For HTTP authentication it injects credentials into requests sent to the authorized origin. OAuth access-token refresh is serialized for the account. | [Custody](../../src/custody.rs) · [HTTP authentication](../../src/http_auth.rs) · [Vault](../../src/vault.rs) |
| Telemetry sink | Exports wallet decisions and perimeter events to an external collector and serves a bounded recent-event view. The wallet’s task state supports authorization and continuation. Long-term telemetry retention belongs to the backend. | [Telemetry](../../src/telemetry.rs) · [Observability decision](../decisions/0008-wallet-security-observability.md) |

## Installing and executing a connector

The optional authoring CLI drafts one operation from an OpenAPI document or an MCP catalog. An author reviews its inputs, grant bounds, output projection, and provider origin. The owner installs that definition in a stopped wallet and separately authorizes an agent. The wallet checks the digest of the installed definition during evaluation and again at dispatch. A changed contract requires a new version. [Connector guide](../../examples/connectors/README.md) · [ADR-0009](../decisions/0009-declarative-capability-manifests.md)

The provider connection and the agent connection serve different purposes. In the verified Linear flow, the hosted agent signed a direct A2A request. The wallet opened an authenticated MCP session with Linear, validated the declared result fields, and returned the issue ID. Owner approval applied to the subsequent read. [Execution evidence](../operations/acceptance.md#declarative-connectors-on-main)

## Proposed extensions

The wallet builds a caller-specific operation catalog on authenticated A2A discovery. The configurable policy decision point and distributed connector packs have their own proposals. Current grant enforcement lives in the wallet service, policy store, and adapters. [Policy decision proposal](../decisions/0010-pluggable-pep-pdp-boundary.md) · [Authenticated discovery](../proposals/authenticated-a2a-operation-discovery.md) · [Connector packs](../experimental/scalable-connector-packs.md)
