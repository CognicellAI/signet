# Signet core engine

**Implementation reference.** This page is for wallet implementers and manifest authors. The wallet runs as one Rust process. Its public agent interface is signed A2A. Its local owner interface manages packs, accounts, pairing, grants, and approvals. [System context](c4-context.md) · [Container view](c4-containers.md) · [Runtime flow](c4-dynamic-credential-use.md)

[ADR-0020](../decisions/0020-provider-network-trust.md) adds account-scoped HTTPS transport for private providers. The wallet checks the IP pins before dispatch, custody checks the bound transport before authentication, and egress rechecks origin and revocation before sending. Cedar remains authoritative for the operation.

## Inside the wallet

| Boundary | Responsibility | Implementation |
|---|---|---|
| Inbound transport | The public listener accepts A2A 1.0 JSON-RPC requests (`GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`) authenticated with `Authorization: Bearer <request-proof+jwt>` and normalizes safe binary64 whole-number floats for declared integer fields. `SendStreamingMessage` closes on `TASK_STATE_AUTH_REQUIRED` as well as terminal states; `SubscribeToTask` streams until terminal state. The loopback listener serves the headless owner API (including `/agents/{did}/operation-listings`), OAuth callback, events, and metrics. | [A2A](../../src/a2a.rs) · [Discovery](../../src/discovery.rs) · [Owner API](../../src/owner.rs) · [OAuth](../../src/oauth.rs) |
| Wallet service and policy store | Verify identity and request integrity, detect replay, recover an existing task on identical retry, enforce the local decision, request approval, and reserve quota or spend before dispatch. The store tracks per-agent `operation_listings` and checks the installed manifest digest against the grant. | [Runtime](../../src/runtime.rs) · [Policy](../../src/policy.rs) · [Manifest store](../../src/manifests.rs) |
| Policy decision point | Embedded Cedar selects one grant and evaluates the permit, forbids and bounds on an immutable snapshot. The wallet calls an optional AuthZEN veto only after local allow and rechecks the snapshot before reservation. | [Policy evaluator](../../src/pdp.rs) · [ADR-0019](../decisions/0019-authoritative-pdp.md) · [Policy guide](../operations/wallet-policy.md) |
| Capability adapter and egress client | A wallet-executed adapter constructs the approved provider operation, which can use HTTP or MCP. A declarative manifest pins limits and output fields. A target-enforced adapter can instead mint a bounded artifact for the caller to redeem directly. S3 signing, plus the original compiled GitHub and Stripe adapters, remain available. | [Providers](../../src/providers/mod.rs) · [Declarative executor](../../src/providers/declarative/mod.rs) · [MCP session transport](../../src/providers/declarative/mcp.rs) |
| Custody backend | Local custody signs proofs and artifacts and keeps provider credentials encrypted at rest. For HTTP authentication it injects credentials into requests sent to the authorized origin. OAuth access-token refresh is serialized for the account. | [Custody](../../src/custody.rs) · [HTTP authentication](../../src/http_auth.rs) · [Vault](../../src/vault.rs) |
| Telemetry sink | Exports wallet decisions and perimeter events to an external collector and serves a bounded recent-event view. The wallet’s task state supports authorization and continuation. Long-term telemetry retention belongs to the backend. | [Telemetry](../../src/telemetry.rs) · [Observability decision](../decisions/0008-wallet-security-observability.md) |

## Installing and executing a manifest

The optional `signet-import` CLI inventories OpenAPI documents or MCP catalogs and publishes reviewed operations as a pack. An author reviews its inputs, grant bounds, output projection, and provider origin. The owner installs a pack with the CLI or the loopback owner API and separately authorizes an agent. Live installs publish an additive registry snapshot after the SQLite transaction commits. Each invocation retains its snapshot through dispatch. The wallet checks the digest of the installed definition during evaluation and again at dispatch. A changed contract requires a new version. [Pack lifecycle](c4-dynamic-manifest-pack.md) · [Atomic installation decision](../decisions/0014-manifest-pack-installation.md) · [Manifest guide](../../packs/README.md) · [ADR-0009](../decisions/0009-declarative-capability-manifests.md)

The provider connection and the agent connection serve different purposes. In the verified Linear flow, the hosted agent signed a direct A2A request. The wallet opened an authenticated MCP session with Linear, validated the declared result fields, and returned the issue ID. Owner approval applied to the subsequent read. [Execution evidence](../operations/acceptance.md#declarative-manifests-on-main)

## Caller discovery & SDK adapters (Implemented on main)

Paired callers discover eligible operations and schemas at runtime through signed `GetExtendedAgentCard` (`urn:signet:operation-discovery:v1`) without preloading provider schemas in the application. The Python [`signet-client`](../../sdk/python/README.md) package delegates `did:webvh` and card verification to `signet-core`, pairs with pluggable `ProofSigner` / `A2aTransport` seams (`LocalKeySigner`, `SignetCliSigner`, `HttpProofSigner`, or outbound gateways), and backs runtime adapters for [Google ADK](../../adapters/google_adk/signet_adk/__init__.py) and [LangChain](../../adapters/langchain/signet_peer/__init__.py). [ADR-0012](../decisions/0012-authenticated-operation-discovery.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [Acceptance evidence](../operations/acceptance.md#sdk-and-runtime-interoperability)

## Proposed & experimental extensions

[Local MCP bridge](../experimental/local-mcp-bridge.md)
