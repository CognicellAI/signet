# Delegated credential use

**Draft contract · For agent-host, wallet, and connector implementers.** These are semantic requirements for a prototype. Wire fields, algorithms, registration endpoints and error codes require a published version and interoperability fixtures. [Proposal](README.md) · [Runtime view](docs/architecture/c4-dynamic-credential-use.md)

## Enrollment and grant approval

1. The owner establishes or connects a wallet and authenticates as an administrator for that owner. Connecting a credential records a wallet-local reference, its custodian, supported operations, and any provider-imposed limits. Establish provider consent through the provider’s supported mechanism.
2. The owner selects an agent to pair. Its host proves control of the DID authentication key with a wallet- and session-bound enrollment challenge. The owner confirms the identity out of band or through the authenticated setup session. Enrollment alone authorizes no credential use.
3. Register the connector as a distinct service principal. Verify its key, register its operation manifest and pin its identity and supported versions. One candidate for the prototype is connector mTLS with a certificate bound to the registered principal. Connector authentication and the agent signature prove different facts.
4. The owner approves a grant with an effective scope and expiry. Display the verified agent, actual connector operator, credential, permitted operation, target restrictions, and any disclosure. Name and icon are descriptive. The stored identities determine access.

| Record | Proposed minimum |
|---|---|
| Grant | Owner and wallet IDs, grant ID and version, agent DID, connector principal, credential reference, allowed versioned operations, resource or verifier constraints, validity interval and status. |
| Agent intent | Profile version, wallet audience, connector principal, agent key reference, credential or grant reference, operation and its security-relevant typed arguments, request ID, wallet challenge, issue time and expiry. The signature covers all these values. |
| Authorization decision | Request ID, verified agent and connector, matched grant version, decision time, outcome and bounded authorization type or refusal. An authorization can be a short-lived provider capability, scoped token, or audience-bound proof. |

The agent host signs an immutable envelope carried through the connector. Signing only the outer MCP HTTP request would bind the wrong hop when a connector makes a new request to the wallet. The wallet must independently derive or validate the resource, action and intended recipient from the signed operation schema. A connector cannot substitute its own interpretation or widen scope through mutable parameters. Specify canonical bytes, supported key resolution and rotation, allowed algorithms, clock bounds, replay storage and negative fixtures before stabilizing v1. [MCP HTTP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) · [HTTP signature coverage considerations](https://www.rfc-editor.org/rfc/rfc9421.html)

## One invocation

The host obtains a short-lived challenge through the connector and signs the intent for that wallet and connector. The connector authenticates the incoming tool session, preserves the envelope, authenticates itself to the wallet and submits it. Outer HTTP credentials remain audience-specific. The wallet verifies proof of key control, signer status, connector identity, challenge freshness and the matching active grant. It also intersects requested scope with what the custodian and provider can enforce.

Use a consistent decision boundary for challenge consumption and the grant version. Serialize competing authorization and revocation decisions for the same grant. Deny new issuance after revocation commits. Persist an issuance decision before calling custody; if dispatch was delayed or its outcome is unknown, recheck the current grant before retry or delivery. Use an idempotent custody operation where available. Otherwise surface uncertainty and reconcile before releasing another authorization. The connector uses a separate provider idempotency key when supported. An issuance receipt alone does not establish that the provider performed the action.

Deliver the authorization only to the registered connector over its authenticated channel. It executes the bound operation or submits the presentation to the named verifier, then returns the provider result to the host. Wallet status should distinguish permission granted, authorization issued, and provider outcome if an authenticated receipt exists. Revocation can prevent future issuance; previously delivered access expires or is revoked under the provider’s rules.

## Credential classes and trust limits

| Input | Allowed outcome | Constraint to demonstrate |
|---|---|---|
| Provider account capable of issuing restricted access | A short-lived authorization limited to the intended operation and target | The provider rejects use outside that scope. Cap its lifetime at the shorter of the grant’s remaining lifetime and the provider limit. |
| Holder-bound verifiable credential | A presentation for an intended verifier and fresh verifier challenge | Apply the owner’s claim-disclosure policy; the verifier checks the holder, issuer, challenge and status according to its trust policy. Keep the verifier’s challenge distinct from the wallet’s anti-replay challenge. |
| Broad static secret or broad bearer token | Unsupported for release to independent connectors when the requested grant is narrower | A future trusted execution adapter could retain the secret and make only the approved provider call. Document its trust boundary before admitting that profile. |

## Standalone and KennelAMS integration

A standalone host can enroll its existing DID, keep its private key in its own keystore, and sign in the tool transport layer after resolving the final operation. An SDK may package the exchange. Third-party hosts may implement the published contract directly. Any host sharing one signing identity across agents can exercise only grants for that shared identity.

For KennelAMS, the externally configured MCP Connection points to the **connector**. Cognition invokes the connector through the existing Agentgateway. The platform verifies trusted runtime context and the current Tenant, Agent, Connection, Binding and tool. The proposed integration lets the managed signer sign the final wallet intent for that verified Agent, with the connector identity and wallet audience bound into it. Agentgateway supplies the connector-facing authentication and sends the signed intent. The wallet authenticates the connector on its separate wallet-facing call. Each system enforces its own authority.

The dev AGS record verifies managed DID discovery and a fresh challenge proof. It does not establish this outbound signing profile, replay binding or end-to-end wallet interoperability. Wallet ownership, authorization and credential custody remain independent of KennelAMS. [Dev identity evidence](https://github.com/CognicellAI/Kennel/blob/37f486f84e7f4a2ac0a91c7156f404c46a16cb3d/docs/operations/ags-agent-card-discovery-dev.md) · [KennelAMS runtime path](https://github.com/CognicellAI/Kennel/blob/493387ae5bda3c60752b170c56383fbf957cddfd/docs/architecture/18-self-service-mcp-connections.md#runtime-path)

## Conformance evidence required

| Test | Pass condition |
|---|---|
| Two agents, one connector | Only the agent named by the grant obtains an authorization. |
| One agent, two connectors | The other connector cannot redeem or redirect the signed intent, even if both offer the same tool. |
| Tampering and replay | Changed audience, operation, target, arguments, recipient, expired intent or simultaneous reuse of a nonce all fail. At most one original request wins. |
| Revocation and rotation | Disabling a grant, connector, or signing key blocks fresh issuance. Verify concurrent revoke/use ordering and the bounded lifetime of outstanding authorizations. |
| Custody isolation | A connector with a valid service identity cannot mint directly at the VTA, exercise the wallet’s VTA consumer identity, or read another owner’s material. |
| Failure and recovery | Custody timeouts and duplicate requests produce an auditable outcome without duplicate provider mutations. An unavailable policy store fails closed. |
| Host and vendor exit | After migration, the independent agent still succeeds, a revoked principal still fails, and the old host cannot issue. Reject stale restores or require grant reconfirmation. |
