# Counterseal

A portable agent wallet and connector protocol for delegated credential use.

**Open-source ecosystem proposal · 1 December 2026 · Draft for product and architecture review**

An owner should be able to say, “This agent may use this credential through this connector, for these operations, until this date.” The agent can run anywhere. The connector can be operated by someone else. The owner can revoke that permission or move the wallet to another host.

We propose **two independently deployable products and one public contract**. The wallet holds credentials and grants. The connector performs provider operations. The delegated-use contract lets the wallet verify who requested an operation, who will execute it, and what the owner approved. A host that already has an agent DID and signer implements the contract with its existing key custody.

## Architecture views

| View | Question it answers | Open |
|---|---|---|
| C4 system context | Who owns the credential, requests its use, authorizes it and performs the action? | [Diagram](docs/architecture/c4-context.html) · [Mermaid and explanation](docs/architecture/c4-context.md) |
| C4 containers | Where do grants and secrets live, and which process may exercise custody? | [Diagram](docs/architecture/c4-containers.html) · [Mermaid and explanation](docs/architecture/c4-containers.md) |
| C4 dynamic view | How does one agent-signed intent become one authorized provider operation? | [Diagram](docs/architecture/c4-dynamic-credential-use.html) · [Mermaid and explanation](docs/architecture/c4-dynamic-credential-use.md) |

The [delegated-use contract](delegated-use.md) defines enrollment, grant semantics, request verification, failure handling, and host integration.

## What to build

| Deliverable | Responsibilities | Who operates or consumes it |
|---|---|---|
| **Wallet application** | Serve the owner UI and authorization API. Create or connect wallets, enroll identities, manage accounts and grants, authorize issuance, show audit receipts, export and restore. | An individual or organization can self-host it. A hosted operator runs the same open-source core. |
| **Connector framework and reference connector** | Provide the tool endpoint, wallet client, connector authentication, and result handling. A provider adapter maps a versioned operation and its arguments to the provider’s API and its authorization model. | Independent developers implement adapters. A provider, wallet owner, or third party can operate a connector. |
| **Delegated-use specification and conformance suite** | Publish the signed intent, grant matching rules, provider authorization profiles, error behavior and interoperability fixtures. Version the spec separately from any SDK. | Agent hosts, wallet implementers, and connector authors. |
| **Signer integration** | Adapt an existing local or managed signer to the contract. Publish example integrations and test vectors. | The agent host protects the key and decides which agent can request a signature. |

MCP is an optional tool interface at the connector. The first reference connector exposes remote MCP tools. Its server-to-server authorization call uses the wallet API. A wallet MCP interface may later expose direct wallet actions such as requesting a grant or presenting a credential. The connector-driven path works without it. A new adapter is needed where provider APIs or permission semantics differ; multiple providers implementing the same API may use one adapter.

## Authority and trust

| Party | Owns the decision |
|---|---|
| Owner or authorized organization administrator | Which credential may be used, by which agent, through which connector, within what limits. |
| Agent host | Which enrolled key signs a given agent’s intent. A local runtime or managed platform may additionally restrict which tools its agents can invoke. |
| Wallet | Whether the **specific request** satisfies current owner policy. It authenticates the connector independently of the agent proof. |
| Connector | How to perform an authorized operation and return its result. It must execute the same operation and arguments that the wallet approved. |
| Provider or credential verifier | Whether to accept the issued authorization or presentation. Provider permissions and verifier trust policies remain authoritative within their systems. |

The wallet sees the authorization inputs necessary to make a decision. The connector handles provider responses and returns them to the agent. For a verifiable presentation, the wallet necessarily handles the claims it signs or discloses. Audit records contain identifiers, decision, operation, and timing. Credential bodies, reusable tokens, provider responses, and raw tool arguments stay out of routine audit logs.

## Build versus adopt

**Use OpenVTC’s Verifiable Trust Agent (VTA) as the first custody backend. Own the delegated-use contract, wallet policy, owner experience, and connector framework.** This is a prototype decision. A permanent dependency decision follows the acceptance tests below. The reviewed baseline is the Apache-2.0-licensed VTI Fig-R1 release. [Release](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/VTI-Fig-R1) · [License](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/LICENSE)

| Released capability | How the prototype uses it |
|---|---|
| Authenticated VTA operations, key custody and holder-signed presentations | Keep long-lived keys at the custody boundary. Evaluate presentation to a specific verifier as a second credential class. [Presentation operation](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/05-design-notes/vti-credential-architecture.md#presentation-the-holders-client-carries-vaultcredentialspresent01) |
| External-account binding and S3-compatible presigning | Use a method-, object- and time-limited authorization as the first provider profile. The release lists generic static-secret and OAuth private-key JWT drivers as unsupported. [External accounts](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/external-accounts.md) |
| Local MCP bridge | Useful for experiments under its configured identity. Its stdio or loopback listener and secret-release tool are unsuitable as the shared public connector interface. [VTA MCP bridge](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/vta-mcp.md) |
| Encrypted VTA backup and restore | Combine VTA recovery with wallet policy export and revocation continuity. Rehearse both as one owner journey. [Recovery guide](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/backup-restore.md) |

**The architectural gap is dual-party authorization.** A released VTA external-account binding names one consumer. Our wallet must verify the originating agent and the executing connector independently. In the prototype, only the wallet’s custody adapter holds the VTA consumer identity for the account. The VTA seals its issuance response to that identity. After checking the grant, the wallet opens the response and delivers the bounded authorization to the authenticated connector. A connector receives neither that VTA identity nor a direct binding that would let it mint fresh authority. The connector can still exercise any bearer capability already issued until provider expiry or withdrawal. [Binding model](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/vta-external/src/model.rs) · [External-account issuance](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/external-accounts.md)

## Portability and operating model

An owner can **create** a hosted or self-hosted wallet, **restore** a compatible export, or **connect** an existing custodian that implements the required operations. Connection leaves keys at that custodian. Enrollment proves control and establishes which credential handles and operations the wallet may use. A provider or wallet that lacks a compatible interface requires an adapter or re-enrollment.

A versioned, encrypted export should carry owner identity references, agent and connector bindings, grants, revocations, credential descriptors and issuer metadata. An inventory classifies each item as transferable, recoverable through its custodian, or requiring reconnection or reissuance. The VTA can restore held credentials and identity, but internal signing keys stay on their original host. External-account secret material must be supplied again and the account probed. Preserve these limits in the UI. [VTA restore exclusions](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/backup-restore.md) · [External-account recovery](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/docs/02-vta/external-accounts.md#backup-and-restore)

For a planned move, pause issuance, reconcile in-flight decisions, transfer the latest policy and revocation state, rebind the endpoint, and disable the original issuer’s access to custody. Verify the destination with a fresh authorized request and a revoked request. If freshness after disaster recovery cannot be established, restore old grants as inactive and require owner confirmation. A usable cross-vendor export requires a successful import and enforcement test by a second implementation.

## Implementation and decision gates

1. **Contract first.** Publish the operation vocabulary, signing and connector-authentication profile, migration format, and positive and negative test vectors. Select a canonical signed representation before claiming wire compatibility.
2. **Smallest vertical slice.** Build the owner grant screen, wallet authorization API and private VTA adapter, then one independently running connector and one existing signer integration. Demonstrate enrollment, approval, provider execution, denial, and revocation.
3. **Prove generality.** Exercise a provider-scoped authorization and a holder-signed presentation for a named verifier. The same grant contract must express both while each provider or verifier enforces its own semantics.
4. **Prove independent operation.** Repeat with a second host or independently implemented connector. Move hosted to self-hosted, retain current grants and revocations, and remove the first host’s ability to issue.
5. **Decide the backend.** Adopt the VTA long term if the gates pass without a permanent fork, a connector bypass, or an unmanageable operational dependency. Compare operator effort, recovery success, upgrade compatibility, and latency against a thinner custody adapter backed by established KMS and OAuth libraries. Revisit only the backend if the VTA fails that comparison.

**Status:** The cited VTA features and KennelAMS dev identity evidence have upstream records. The combined ecosystem, proof profile, non-bypass guarantee, migration procedure, and cross-vendor tests are proposed and unverified.
