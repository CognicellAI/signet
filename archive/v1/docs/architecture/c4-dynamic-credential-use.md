# Dynamic view of delegated credential use

**Proposed · For signer, connector and wallet implementers.** This success path begins after enrollment, owner approval and challenge acquisition. Setup and refusal conditions are specified in the [contract](../../delegated-use.md). [Visual diagram](c4-dynamic-credential-use.html) · [Proposal](../../README.md)

```mermaid
C4Dynamic
  title Exercising one delegated credential
  System_Ext(host, "Agent host", "Protects the enrolled signing key")
  System_Ext(connector, "Connector", "Calls the provider")
  System(wallet, "Portable wallet", "Checks the grant and issues authorization")
  System_Ext(provider, "Provider or verifier", "Accepts or rejects the operation")
  Rel(host, connector, "Sends signed operation", "Tool call")
  Rel(connector, wallet, "Authenticates and submits intent", "HTTPS")
  Rel(wallet, connector, "Returns bounded authority after grant check", "HTTPS response")
  Rel(connector, provider, "Exercises authorized operation", "Provider protocol")
  Rel(provider, connector, "Returns outcome", "Provider response")
  Rel(connector, host, "Returns tool result", "Tool response")
  UpdateLayoutConfig($c4ShapeInRow="4", $c4BoundaryInRow="1")
```

1. The existing agent signer binds the operation to its wallet, connector, resource, arguments, challenge and expiry.
2. The connector authenticates itself and preserves the envelope when calling the wallet.
3. The wallet verifies both parties, consumes the challenge, checks current policy, and uses its private custody path. It returns only the approved authorization.
4. The connector constructs the corresponding provider operation. Where the provider accepts a bearer capability, delivery to the connector does not prevent subsequent copying during its validity period.
5. The provider enforces its own permissions and returns the outcome to the connector.
6. The connector returns the tool result. Failures prior to authorization terminate without a provider call. The wallet records issuance; only provider evidence can establish successful execution.
