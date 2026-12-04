# System context

**Proposed · For owners, integrators and architects.** This view centers on the portable wallet. Agent hosts, connector operators and service providers can be independent organizations. [Visual diagram](c4-context.html) · [Proposal](../../README.md) · [Containers](c4-containers.md)

```mermaid
C4Context
  title System context for the portable agent wallet
  Person(owner, "Wallet owner", "Controls credential use")
  System(wallet, "Portable wallet", "Authorizes delegated credential use")
  System_Ext(host, "Agent host", "Runs the agent and controls its signer")
  System_Ext(connector, "Connector", "Executes authorized provider operations")
  System_Ext(provider, "Provider or verifier", "Enforces its own acceptance policy")
  Rel(owner, wallet, "Approves and revokes grants", "Owner UI over HTTPS")
  Rel(host, connector, "Requests an operation with signed intent", "MCP or other tool protocol")
  Rel(connector, wallet, "Requests scoped authorization", "Authenticated HTTPS")
  Rel(connector, provider, "Exercises authorization", "Provider protocol")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

The host proves the agent’s intent. The connector presents that proof under its own service identity. The wallet checks the owner’s current grant. The provider decides whether to accept the resulting authority. Provider data returns through the connector. The owner need only be online for enrollment, policy changes or a grant that explicitly requires interactive approval.
