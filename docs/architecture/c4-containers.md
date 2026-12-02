# Wallet containers

**Proposed · For wallet implementers and operators.** This view expands the wallet boundary. The connector remains a separately operated software system. [Visual diagram](c4-containers.html) · [System context](c4-context.md) · [Runtime](c4-dynamic-credential-use.md)

```mermaid
C4Container
  title Container view of the portable wallet
  Person(owner, "Wallet owner", "Controls grants and recovery")
  System_Ext(connector, "Connector", "Authenticates and relays the agent proof")
  System_Boundary(wallet, "Portable wallet deployment") {
    Container(app, "Wallet application", "Web application and HTTPS API", "Serves owner UI and authorizes issuance")
    ContainerDb(state, "Policy store", "PostgreSQL candidate", "Stores grants replay state and receipts")
    Container(custody, "Custody service", "OpenVTC VTA prototype", "Holds credentials and issues scoped authority")
  }
  Rel(owner, app, "Manages accounts and grants", "HTTPS")
  Rel(connector, app, "Submits signed intent", "Authenticated HTTPS")
  Rel(app, state, "Checks and records decisions", "SQL transaction")
  Rel(app, custody, "Requests approved issuance", "Authenticated VTA Trust Task")
  UpdateLayoutConfig($c4ShapeInRow="2", $c4BoundaryInRow="1")
```

The owner UI and the wallet authorization API ship in one application. Proof verification, grant evaluation and the custody adapter are modules of that application. The store owns wallet policy state and replay decisions. The VTA owns its key material and native persistence. The wallet holds the scoped VTA consumer identity. Enforce that boundary with network policy **and** VTA access controls. The connector can authenticate only to the wallet-facing interface for this account.

The standalone connector process packages the MCP server, wallet client and provider adapter. The SDK is a build-time library. A hosted operator can run several adapters, but credentials, permissions and receipt attribution must remain scoped to the registered connector principal and owner. [Delegated-use contract](../../delegated-use.md)
