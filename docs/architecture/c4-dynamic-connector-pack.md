# From a provider catalog to an agent operation

**Dynamic view for connector maintainers and wallet operators.** A pack is the unit an owner installs. An operation is the unit an owner authorizes. This view follows a reviewed provider operation from source inventory to its first signed call. [HTML diagram](c4-dynamic-connector-pack.html) · [PNG diagram](c4-dynamic-connector-pack.png)

```mermaid
C4Dynamic
  title Connector pack authoring, installation and first use
  Person(author, "Pack maintainer", "Reviews and tests provider operations")
  Container(importer, "signet-import", "Rust CLI", "Inventories provider contracts and builds a local pack")
  System_Ext(source, "Provider catalog", "OpenAPI document or authenticated MCP tools/list")
  System_Ext(repo, "Git repository", "Stores reviewed pack.json and operation manifests")
  Person(owner, "Wallet owner", "Controls provider accounts and agent grants")
  Container(wallet, "Signet wallet", "Rust and SQLite", "Verifies packs and enforces owner authority")
  System_Ext(agent, "Agent runtime", "Paired caller with a DID signer")
  Rel(author, importer, "Selects a provider and import context")
  Rel(importer, source, "Reads the inventory", "OpenAPI or MCP")
  Rel(author, importer, "Reviews drafts and builds a versioned pack", "Local CLI")
  Rel(author, repo, "Commits tested pack files", "Git")
  Rel(owner, repo, "Obtains the reviewed pack")
  Rel(owner, wallet, "Installs pack with expected publisher DID", "Local CLI or loopback owner API")
  Rel(owner, wallet, "Connects account and grants one bounded operation", "Owner controls")
  Rel(agent, wallet, "Discovers eligible actions and invokes one", "Signed A2A")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

**Maintainer.** Import the catalog once per source and authorization context. Review the target constraints, credential scheme, output fields and limits for each supported operation. A tool without a published output schema stays in the inventory with a reason the batch publisher cannot accept it. Test the selected manifests, build the index and commit the pack directory. On a subsequent import, compare complete inventories in the same context and review any changes. [Authoring commands](../operations/connector-packs.md)

**Owner.** Verify the expected publisher when installing a signed pack. For a trusted local unsigned pack, explicitly allow unsigned installation. The wallet records its receipt and each manifest digest. It creates zero grants and zero explicit discovery listings. The owner connects a provider account and chooses which paired agent can see or use each operation. [Installation decision](../decisions/0014-connector-pack-installation.md)

**Agent runtime.** A signed extended-card request can discover an eligible operation through an explicit listing or an active eligible grant. The wallet enforces current authorization and the manifest digest when the agent invokes it. A later pack installation leaves existing grants and in-flight work pinned. [Approved provider call](c4-dynamic-credential-use.md) · [Live model checks](../operations/acceptance.md#live-model-checks)
