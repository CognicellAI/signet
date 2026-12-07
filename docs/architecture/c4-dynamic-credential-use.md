# Dynamic view of a wallet-approved provider call

**Verified on staging · 5 December 2026.** For agent hosts, application builders, and wallet operators. This view follows one read from the original app task through owner approval and back. The preceding create returned the provider-native issue ID. The agent already had a wallet pairing and the wallet already held the owner’s OAuth credential. [HTML diagram](c4-dynamic-credential-use.html) · [PNG diagram](c4-dynamic-credential-use.png) · [Containers](c4-containers.md) · [Acceptance evidence](../operations/acceptance.md#declarative-connectors-on-main)

```mermaid
C4Dynamic
  title Approval and continuation for a wallet-executed read
  System_Ext(app, "Application", "Saves the parent task and context")
  System_Ext(agent, "Hosted DID agent", "Signs calls to the wallet")
  System(wallet, "Signet wallet", "Enforces grants and holds the provider credential")
  Person(owner, "Owner", "Approves the bounded read")
  System_Ext(provider, "Provider", "Returns the requested record")
  Rel(app, agent, "Submits the task", "A2A")
  Rel(agent, wallet, "Requests a read with the ID from create", "Signed A2A")
  Rel(wallet, agent, "Returns a wallet task awaiting approval", "A2A")
  Rel(owner, wallet, "Approves one read", "Loopback owner API")
  Rel(wallet, provider, "Executes the approved read", "MCP over HTTPS with OAuth")
  Rel(provider, wallet, "Returns the issue fields", "MCP result")
  Rel(app, agent, "Resumes the original parent task", "A2A")
  Rel(agent, wallet, "Collects the existing wallet task", "Signed A2A")
  Rel(wallet, agent, "Returns the approved issue fields", "A2A wallet artifact")
  Rel(agent, app, "Returns the final response", "A2A task artifact")
  UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

In this run, FinBrief saved the final reply under the original parent task and context. The wallet’s approval event establishes who authorized the read. The agent’s summary is application output. For a standing grant, the wallet can proceed immediately when all limits match. Identical business retries recover the same task. An ambiguous post-dispatch write consumes its reservation. An S3-style target-enforced operation follows a different route: the wallet issues a bounded artifact and the caller redeems it directly at the target. For standalone Python and Google ADK callers using signed `GetExtendedAgentCard` discovery before invocation, see the [SDK & runtime acceptance evidence](../operations/acceptance.md#sdk-and-runtime-interoperability) and [Python SDK quickstart](../../sdk/python/README.md). [A2A wire contract](../contracts/a2a-v1.md) · [Delegated use](../../delegated-use.md)

For the setup that makes a provider operation available, see the [connector pack lifecycle](c4-dynamic-connector-pack.md). The two live pack checks exercised a standing one-use grant. [Live model evidence](../operations/acceptance.md#live-model-checks)
