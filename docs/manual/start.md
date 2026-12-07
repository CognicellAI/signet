---
title: How the ecosystem works
---
A user asks a reporting app for the title of an issue in a team’s tracker. The user selects a wallet that already holds a credential for that workspace.

1. The app passes the question and the selected wallet destination to its agent runtime. The runtime uses its agent identity (a DID) to sign a request for the wallet’s caller-specific catalog.
2. The wallet returns the operations that agent can discover. The agent selects the issue read and supplies the issue ID from the question. Discovery lets the agent form a valid request. The wallet still checks authorization when the signed request arrives.
3. The wallet checks the target and the owner’s grant. A standing grant may cover the request. If the operation requires approval, the wallet creates a pending task that the owner can inspect.
4. Once authorized, the wallet uses its connector to call the tracker through its supported provider interface with the owner’s credential. It returns only the approved output fields. The app collects the result and answers the user.

For a storage download, the wallet can instead issue a short-lived link. The agent presents that link directly to storage. Storage enforces the link’s scope and expiry. Revoking a wallet grant prevents new issuance under that grant. A link already issued may work until it expires.

![The wallet issues a bounded artifact that the agent redeems directly, or calls a provider on the owner's behalf.](../architecture/c4-context.png)

## Who makes each decision?

| Participant | Decision |
| --- | --- |
| Wallet owner | Which account to connect, which agent to pair, and which actions, targets and limits to authorize. |
| Wallet operator | How to host, secure, monitor and recover the wallet. The owner can operate it directly or delegate those duties. |
| App developer | Which verified wallet belongs to the current user and task, and how to return the agent’s answer. The person asking the question can be different from the wallet owner. |
| Connector maintainer | Which provider operations the pack supports, which inputs the owner can constrain, and which fields can be returned. |

A **pack** installs operation definitions. A **provider connection** gives the wallet a credential. **Pairing** establishes an agent’s identity. A **grant** gives that agent bounded authority. Installing, connecting and pairing can all succeed while the agent still has zero grants.

For an end-to-end example with disposable identities and sample data, see the [optional source walkthroughs](source-walkthroughs.md).
