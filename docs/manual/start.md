---
title: How the ecosystem works
---
A teammate asks your reporting app, “Is issue 42 still open?” They choose a wallet that already has access to the team’s tracker. How does the answer get back to them without giving the app the tracker key?

1. The app passes the question and wallet address to its agent. The agent uses its digital identity (DID) to sign a request asking which operations the wallet will show it.
2. The wallet sends back a list tailored to that agent. The agent finds the operation for reading an issue and supplies the repository owner, repository name and issue number 42. The list tells the agent how to ask. The wallet checks permission when it receives the signed request.
3. The wallet checks whether the owner has given this agent permission to read that issue. If the grant requires approval, the wallet pauses the work and shows the owner a pending task.
4. Once authorized, the wallet follows the operation definition (the manifest) to contact the tracker with the owner’s credential. It returns only the permitted fields. The app can now tell your teammate whether the issue is open or closed.

In this example the tracker replies to the wallet. Who handles the reply if the user asks for a file instead?

For a storage download, the wallet can instead issue a short-lived link. The agent presents that link directly to storage. Storage enforces the link’s scope and expiry. Revoking a wallet grant prevents new issuance under that grant. A link already issued may work until it expires.

![The wallet issues a bounded artifact that the agent redeems directly, or calls a provider on the owner's behalf.](../architecture/c4-context.png)

## Who makes each decision?

| Participant | Decision |
| --- | --- |
| Wallet owner | Which account to connect, which agent to pair, and which actions, targets and limits to authorize. |
| Wallet operator | How to host, secure, monitor and recover the wallet. The owner can operate it directly or delegate those duties. |
| App developer | Which verified wallet belongs to the current user and task, and how to return the agent’s answer. The person asking the question can be different from the wallet owner. |
| Pack maintainer | Which provider operations the pack supports, which inputs the owner can constrain, and which fields can be returned. |

A **pack** installs operation definitions. A **provider connection** gives the wallet a credential. **Pairing** establishes an agent’s identity. A **grant** gives that agent bounded authority. Installing, connecting and pairing can all succeed while the agent still has zero grants.

For an end-to-end example with disposable identities and sample data, see the [optional source walkthroughs](source-walkthroughs.md).
