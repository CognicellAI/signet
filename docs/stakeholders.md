# Signet stakeholders

Signet adoption depends on three people being able to work independently. A wallet owner decides what an agent may do. An application developer builds a useful experience around that delegation. A pack maintainer makes provider operations available for owners to install. One person can fill several roles.

## Primary stakeholders

| Role | Decision they own | How we would know Signet works for them |
| --- | --- | --- |
| Wallet owner | Which account to connect, which agent to trust, and which actions, targets and limits to approve. | Before approval, the owner can explain who is asking, what will happen and when access ends. They can revoke the grant and see a fresh request denied. |
| Application or agent developer | How to bind a user’s task to the intended wallet, present a result, and continue after an approval pause. | With a supported runtime, the developer can send the user’s question and wallet destination, let the agent discover an eligible operation and return the result without handling the owner’s provider credential. |
| Manifest pack maintainer | Which provider operations to support, how to constrain them, and which result fields to return. | A second maintainer can import a catalog, test an allowed and an out-of-scope request, and submit a reviewed pack change through Git. Operations that fit the declarative engine require no Rust changes. |

## Other participants

| Role | What they need |
| --- | --- |
| End user | An answer in the app they already use and a clear indication when someone else must approve. Initiating a task alone gives them no authority over the provider account. |
| Runtime, identity and gateway teams | A documented way to discover operations, sign for the agent, route to the intended wallet, and resume tasks. These capabilities may be supplied by different teams. |
| Upstream provider | A manifest that follows its authentication, API contracts, scopes and rate limits. A community maintainer can support a provider independently of the provider’s own team. |
| Wallet operator or security team | A way to configure policy, recover the wallet, and trace a decision. A personal wallet owner may operate their own wallet. An organization may assign those duties separately. |

For example, an employee asks a reporting app for an issue title. The app developer built the workflow, the agent’s DID identifies the caller, and the team that owns the provider account controls the grant. The employee sees the answer. A pack maintainer can update the issue-read definition without acquiring any of those people’s credentials or granting access to a new operation.

## Using this map

For an adoption proposal, name the primary stakeholder, the task they should be able to finish, and the observation that would demonstrate success. An owner companion can be evaluated by watching a first-time owner approve and revoke one bounded read. A field guide can be evaluated by having an outside developer run it with their own account. A maintainer kit can be evaluated through a second contributor’s first pack PR.

The existing Google ADK and FinBrief runs establish that the software paths work. The next adoption milestone is to observe an outside developer, a wallet owner and a second maintainer attempt these tasks using the published materials. Record where they ask for help and whether they finish independently. [Live model checks](operations/acceptance.md#live-model-checks) · [Pack maintainer guide](operations/manifest-packs.md) · [Use cases](use-cases.md)

The playground's separate three-visitor comprehension gate has a [facilitator protocol](operations/playground-comprehension.md). It remains unrun until observations from first-time visitors are recorded.

Signet has separate guides for [wallet owners](manual/wallet-owners/first-grant.md), [app developers](manual/app-developers/first-call.md) and [pack maintainers](manual/pack-maintainers/first-pack.md).
