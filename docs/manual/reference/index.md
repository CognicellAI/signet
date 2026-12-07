---
title: Commands, interfaces and identifiers
---
| If you need to… | Use |
| --- | --- |
| Initialize, run or transfer a wallet | `signet-core --dir DIRECTORY` with `init`, `serve`, `export` or `restore`. See [wallet operations](../wallet-owners/run-a-wallet.md). |
| Inspect identity and reach an agent | The wallet’s public Agent Card at `/.well-known/agent-card.json`, its DID history and the declared A2A endpoint. |
| Discover, invoke or check a task | Signed A2A calls to `/a2a` including `GetExtendedAgentCard`, `SendMessage` and `GetTask`. See [discovery](../app-developers/discovery.md). |
| Manage owner decisions | The authenticated loopback `/api/v1` surface on port 8091. It covers accounts, listings, grants, pending tasks and packs. See [accounts and access](../wallet-owners/accounts-and-access.md). |
| Inspect wallet activity | Owner events via `/api/v1/events`, recent events via `/api/v1/events/recent` and metrics via `/api/v1/metrics`. Use an OTel collector for longer retention. |
| Build and verify a provider pack | `signet-import inventory`, `review`, `diff` and `publish`, then `signet-core pack add`. See [the maintainer guide](../pack-maintainers/first-pack.md). |

## Owner control API

Owner clients reach these authenticated routes through the wallet deployment. The loopback address refers to the wallet service’s own network environment.

| Action | Route under `/api/v1` |
| --- | --- |
| Start provider OAuth and inspect connected accounts | `POST /oauth/start`, then `GET /accounts` after the registered callback completes |
| Review and confirm an agent introduction | `POST /connect/inspect`, then `POST /connect/confirm` |
| Set the agent’s explicit operation listing | `PUT /agents/{did}/operation-listings` |
| Review pending tasks and approve or deny one | `GET /tasks`, then `POST /tasks/{id}/approve` or `POST /tasks/{id}/deny` |
| Revoke a grant or disconnect an agent | `POST /grants/{id}/revoke` or `POST /agents/{did}/disconnect` |
| Install a signed pack on a running wallet | `POST /packs` with the bundle and expected publisher DID |

## Which ID do I need?

A **wallet DID** identifies the wallet. An **agent DID** identifies the caller. An **operation ID** names a versioned action. A **grant ID** identifies the owner's authorization. A **request ID** identifies one intended invocation, including retries. A **wallet task ID** retrieves its status or result. A **provider resource ID** identifies the issue, file or other object the operation acts on. Knowing that last ID grants no access by itself.

See [optional source walkthroughs](../source-walkthroughs.md) for runnable examples of these interfaces.
