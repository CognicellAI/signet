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

## Which ID do I need?

A **wallet DID** identifies the wallet. An **agent DID** identifies the caller. An **operation ID** names a versioned action. A **grant ID** identifies the owner's authorization. A **request ID** identifies one intended invocation, including retries. A **wallet task ID** retrieves its status or result. A **provider resource ID** identifies the issue, file or other object the operation acts on. Knowing that last ID grants no access by itself.

For exact wire formats in a Signet checkout, see `docs/contracts/a2a-v1.md`. Architecture decisions are indexed in `docs/decisions/README.md`, and live integration evidence is in `docs/operations/acceptance.md`.
