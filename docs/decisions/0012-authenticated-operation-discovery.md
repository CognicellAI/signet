# ADR-0012 · Discover operations through a signed extended Agent Card

Accepted on 6 December 2026.

An application can bind a wallet destination to a task and pass the user's request in natural language. A paired agent discovers the operations it can request through A2A `GetExtendedAgentCard`. The wallet signs the eligible catalog for that caller and request. The client verifies it and keeps the actions scoped to the task's peer. The wallet checks current authority again at execution, so a grant revoked during the catalog lifetime takes effect immediately.

The Signet adapter owns catalog verification and projection into model tools. The agent runtime provides generic peer transport and a per-invocation extension point. Outbound gateway policy controls whether the workload may send the method to that destination. The same wire contract supports other agent runtimes.

[Discovery proposal](../proposals/authenticated-a2a-operation-discovery.md) · [A2A wire contract](../contracts/a2a-v1.md) · [Acceptance evidence](../operations/acceptance.md#authenticated-operation-discovery)
