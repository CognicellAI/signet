---
title: Task states and decision reasons
---

Start with the task state to decide whether to wait, retrieve a result or stop. For a denial, use the request ID to look up the reason. The wallet owner may see details the caller cannot.

| State | Caller action |
| --- | --- |
| `TASK_STATE_AUTH_REQUIRED` | Keep the task ID. Follow the original task while the owner reviews it. |
| `TASK_STATE_COMPLETED` | Read the result for the requested action. A grant-only request can complete without a provider call. |
| `TASK_STATE_REJECTED` | Stop. Check the decision before requesting different access. |
| `TASK_STATE_CANCELED` | Check for cancellation or expiry. Start a new action only if it’s still needed. |
| `TASK_STATE_FAILED` | Check for an unknown provider outcome. Reconcile it before retrying a write. |

See [caller continuation](../app-developers/continuation.md) for code and [protocol errors](a2a-wire.md) for failures before a task exists.

## Look up a denial

A caller can receive HTTP 403 with `policy_denied` before a task exists. On the issuing wallet, run `signet activity list --request-id ID`. Match the caller, operation and grant before interpreting a reason code.

| Signal | Where to look |
| --- | --- |
| `policy_denied` | Use the request ID to find the owner’s recent decision. |
| `grant_revoked` | Check the grant ID and revocation. Retrying cannot reactivate it. |
| `grant_budget_exceeded` | Compare the cost in the operation’s unit with the remaining budget. |
| `grant_quota_exhausted` | Check remaining calls separately from remaining money. |
| HTTP 409 with `-32010` | Compare inputs against the saved request. Reuse an ID only for the same action. |

## Find the relevant setting

| Question | Authoritative manual entry |
| --- | --- |
| Which directory, host and listener does the wallet use? | [Storage and network defaults](../wallet-owners/run-a-wallet.md) and [CLI profiles](cli.md#command-map) |
| Which fields affect future access? | [Grant ceilings and approval payloads](owner-api.md#common-request-payloads) |
| How do restrictions apply? | [Cedar rule contract](../wallet-owners/policies.md#rule-contract) and [external veto](../wallet-owners/policies.md#signet-authzen-10-veto-profile-v1) |
| Where are events kept? | [Recent events and export](../wallet-owners/run-a-wallet.md#observability-and-telemetry) and [telemetry variables](cli.md#environment-variables-telemetry) |

For a missing event or uncertain payment, follow [the operator investigation](../operate.md#investigate-a-denied-refund).
