---
title: Resume approvals and deliver results
---
![Approval and continuation for a wallet-executed read: FinBrief submits the app task, the agent receives a pending wallet task, Alice approves once, and the agent collects the approved fields.](../../architecture/c4-dynamic-credential-use.png)

## 1. Persist `request_id` before sending

Signet separates wire replay protection (`jti` in the JWS, unique per HTTP request) from **business idempotency** (`request_id` in `SendMessage`, stable across retries of the same logical action):

```python
from uuid import uuid4

# Persist request_id with (user_id, wallet_did, app_task_id) BEFORE invoking.
request_id = str(uuid4())

outcome = await client.invoke(
    op,
    args,
    request_id=request_id,
    # Include jit_grant when access_hint == "approval_required" (or omit if a standing grant exists):
    jit_grant={
        "reason": "Read issue HER-7 once",
        "requested_limit": 1,
        "requested_budget_max": None,
        "requested_ttl_secs": 900,
    },
)
```

- **Safe retry:** Retrying the exact same `(op, args, jit_grant, grant_id)` under the same `request_id` with a fresh HTTP signature returns the existing `TaskOutcome` without re-executing or spending another grant call.
- **Mutated retry (`HTTP 409 / -32010`):** Changing `args` or `op` under an already-used `request_id` fails closed. Always allocate a new `request_id` for a new business action.

## 2. Handle every `TaskOutcome.state`

| `outcome.state` | Meaning | What the app should do |
| --- | --- | --- |
| `TASK_STATE_COMPLETED` | Authorized and executed (or standing grant ran immediately). | Read `outcome.artifact` and deliver it to the user's task. Save `outcome.grant_id` if you want to reference it on follow-ups. For `TargetEnforced` artifacts (such as S3 URLs), use them before expiry; once expired, `get_task` returns `{"expired": true}` and omits the link (submit a new `request_id` to mint a fresh link). |
| `TASK_STATE_AUTH_REQUIRED` | No standing grant matched, or policy / grant `step_up` requires owner approval. | Persist `outcome.task_id`, pause your app/agent task, and wait via `client.subscribe(task_id)` (SSE) or poll `client.get_task(task_id)`. |
| `TASK_STATE_REJECTED` | Policy denied, grant revoked/exhausted, or owner denied approval. | Surface `outcome.message` (`reason_code`) and stop—do not retry blindly. |
| `TASK_STATE_CANCELED` | Approval window expired or caller called `client.cancel_task(task_id)`. | Inform the user or submit a new request if appropriate. |
| `TASK_STATE_FAILED` | Upstream provider failed (`outcome.outcome_unknown` may be `True`). | **If `outcome.outcome_unknown` is `True`**, the request already reached the provider and Signet kept the call/budget reservation—reconcile at the provider before retrying with a new `request_id`. |

## 3. Watch or poll pending tasks

`SendStreamingMessage` closes automatically as soon as a task enters `TASK_STATE_AUTH_REQUIRED` so callers never hang waiting for a human. To watch for owner approval without polling, call `SubscribeToTask` (`client.subscribe(task_id)`), or poll `client.get_task(task_id)`:

```python
if outcome.state == "TASK_STATE_AUTH_REQUIRED":
    async for event in client.subscribe(outcome.task_id):
        if "statusUpdate" in event:
            state = event["statusUpdate"]["status"]["state"]
            if state in {"TASK_STATE_COMPLETED", "TASK_STATE_REJECTED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED"}:
                outcome = await client.get_task(outcome.task_id)
                break
```

In chat/agent apps, keep your app's `context_id` / `task_id` linked to Signet's `outcome.task_id` so resuming after approval delivers the result back to the exact user and conversation that requested it.

The [Stripe Test Mode field guide](../field-guides/stripe-refunds.md) walks through approval, an idempotent retry, and reconciliation of an ambiguous provider response.
