---
title: Resume approvals and deliver results
---
Continue with the `client` and `operations` from [discovery](discovery.md). The reporting app wants to know whether issue 42 is open. The diagram uses a different app, FinBrief, to show where the owner can intervene.

![Approval and continuation for a wallet-executed read: FinBrief submits the app task, the agent receives a pending wallet task, Alice approves once, and the agent collects the approved fields.](../../architecture/c4-dynamic-credential-use.png)

## 1. Persist `request_id` before sending

Suppose the connection drops just after your app sends a request. How can you ask for the result again without starting a second action?

Save the `request_id` before calling `SendMessage`. It identifies the action across retries. Each HTTP attempt still needs a fresh signature. In a signed token (JWS), the single-use `jti` identifies that particular transmission.

```python
from uuid import uuid4

op = "github.issue.read.v1"
entry = next((item for item in operations if item["op"] == op), None)
if entry is None:
    raise LookupError("Ask the owner to check the GitHub read listing for this caller")

# Replace both names and the issue number with a test issue the owner can verify.
args = {"owner": "example", "repo": "support", "issue": 42}
request_id = str(uuid4())
# Save the ID and inputs with this user's task before sending.

outcome = await client.invoke(
    op,
    args,
    request_id=request_id,
    jit_grant={
        "reason": "Read the state of issue 42 once",
        "requested_limit": 1,
        "requested_budget_max": None,
        "requested_ttl_secs": 900,
    } if entry["access_hint"] == "approval_required" else None,
)
```

- **Safe retry:** Retrying the exact same `(op, args, jit_grant, grant_id)` under the same `request_id` with a fresh HTTP signature returns the existing `TaskOutcome` without re-executing or spending another grant call.
- **Mutated retry (`HTTP 409 / -32010`):** Changing `args` or `op` under an already-used `request_id` fails closed. Always allocate a new `request_id` for a new business action.

If the wallet refuses the request before creating a task, the SDK raises `RpcError`. Check `status` and `code`. For HTTP 403, give the owner the request ID to [look up the decision](../reference/decisions.md#look-up-a-denial). There’s no task to poll in that case.

## 2. Handle every `TaskOutcome.state`

| `outcome.state` | Meaning | What the app should do |
| --- | --- | --- |
| `TASK_STATE_COMPLETED` | Authorized and executed (or standing grant ran immediately). | Read `outcome.artifact` and deliver it to the user's task. Save `outcome.grant_id` if you want to reference it on follow-ups. For `TargetEnforced` artifacts (such as S3 URLs), use them before expiry; once expired, `get_task` returns `{"expired": true}` and omits the link (submit a new `request_id` to mint a fresh link). |
| `TASK_STATE_AUTH_REQUIRED` | No standing grant matched, or policy / grant `step_up` requires owner approval. | Persist `outcome.task_id`, pause your app/agent task, and wait via `client.subscribe(task_id)` (SSE) or poll `client.get_task(task_id)`. |
| `TASK_STATE_REJECTED` | Policy denied, grant revoked/exhausted, or owner denied approval. | Surface `outcome.message` (`reason_code`) and stop—do not retry blindly. |
| `TASK_STATE_CANCELED` | Approval window expired or caller called `client.cancel_task(task_id)`. | Inform the user or submit a new request if appropriate. |
| `TASK_STATE_FAILED` | Upstream provider failed (`outcome.outcome_unknown` may be `True`). | **If `outcome.outcome_unknown` is `True`**, the request may have reached the provider and Signet kept the call/budget reservation—reconcile at the provider before retrying with a new `request_id`. |

## 3. Watch or poll pending tasks

When the wallet pauses for approval, `SendStreamingMessage` closes at `TASK_STATE_AUTH_REQUIRED`. Your app still has the task ID. Use it to follow the original task with `SubscribeToTask` (`client.subscribe(task_id)`) or poll with `client.get_task(task_id)`.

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

For this GitHub read, a completed task gives you `outcome.artifact["state"]`. Compare it with the test issue. The pack returns `open` or `closed`. If you also need the title, the [pack maintainer](../pack-maintainers/review.md) would need to review that extra field.

The [Stripe Test Mode field guide](../field-guides/stripe-refunds.md) walks through approval, an idempotent retry, and reconciliation of an ambiguous provider response.
