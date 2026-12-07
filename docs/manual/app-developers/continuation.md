---
title: Resume approvals and deliver results
---
Assign a business request ID before submitting an operation. Persist it alongside the app user, wallet DID, agent DID and app task. When the wallet responds, save its task ID. If the app has its own agent task or conversation context, keep those identifiers alongside the wallet task ID so the answer goes back to the right conversation.

```python
# request_id was persisted before sending this logical operation.
outcome = await client.invoke(op, args, request_id=request_id)
# After a pending task has been approved, or after the app restarts:
outcome = await client.get_task(outcome.task_id)
```

| Wallet result | What the app does |
| --- | --- |
| Approval required | Show who needs to act and what was requested. Subscribe to the existing task or poll it. The owner approves through the wallet. |
| Working | Retain the task ID. Reconnect with `get_task` if a stream drops. |
| Completed | Deliver the returned artifact to the user’s original task. For a bounded link, respect its expiry. |
| Denied, expired or revoked | Explain which action was blocked. A new approval or narrower request may be appropriate. |
| Write outcome unknown | Tell the user the provider may have performed the write. Reconcile using an authorized read or provider evidence before offering a retry. |

A lost submission response is a reason to retry the **same logical request with the same request ID**. A fresh ID describes another operation and may spend another grant use. Status checks have their own fresh authentication proofs.

In a chat app, completion has two observable steps. The wallet can finish a read while the app’s agent is still waiting. Resume the saved agent task, collect the wallet artifact, then store or display the final answer. A wallet completion event alone cannot establish that the user saw it.
