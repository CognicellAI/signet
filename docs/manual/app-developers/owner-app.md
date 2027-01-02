---
title: Build an owner review screen
---

Clara asks to refund $42. She already has a grant for the payment, but the amount requires owner approval. What information would you need on screen to decide?

Start with a test wallet and a pending request under an existing grant. You’ll build the review around that one task so a second request arriving during the review can’t change what the owner approves.

## Keep the owner session local

Use a trusted process on the wallet host. Follow the [Owner Control API](../reference/owner-api.md) requirements for the Unix socket, host header and current owner token. Keep the token out of browser code, logs and the caller’s environment. For a browser interface, use an authenticated local session and protect the decision against cross-site requests. The [Owner Companion](../wallet-owners/owner-companion.md) offers a working example.

## Show the decision

1. Request `GET /api/v1/tasks` and select the pending task in `TASK_STATE_AUTH_REQUIRED`. Retain the task ID. Show the caller, account, operation, payment, amount and currency using the wallet’s task details and `approval_summary` when available.
2. Compare what the caller requested with the grant’s bounds. If the owner can’t verify the payment or amount, leave approval unavailable. A caller’s explanation alone is insufficient.
3. For an explicit approval on this existing grant, follow the [owner signing requirements](../reference/owner-api.md#owner-authorization). On a protected wallet, include the signed task decision in `X-Signet-Owner-Proof` when you send `POST /api/v1/tasks/{id}/approve` with `{}`. The empty body means there are no grant changes. For rejection, use `POST /api/v1/tasks/{id}/deny`. Bind the button to the reviewed task ID even if the list has refreshed.
4. Read the resulting state. The wallet checks current authorization again. If the grant changed, show the wallet’s decision instead of assuming the payment succeeded.

A request for a **new grant** needs a separate review. Show the future target and ceilings, select the account and follow the [consent contract](../reference/owner-api.md#common-request-payloads). Never treat a request for recurring access as a one-off approval.

## Test a stale screen

Once you’ve tested the normal review, open a second test request and revoke its grant before confirming. Verify that the old screen cannot authorize a new refund under that grant. Check the wallet task and the provider’s sandbox records. Confirm the caller receives no owner token or unrelated tasks.
