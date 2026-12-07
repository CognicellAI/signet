---
title: Connect accounts and manage access
---
Installing the Linear pack adds issue read and create definitions. Your provider account determines what the wallet can reach. Your agent grants determine which part of that authority a caller may exercise.

## Install and connect a provider

For a stopped development wallet, the following installs the reviewed, unsigned Linear example from your checkout. Only use the unsigned option after reviewing the local files.

```sh
target/debug/signet-core --dir "$wallet" pack add connectors/linear --allow-unsigned
```

For a signed pack, supply `--publisher EXPECTED_DID`. A running wallet accepts an inline bundle at `POST /api/v1/packs` on its owner listener. Check the pack ID and digest in `GET /api/v1/packs`.

For an OAuth-backed provider, the owner client submits the account handle, provider, resource, issuer, client registration and requested scopes to `POST /api/v1/oauth/start`. Open the returned `authorization_url` in the owner’s browser. Confirm the intended provider account and scopes. The provider redirects to the wallet’s registered callback, commonly `http://127.0.0.1:8091/oauth/callback`. Check the account handle in `GET /api/v1/accounts`. For bearer credentials, `signet-core account add HANDLE` accepts credential JSON on standard input. Keep provider tokens out of manifests and agent messages.

## Pair and grant separately

The requesting app supplies a signed Connect request. Inspect it through `POST /api/v1/connect/inspect`. Check the agent DID and app origin before submitting the same request to `connect/confirm`. The app must verify the returned Connect proof. To list eligible operations for a paired agent, replace its explicit list with `PUT /api/v1/agents/{did}/operation-listings`. Active eligible grants can also make an operation visible.

For a **standing grant**, select the paired agent, credential handle, operation, target, call allowance and expiry. A Linear read can be scoped to `{"id":"HER-7"}`. For a **pending request**, compare the requested operation, arguments and bounds with what you intended. Use `POST /api/v1/tasks/{id}/approve` to authorize or narrow it, or `POST /api/v1/tasks/{id}/deny` to decline. A step-up requirement can ask for fresh approval even under an existing grant. An installed Rego policy or optional remote AuthZEN policy can further restrict the operation.

## Inspect or withdraw access

| Your intent | Owner action | Effect |
| --- | --- | --- |
| See what happened | Inspect `GET /api/v1/tasks`, `/grants` and `/events/recent` | Match the task ID to the operation, decision, grant use and outcome. The recent-event window is bounded. Configure OTLP export for longer retention. |
| Stop use of one grant | `POST /api/v1/grants/{id}/revoke` | Fresh invocations lose authority from this grant. Check whether another valid grant independently covers the same action. |
| End the agent relationship | `POST /api/v1/agents/{did}/disconnect` | The agent loses its wallet connection. |
| Remove a provider account | `DELETE /api/v1/accounts/{handle}` | Removes the local credential and revokes its linked grants. Use provider controls for provider-side revocation. |

Use a **new business request ID** to verify denial after revocation. Reusing the ID of a completed read can legitimately retrieve the original result. A storage link issued before revocation may remain redeemable until its own expiry.
