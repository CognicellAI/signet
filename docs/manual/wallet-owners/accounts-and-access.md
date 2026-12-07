---
title: Connect accounts and manage access
---
A connector pack defines operations the wallet understands. Connecting a provider account gives the wallet a credential for that account. The account's provider permissions set the upper bound on what the wallet can do. Grants and [wallet policies](policies.md) limit what each agent may request under that authority.

Use the [Owner Companion](owner-companion.md) for browser and terminal controls on the wallet host. The API examples below also work directly with a running wallet.

## 1. Install a connector pack

Install a publisher-signed pack either while the wallet is stopped or live over the Owner Control API:

```sh
# Stopped wallet (verifies publisher did:webvh signature)
signet-core --dir "$wallet" pack add ./github --publisher "$publisher_did"

# Or live on a running wallet (:8091)
curl --fail-with-body -sS -X POST \
  -H "Authorization: Bearer $owner_token" \
  -H 'Content-Type: application/json' \
  --data-binary @bundle.json \
  http://127.0.0.1:8091/api/v1/packs
```

Installing a pack creates **zero grants** and **zero discovery listings**. For local unsigned development packs only, pass `--allow-unsigned` (CLI) or `"allow_unsigned": true` (API).

## 2. Connect a provider account

Static credentials (`http_auth` bearer, custom header key, Basic, pasted OAuth2 refresh profile, or AWS S3 keys) can be sealed offline with `signet-core account add <handle>` or while running via `POST /api/v1/accounts`.

For providers supporting OAuth 2.1 + PKCE discovery, start authorization from the Owner Control API:

1. Register `http://127.0.0.1:8091/oauth/callback` as the redirect URI with the provider.
2. Call `POST /api/v1/oauth/start` with `handle`, `provider`, `issuer`, `resource`, `client_id`, `client_auth_method`, and `scopes`.
3. Open the returned `authorization_url` in the owner's browser, review the consent screen, and confirm `GET /api/v1/accounts` lists the new handle once the callback finishes (transactions expire after 5 minutes).

## 3. Pair an agent and set discovery listings

1. **Confirm pairing:** When an application initiates Connect, inspect its verified `app_origin`, `agent_did`, and `account_label` via `POST /api/v1/connect/inspect`, then confirm with `POST /api/v1/connect/confirm`. Pairing establishes identity only and grants zero authority.
2. **Choose discoverable operations:** Explicitly mark which `discovery-safe` operations each paired agent can see via `PUT /api/v1/agents/{did}/operation-listings`:

```sh
curl --fail-with-body -sS -X PUT \
  -H "Authorization: Bearer $owner_token" \
  -H 'Content-Type: application/json' \
  -d '{"operations":["github.issue.read.v1"]}' \
  "http://127.0.0.1:8091/api/v1/agents/$encoded_agent_did/operation-listings"
```

Active standing grants also make their covered operations visible in `GetExtendedAgentCard` (assuming the operation has a `discovery-safe` schema).

## 4. Review, narrow, and revoke access

| To… | Owner action |
| --- | --- |
| Check a decision | Query `GET /api/v1/tasks` or stream `GET /api/v1/events` (SSE) and match `task_id`, `op`, `grant_id`, and `reason_code`. |
| Approve or narrow a pending task | Call `POST /api/v1/tasks/{id}/approve` with `credential_handle` and optional tighter `limit_calls`, `budget_max`, `expires_in`, `target`, and `step_up` (`false` enables unattended reuse). |
| Deny a pending task | Call `POST /api/v1/tasks/{id}/deny`. |
| Add dynamic time, origin, or spend rules | Install a Rego module via `POST /api/v1/policies` or configure AuthZEN in `PUT /api/v1/settings` ([policies](policies.md)). |
| End one authorization | Call `POST /api/v1/grants/{id}/revoke`. Other grants remain independent. |
| End an agent relationship | Call `POST /api/v1/agents/{did}/disconnect` (revokes all grants for that agent and clears its `operation_listings`). |
| Remove a provider account | Call `DELETE /api/v1/accounts/{handle}` (removes the credential and revokes linked grants; revoke at the provider separately). |

A `TargetEnforced` storage link (such as an S3 presigned URL) issued before revocation may remain usable until its short TTL expires. See the [Owner Control API reference](../reference/owner-api.md) for full request schemas.
