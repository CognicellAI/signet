---
title: Owner Control API (:8091)
---
The Owner Control API (`127.0.0.1:8091/api/v1/*`) is strictly loopback-only. Every request under `/api/v1` must:
1. Pass `Authorization: Bearer <owner.token>` (read from the wallet directory).
2. Send a valid loopback `Host` header (`127.0.0.1:8091` or `localhost:8091`).
3. Omit browser `Origin` headers and cross-site `Sec-Fetch-Site` headers (`none` only).

The default request body limit is **64 KiB**. Pack installation accepts **1 MiB** and policy simulation accepts a **512 KiB** JSON envelope.

## Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /api/v1/wallet` | Wallet DID, SCID, `public_base_url`, `agent_card_visibility`, installed `operations`, and `authorization` settings. Each operation includes `discovery_eligible`, the wallet’s decision on whether the owner may list it for an agent. |
| `PUT /api/v1/settings` | Update `public_base_url`, `agent_card_visibility` (`minimal` \| `full`), `wallet_labels`, `agent_labels`, or PDP mode (`cedar` \| `authzen`). |
| `GET /api/v1/packs` | List installed manifest packs and their receipts. |
| `POST /api/v1/packs` | Verify and atomically install an inline pack bundle (`<= 1 MiB`, `<= 32` ops) on a running wallet without replacing native ops. |
| `GET /api/v1/policies` | List immutable Cedar revisions (`policy_id`, `policy_revision`, `source`, `enabled`). |
| `POST /api/v1/policies` | Publish a Cedar rule with `policy_id`, optional `policy_revision`, `source` and `enabled` (wallet-wide by default). |
| `POST /api/v1/policies/simulate` | Dry-run the local decision with an optional draft against editable input facts. |
| `DELETE /api/v1/policies/{id}` | Remove all unreferenced revisions of an ID. Any reference blocks removal (`204 No Content` on success). |
| `DELETE /api/v1/policies/{id}/revisions/{revision}` | Delete one unreferenced revision (`204 No Content`). Current and historical grant references block deletion with `409 Conflict`. |
| `GET /api/v1/accounts` | List connected provider handles (`handle`, `provider`, `operations`). Private and loopback accounts also return `network_approved`. |
| `POST /api/v1/accounts/{handle}/network/preview` | Check the configured IPs and TLS without credentials. Returns the origin, addresses, CA fingerprint, approval state and `review_id`. |
| `POST /api/v1/accounts/{handle}/network` | Confirm with `{"review_id":"…"}`. Rechecks the destination. Stale or unsuccessful confirmations return 409. |
| `DELETE /api/v1/accounts/{handle}/network` | Withdraw network approval and invalidate prior review IDs. The credential and grants remain. |
| `POST /api/v1/accounts` | Seal a credential JSON (`{"handle", "credential"}`) into `wallet.age`. |
| `DELETE /api/v1/accounts/{handle}` | Delete a credential handle and revoke all linked grants. |
| `POST /api/v1/oauth/start` | Start OAuth 2.1 + PKCE discovery and return `{"authorization_url": "..."}` (callback lands on `GET /oauth/callback`, no bearer required, 5-minute TTL). |
| `GET /api/v1/agents` | List paired/seen agents (`did`, `scid`, `app_origin`, `account_label`, `connected`, `pre_rotation`, `portable`). |
| `POST /api/v1/connect/inspect` | Verify an agent's `SignedConnectRequest` (`{"proof_jws", "payload_json"}`) without consuming nonces; returns verified app/agent/account info. |
| `POST /api/v1/connect/confirm` | Pin the agent, consume the Connect challenge/nonce, and return `{"connect_proof", "callback_url", "agent"}`. |
| `GET /api/v1/agents/{did}/operation-listings` | List operations explicitly marked discoverable for `{did}` (URL-encode `{did}`). |
| `PUT /api/v1/agents/{did}/operation-listings` | Replace explicit discovery listings (`{"operations": [...]}`) for `{did}` (`<= 32` `discovery-safe` ops). |
| `POST /api/v1/agents/{did}/disconnect` | Disconnect `{did}`, revoke its grants, cancel pending tasks, and clear its `operation_listings`. |
| `GET /api/v1/grants` | List grants (`id`, `manifest_sha256`, `agent_did`, `op`, `target`, `limit_calls`, `used_calls`, `version`, `usage_version`, `attachments`, `permit_source`, `permit_digest`, `budget_unit`, `budget_max`, `budget_spent`, `step_up`, `expires_at`, `revoked`). |
| `GET /api/v1/operations/{op}/inspection` | Deterministic authority summary for an installed operation, computed from the exact manifest digest the registry will execute: upstream call, grant bounds, caller-chosen inputs with destinations, and disclosed upstream fields (`label ← /pointer`). Use it before approving a grant. |
| `POST /api/v1/grants` | Create a standing grant with optional immutable `attachments`. |
| `GET /api/v1/grants/{id}/revisions` | Review prior revisions and the current grant in order. Only the current grant can authorize use. |
| `POST /api/v1/grants/rebind` | Replace attachments atomically using an array of objects with `grant_id`, `grant_revision` and `attachments`. |
| `POST /api/v1/grants/{id}/revoke` | Immediately revoke a grant (blocks next invocation; bumps grant `version`). |
| `GET /api/v1/tasks` | List tasks (`?state=...&iss=...`). For pending invocations, `approval_summary` contains the adapter’s summary of the requested action when available. |
| `POST /api/v1/tasks/{id}/approve` | Approve a pending task. A new grant can be narrowed. A step-up on an existing grant accepts an empty object and re-evaluates its current limits. |
| `POST /api/v1/tasks/{id}/deny` | Deny a `TASK_STATE_AUTH_REQUIRED` task (`TASK_STATE_REJECTED`). |
| `GET /api/v1/events` | Live `text/event-stream` SSE feed of wallet task/approval events. |
| `GET /api/v1/events/recent` | Bounded recent security-decision timeline (up to 500 in-memory events; supports `?category=...` filter). |
| `GET /api/v1/metrics` | OpenMetrics (`text/plain; version=0.0.4`) endpoint. |

See [Connect a private HTTPS provider](../wallet-owners/accounts-and-access.md#connect-a-private-https-provider) for the credential format and review sequence.

## Common request payloads

### Simulate local authorization (`POST /api/v1/policies/simulate`)

The simulator accepts 64 KiB of compact `input` JSON and optional `policy_source` of up to 16 KiB. Use [sample generation](../wallet-owners/policies.md#test-before-you-install) to build a valid request. A draft simulates publication with the supplied `input.draft.policy_id` and `input.draft.policy_revision` (default `draft@1`).

The result includes `verdict`, `reason_code`, `mandatory_bounds`, `evaluated_policy_revisions`, `firing_policy_ids`, `step_up_policy_ids`, `decision_id`, grant and snapshot versions, `valid_until` and `authzen_skipped`. A malformed draft returns HTTP 400. Evaluation errors deny with `policy_evaluation_error`. No network veto, reservation or telemetry occurs.

### Approve a pending task (`POST /api/v1/tasks/{id}/approve`)
When creating a grant, supply a `credential_handle` and any narrower bounds. For a step-up on an existing grant, send `{}`. The wallet returns HTTP 400 for proposed overrides on an existing grant and leaves the task pending.
```json
{
  "credential_handle": "github",
  "target": { "owner": "acme", "repo": "project", "issue": 42 },
  "limit_calls": 2,
  "budget_max": 2500,
  "expires_in": 3600,
  "step_up": false,
  "approval_ttl": 300
}
```
Only setting `step_up: false` enables unattended recurring reuse for multi-call grants.

Read the returned task state. A narrower scope that excludes the operation cannot authorize dispatch. The owner receives `403` with a reason code for a hard denial. Invalidated approval requires a fresh request. A `503` with `authzen_evaluation_failed` leaves an unexpired task pending with no reservation. Confirm again to repeat local authorization and the veto check. The agent receives no policy details.

### Install a pack live (`POST /api/v1/packs`)
```json
{
  "expected_publisher": "did:webvh:Qm...:publisher.example",
  "allow_unsigned": false,
  "bundle": {
    "index": { "...": "contents of pack.json" },
    "manifests": {
      "github.issue.read.v1.json": { "...": "manifest JSON" }
    }
  }
}
```

### Start OAuth 2.1 + PKCE (`POST /api/v1/oauth/start`)
```json
{
  "handle": "alice-linear",
  "provider": "linear",
  "issuer": "https://linear.app",
  "resource": "https://mcp.linear.app",
  "client_id": "<oauth-client-id>",
  "client_auth_method": "client_secret_post",
  "client_secret": "<optional-secret>",
  "oauth20_token_redirect_uri": false,
  "scopes": ["read"]
}
```
