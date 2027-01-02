---
title: Owner Control API
---
On Unix, connect through `owner.sock`. Use `--owner` to enable loopback TCP explicitly. For the Unix socket, set the HTTP Host to `127.0.0.1:8091`.

Every request under `/api/v1` must meet these requirements.

1. Pass `Authorization: Bearer <owner.token>` (read from the wallet directory).
2. Send a valid loopback `Host` header (`127.0.0.1:8091` or `localhost:8091`).
3. Omit browser `Origin` headers and cross-site `Sec-Fetch-Site` headers (`none` only).

The default request body limit is **64 KiB**. Pack installation accepts **1 MiB** and policy simulation accepts a **512 KiB** JSON envelope.

## Owner authorization

Check `GET /api/v1/owner` before making changes. On a protected wallet the session token lets you inspect, prepare, simulate, deny tasks and revoke grants. Expanding authority also requires a signed decision.

| Decision | How to submit it |
| --- | --- |
| Administrative change, including account connection, pairing, listing changes or bridge issuance | Post the action and exact input to `/api/v1/owner/challenge`. Review and sign the returned challenge. Include the JSON proof in `X-Signet-Owner-Proof` on the mutation. |
| Grant or policy change | Review the prepared change and acknowledgements. Sign its `authorization_challenge` and include `proof` in the confirmation body. |
| Task approval | For an existing grant use the current signed review (`approval_request_jws`) when available. Otherwise obtain the appropriate task challenge. Send the signed decision in `X-Signet-Owner-Proof`. A new grant also requires the reviewed consent body below. |

Follow the [signed decision contract](https://github.com/CognicellAI/signet/blob/main/docs/contracts/signed-decisions.md). A review digest alone does not prove who approved the change. For browser OAuth callbacks, start the owner listener explicitly on loopback and register that exact callback address.

## Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /api/v1/owner` | Inspect owner protection status. |
| `POST /api/v1/owner/challenge` | Prepare a signing challenge for an administrative action. |
| `GET /api/v1/approvers`, `POST /api/v1/approvers` | List or enroll delegated approvers. |
| `DELETE /api/v1/approvers/{id}` | Remove an approver. |
| `GET /api/v1/bridge-tokens`, `POST /api/v1/bridge-tokens` | List token metadata or issue a bridge token. |
| `DELETE /api/v1/bridge-tokens/{id}` | Revoke the token. |
| `GET /api/v1/tasks/{id}` | Inspect a task as owner. |
| `GET /api/v1/wallet` | Wallet DID, SCID, `public_base_url`, `agent_card_visibility`, installed `operations`, and `authorization` settings. Each operation includes `discovery_eligible`, the wallet’s decision on whether the owner may list it for an agent. |
| `PUT /api/v1/settings` | Update `public_base_url`, `agent_card_visibility` (`minimal` \| `full`), `wallet_labels`, `agent_labels`, or PDP mode (`cedar` \| `authzen`). |
| `GET /api/v1/packs` | List installed manifest packs and their receipts. |
| `POST /api/v1/packs` | Verify and atomically install an inline pack bundle (`<= 1 MiB`, `<= 32` ops) on a running wallet without changing pinned operation contracts. |
| `GET /api/v1/policies` | List immutable Cedar revisions (`policy_id`, `policy_revision`, `source`, `enabled`). |
| `GET /api/v1/authorization/describe` | Read versioned operation and Cedar schemas. |
| `POST /api/v1/authorization/draft` | Expand an amount, threshold, restriction or grant from installed operation metadata without granting authority. |
| `POST /api/v1/authorization/validate` | Validate one exact revision without saving. |
| `POST /api/v1/authorization/prepare` | Review grant issuance, publication, deletion or binding changes. |
| `POST /api/v1/policies/simulate` | Compare current and proposed state or run synthetic fixtures. |
| `POST /api/v1/authorization/confirm` | Commit the exact reviewed change with its digest. |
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
| `GET /api/v1/grants/{id}/revisions` | Review prior revisions and the current grant in order. Only the current grant can authorize use. |
| `POST /api/v1/grants/{id}/revoke` | Immediately revoke a grant (blocks next invocation; bumps grant `version`). |
| `GET /api/v1/tasks` | List tasks (`?state=...&iss=...`). For pending invocations, `approval_summary` contains the adapter’s summary of the requested action when available. |
| `POST /api/v1/tasks/{id}/approve` | Approve a pending task. A new grant can be narrowed. A step-up on an existing grant accepts an empty object and re-evaluates its current limits. |
| `POST /api/v1/tasks/{id}/deny` | Deny a `TASK_STATE_AUTH_REQUIRED` task (`TASK_STATE_REJECTED`). |
| `GET /api/v1/events` | Live `text/event-stream` SSE feed of wallet task/approval events. |
| `GET /api/v1/events/recent` | Bounded recent security-decision timeline (up to 500 in-memory events; supports `?category=...` filter). |
| `GET /api/v1/metrics` | OpenMetrics (`text/plain; version=0.0.4`) endpoint. |

See [Connect a private HTTPS provider](../wallet-owners/accounts-and-access.md#connect-a-private-https-provider) for the credential format and review sequence.

## Common request payloads

### Review and confirm an owner change

All editors submit the same JSON to the loopback Owner API. Authenticate each call. Keep template, compiler and editor identifiers local.

1. Read `GET /authorization/describe`. Version 1 returns `description_digest` and `operations` with `operation`, `manifest_sha256`, `input_schema`, `grant_target_schema`, `output_schema`, `cedar_schema`, `meta`, supported `obligations`, `sample`, `unit`, optional `money` and inspection data.

   The Cedar action context can differ from the input, especially for arrays. Only offer money conversion for a known currency and scale. Other meters use integers in the specified unit. Required scope values must already exist.

   Compare the opaque `description_digest` with the value returned by preparation and wallet-backed simulation. If it changes, refresh the description, revalidate the draft against the new fields and units and require a fresh review. The digest covers the whole installed catalog.
2. Submit a single policy to `POST /authorization/validate`. Send `policy_id`, `policy_revision`, exact UTF-8 `source` and `enabled` (defaults to false). The response includes the SHA-256 digest of the source bytes. An omitted revision resolves to that digest. Use explicit identities for approval guards. Diagnostics include a message and, when Cedar supplies them, UTF-8 byte offsets and lengths. Validation publishes nothing.
3. Submit a change to `POST /authorization/prepare`. The example below creates a restriction and pins it to one existing grant. Include every unrelated attachment in each replacement row. Omit unchanged rows. Replace the example grant ID and revision with values from this wallet.

~~~json
{
  "policy": {
    "policy_id": "short-lived",
    "policy_revision": "1",
    "source": "@max_artifact_ttl(\"60\") permit(principal, action == Action::\"s3.presign.get.v1\", resource);",
    "enabled": false
  },
  "rebind": [{
    "grant_id": "grt_example",
    "grant_revision": 1,
    "attachments": [{"policy_id": "short-lived", "policy_revision": "1"}]
  }]
}
~~~

The change may instead include a `grant` object with `agent_did`, `credential_handle`, `op`, `target`, `limit_calls`, `budget_max` and exclusive `expires_at` in Unix seconds. Optional fields include `approval_ttl` in seconds, `step_up`, `pinned_kid` and `attachments`. Include a new policy and its exact attachment in the same change for atomic inline creation.

To disable a wallet-wide revision resubmit that revision with its original source and `enabled: false`. Pins remain active.

To delete an ID prepare only `{"delete":"short-lived"}`. The wallet shows every sibling and all blocking current or historical pins in `references`.

4. Check `before`, `after`, `issued`, `published`, `rebound`, `affected_grants`, `inactive_grants`, `pending_tasks`, `external_check`, `warnings` and `errors`. Do not proceed on errors. Simulate the same change and verify its review digest. Keep the exact reviewed bytes.
5. Submit `{"change": <reviewed change>, "review_digest": "<review digest>"}` to `POST /authorization/confirm`. For protected changes, include the signed `proof` and any required `acknowledgements` in that body. Deletion also requires `confirm_delete` equal to the typed ID. One confirmation commits all rows or none. On HTTP 409 show the refreshed review, or the diagnostic if a valid candidate can no longer be built. Never automatically retry a confirmation. A digest grants no access to the API. Revocation stays directly available.

### Run wallet-backed cases

Send this document to `POST /policies/simulate`, or use `signet grant simulate suite.json`. An empty change uses current state. To simulate the change above put that complete object under `change`. A new grant can be selected with `"$new"`.

~~~json
{
  "change": {},
  "scenarios": [{
    "name": "One report",
    "grant_id": "grt_example",
    "args": {"bucket": "fixture-bucket", "key": "report.csv"},
    "if_approved": true,
    "expected": {"verdict": "allow", "mandatory_bounds": {"max_artifact_ttl": 60, "max_response_bytes": null}}
  }]
}
~~~

Omit the selector and supply `agent_did` and `op` to test unique selection. Optional hypothetical overrides are `occurred_at`, `used_calls`, `budget_spent` and a connected `caller_kid`. The adapter verifies arguments and derives cost.

Use synthetic or redacted examples only. Never save proofs, tokens, approvals or issued capabilities.

The wallet compares `current` and `candidate` at one time per case. `if_approved` reruns a step-up with exactly the requested IDs. It cannot grant consent. `mismatches` lists differences against expected decision fields including `firing_policy_ids` and `step_up_policy_ids`. The suite limit is 64 KiB. A local allow cannot promise successful dispatch.

Read `decision` on owner tasks and `authorization` on recent decision events. `evidence` contains the evaluation time, cost, request `unit`, `grant_unit`, call and budget counters, limits and expiry. Only compare amounts when both units are known and equal.

`applicable_policy_revisions` identifies the selected wallet-wide and pinned restrictions. `evaluated_policy_revisions` records revisions submitted to Cedar in the passes actually run. The difference identifies skipped revisions. An obligation skipped on a denial or step-up can run after approval. Missing historical evidence stays unknown.

An `external_check` means the local verdict was allow. Report the external result and task dispatch state separately.

For a standing grant, `approval_current` previews the pending approval against the current local PDP snapshot, including remaining calls and budget. Hide approval controls when false. This preview creates no reservation and makes no external check. Live approval repeats the wallet checks. Neither simulations nor editor hints participate in live decisions.

### Simulate local authorization (`POST /api/v1/policies/simulate`)

The explicit synthetic mode accepts 64 KiB of compact `input` JSON and optional `policy_source` of up to 16 KiB. Use [sample generation](../wallet-owners/policies.md#test-before-you-install) to build a valid request. A draft simulates publication with the supplied `input.draft.policy_id` and `input.draft.policy_revision` and `input.draft.enabled`. A synthetic input with no draft object uses the standalone `draft@1` fixture. An explicit draft uses the publication defaults.

The result includes `verdict`, `reason_code`, `mandatory_bounds`, `applicable_policy_revisions`, `evaluated_policy_revisions`, `firing_policy_ids`, `step_up_policy_ids`, `decision_id`, grant and snapshot versions, `valid_until` and `authzen_skipped`. A malformed draft returns HTTP 400. Evaluation errors deny with `policy_evaluation_error`. No network veto, reservation or telemetry occurs.

### Confirm grant ceilings

Supply all three keys exactly once. Choose 1–100,000 calls, a future expiry and a positive integer budget in the operation’s unit. Use null for an inapplicable unmetered budget or an explicitly removed ceiling.

Each entry in `limit_review` identifies the grant position. Match `required_acknowledgements` with explicit owner choices in the confirmation alongside `change` and `review_digest`. For the first unmetered grant without call or time limits, send `"acknowledgements":{"0":["no_call_limit","no_expiry"]}`. For an uncapped metered budget put `no_budget_limit` first.

Rebinding requires fresh consent for retained unlimited dimensions. Never automatically echo the requirements. A changed review requires another prepare and confirmation.

### Approve a pending task (`POST /api/v1/tasks/{id}/approve`)
When creating a grant, include a `credential_handle`, any narrower bounds and `consent`. Omitted overrides retain the signed request. Explicit null overrides are invalid.

For a step-up on an existing grant, send `{}`. The wallet returns HTTP 400 for proposed overrides on an existing grant and leaves the task pending.
```json
{
  "credential_handle": "metered-account",
  "limit_calls": 2,
  "budget_max": 2500,
  "expires_in": 3600,
  "step_up": false,
  "approval_ttl": 300,
  "consent": {
    "reviewed_at": 1797292800,
    "acknowledgements": [],
    "review_digest": "<computed SHA-256 hex>"
  }
}
```
Use the pending owner task from `GET /api/v1/tasks`. Review the signed action separately from `proposed_target` and future use. Only an explicit `step_up: false` enables unattended recurring reuse. Capture `reviewed_at` in Unix seconds when displaying the review. Keep it fixed while waiting for confirmation. A finite expiry is this time plus the chosen TTL. List only remaining uncapped dimensions in sorted order, excluding any narrowed to finite values.

Approval preserves the requested target unless the adapter can prove that the selected scope is narrower. If the connected agent document changes, request fresh consent. Disconnecting an account cancels pending requests bound to it and unissued requests for operations that could use it, even when another account is available. Reconnecting requires a new request.

The digest is lowercase SHA-256 hex of compact UTF-8 JSON for `[task.id, task.canonical_request_digest, task.decision.decision_id, reviewed_at, acknowledgements, choices]`. Sort object keys recursively, preserve array order and leave Unicode unescaped. The choices object contains the approval body without `consent`. Omit unused overrides and empty attachments. The owner SDK’s `reviewed_approval` helper constructs this body. The example timestamp and digest must be replaced for every review.

Read the returned task state. A narrower scope that excludes the operation cannot authorize dispatch. The owner receives `403` with a reason code for a hard denial. Invalidated approval requires a fresh request.

A `503` with `authzen_evaluation_failed` leaves an unexpired task pending with no reservation. Confirm again to repeat local authorization and the veto check. The agent receives no policy details.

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

## Independent authorization confirmation

An enrolled approver needs the distinct action `authorization.confirm`. Enrollment activates required proof for prepared owner changes. Revocation of the last such key does not enable bearer-only confirmation. Arrange a recovery approver before revocation. Treat this development feature as unsuitable for real-money use on a shared workstation.

Review the full prepared change. Use the returned authorization_challenge exactly, adding only approver_id and a unique jti. Its type is signet.authorization.confirm.v1. The wallet binds wallet_scid, prepared_digest, prior_snapshot_digest, acknowledgements, challenge and exp.

The signer must independently establish that the reviewed change is intended. Supply the Ed25519 JWS or enrolled WebAuthn proof object in proof alongside the original confirmation fields. The challenge expires after five minutes.

After a lost response, replay the identical signed confirmation to recover the receipt within 24 hours. Never change the input or reuse the same identifier for a different action. Task receipts and grants have distinct purposes. This endpoint remains owner-only.
