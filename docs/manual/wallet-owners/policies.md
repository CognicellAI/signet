---
title: Wallet authorization policies
---
Grants establish the maximum scope, call allowance, cumulative budget, and expiry an agent can hold. Policies add context-aware guardrails on top of those grants without reissuing grants or modifying connectors.

Signet evaluates policies **after** verifying the caller's `did:webvh` proof, checking `(iss, request_id)` business idempotency, and matching the operation's target bounds—and **before** reserving calls or spend in SQLite. A policy can **deny**, **force fresh owner approval (`step_up`)**, or **tighten** bounds, but it can never widen an owner's grant or authorize a request without an active grant.

## Local OPA Rego (built-in default)

Signet embeds the [Regorus](https://github.com/microsoft/regorus) OPA Rego evaluator with a built-in rule that enforces `grant.step_up` and connector-level `dynamic_step_up` rules. You can add up to 16 owner policies (up to 16 KiB each) through the loopback Owner Control API (`127.0.0.1:8091`):

- `GET /api/v1/policies` — list installed policy IDs, source, SHA-256 revisions, and enabled state.
- `POST /api/v1/policies` — install or replace a policy (`{"policy_id": "night-review", "source": "...", "enabled": true}`).
- `DELETE /api/v1/policies/{id}` — remove a policy.

Every module must declare `package signet.policy` and evaluate an object-valued `decision` rule. Built-ins that perform I/O or non-deterministic operations (`http.send`, `rand.intn`, `time.now_ns`, `uuid.rfc4122`, `print`, `trace`, `opa.runtime`) are rejected at install time, and evaluation is bounded (50,000 VM instructions, call depth 16, 50 ms timeout). Any undefined decision, runtime error, or unrecognized obligation fails closed to `deny`.

### Example: require fresh approval outside business hours

```rego
package signet.policy

default decision := {"verdict": "allow"}

outside_office_hours if input.context.hour_utc < 9
outside_office_hours if input.context.hour_utc >= 17

decision := {
    "verdict": "step_up",
    "reason_code": "outside_office_hours",
    "obligations": {"max_approval_ttl_secs": 120},
} if {
    input.context.wallet_labels.environment == "production"
    outside_office_hours
}
```

Install the rule and label the wallet through the Owner Control API:

```sh
curl --fail-with-body -sS -X PUT \
  -H "Authorization: Bearer $owner_token" \
  -H 'Content-Type: application/json' \
  -d '{"wallet_labels":{"environment":"production"}}' \
  http://127.0.0.1:8091/api/v1/settings

curl --fail-with-body -sS -X POST \
  -H "Authorization: Bearer $owner_token" \
  -H 'Content-Type: application/json' \
  -d '{"policy_id":"office-hours","source":"package signet.policy\n..."}' \
  http://127.0.0.1:8091/api/v1/policies
```

### Inputs available to Rego

| Path | Fields |
| --- | --- |
| `input.subject` | `agent_did`, `caller_kid`, `agent_scid`, `app_origin`, `denial_count` |
| `input.action` | `op`, `provider`, `manifest_sha256`, `enforcement_boundary`, `phase` (`invoke` / `request_grant`), `dynamic_step_up` |
| `input.resource` | `target_ref`, `args`, `grant_target`, `budget_amount` |
| `input.grant` | `grant_id`, `grant_version`, `used_calls`, `remaining_calls`, `limit_calls`, `budget_spent`, `budget_remaining`, `budget_max`, `expires_at`, `step_up` (or `null` before grant creation) |
| `input.context` | `wallet_scid`, `request_id`, `canonical_request_digest`, `occurred_at`, `weekday_utc` (`0` = Monday), `hour_utc`, `wallet_labels`, `agent_labels`, `owner_approved` |

Credentials, signed JWS tokens, and owner bearer tokens never enter `input`.

### Supported narrowing `obligations`

When multiple enabled modules evaluate, **deny** overrides **step_up**, **step_up** overrides **allow**, and the tightest (`min`) obligation wins:

| Obligation | Effect |
| --- | --- |
| `max_ttl_secs` | Caps the artifact lifetime passed to a `TargetEnforced` adapter (such as S3 SigV4 presigned URLs). |
| `max_budget_amount` | Denies the call (`pdp_obligation_exceeded`) if the request's `budget_amount` exceeds this bound. |
| `max_limit_calls` | Denies the call (`pdp_obligation_exceeded`) once `grant.used_calls >= max_limit_calls`. |
| `max_approval_ttl_secs` | Caps how long a pending `TASK_STATE_AUTH_REQUIRED` approval waits before expiring. |

When an owner explicitly approves a pending task, Signet re-evaluates policies with `input.context.owner_approved == true`: a Rego `step_up` verdict is satisfied by the owner's fresh approval, whereas a `deny` or exceeded obligation still blocks execution.

## Optional remote OpenID AuthZEN 1.0

Organizations that run a central authorization server (such as OPA, Cerbos, Topaz, or OpenFGA behind an OpenID AuthZEN 1.0 endpoint) can enable remote evaluation via `PUT /api/v1/settings`. Local Rego policies continue to evaluate first; if Rego denies, Signet does not call the remote PDP.

```json
{
  "pdp_mode": "authzen",
  "pdp_url": "https://policy.example",
  "pdp_discover": true,
  "pdp_credential_handle": "enterprise-pdp",
  "pdp_wallet_extensions": true
}
```

- **Discovery & auth:** With `pdp_discover: true`, Signet fetches `/.well-known/authzen-configuration` at setup and planned-handoff restore, verifying the same-origin HTTPS `access_evaluation_endpoint`. If `pdp_credential_handle` is set, connect an `http_auth` account with `provider: "authzen"` and `"scheme": "bearer"` first.
- **Privacy & fail-closed behavior:** Signet sends typed identity, action, `target_ref`, `budget_amount`, grant, and context metadata (`POST /access/v1/evaluation` with `X-Request-ID`), **never** raw `args` or provider credentials. Any HTTP error, missing `X-Request-ID` echo, unknown obligation key, or response exceeding 2 seconds fails closed to `deny` (`pdp_timeout` or `authzen_evaluation_failed`).
- **Step-up with `pdp_wallet_extensions: true`:** When a remote AuthZEN server returns `{"decision": false, "context": {"signet_verdict": "step_up"}}`, Signet pauses for owner approval—and requires a fresh `decision: true` when re-evaluated with `context.owner_approved: true`.
- Switch back to local-only evaluation anytime with `{"pdp_mode": "rego"}`.

See the [Owner Control API reference](../reference/owner-api.md) for exact request payloads and [Accounts and access](accounts-and-access.md) for managing grants and labels.
