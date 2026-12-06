# Wallet authorization policies

Every operation needs an owner grant. A policy can deny it, require fresh owner approval, or impose tighter bounds. Signet still validates the connector and target, checks the owner’s grant, and reserves calls and budget atomically before dispatch. The same rules apply when a pending task is approved. Authenticated operation discovery reads the wallet’s listings and grants without evaluating policies.

## Local Rego

The wallet ships with Regorus and a default Rego rule. To add a rule, submit JSON to the loopback Owner Control API using its owner bearer token.

| Request | Purpose |
|---|---|
| `GET /api/v1/policies` | List stored policy IDs, source, revisions, and enabled state. |
| `POST /api/v1/policies` | Install or replace a policy with `{"policy_id":"night-review","source":"…","enabled":true}`. The enabled default is `true`. |
| `DELETE /api/v1/policies/{id}` | Remove an owner policy. |
| `PUT /api/v1/settings` | Set `wallet_labels` or `agent_labels`. Each supplied map replaces that map. Agent labels are keyed by agent DID. |

Each policy is one UTF-8 Rego module, in `package signet.policy`, with an object-valued `decision` rule. Signet compiles the module on install. An undefined decision, evaluation error, unknown obligation, or invalid bound denies the operation. Use fixed reason codes for audit and troubleshooting.

For example, this policy requires fresh approval outside 09:00–16:59 UTC for a production wallet. Its approvals expire after at most two minutes.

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

Wallet policy inputs include the verified agent DID and pinned Connect app origin, the normalized operation and its validated arguments for local evaluation, the grant and its counters, owner approval state, UTC time, and owner-managed labels. Use `input.context.wallet_scid` for a wallet identifier that survives domain changes. `weekday_utc` starts at zero for Monday. No custody credentials or wire signatures enter policy input.

Enabled modules are evaluated independently. Deny wins over step-up, step-up wins over allow, and the tightest bound wins. An approved step-up is re-evaluated against the current policy and grant. It can still be denied.

| Obligation | Enforcement |
|---|---|
| `max_ttl_secs` | Caps the lifetime the wallet passes to the capability adapter when issuing an artifact. |
| `max_budget_amount` | Caps the amount on this operation in the connector’s units. The owner’s cumulative budget still applies. |
| `max_limit_calls` | Caps total calls on the matching grant using Signet’s existing atomic reservation. |
| `max_approval_ttl_secs` | Caps the time the owner has to approve a pending request, measured from task creation. At approval, the wallet uses the earlier of the stored deadline and the current policy deadline. |

Wallet transfer bundles carry policies and labels. Restore verifies the module digests. A planned handoff also revalidates AuthZEN metadata when discovery is configured.

## Remote AuthZEN

To add an enterprise PDP, set the following on `PUT /api/v1/settings`. Local Rego continues to apply.

```json
{
  "pdp_mode": "authzen",
  "pdp_url": "https://policy.example",
  "pdp_discover": false,
  "pdp_wallet_extensions": false
}
```

The default evaluation path is `/access/v1/evaluation` relative to the configured PDP base. With `pdp_discover: true`, Signet verifies AuthZEN metadata and pins its same-origin HTTPS evaluation URL. For bearer authentication, store an origin-bound `http_auth` account for provider `authzen` and set `pdp_credential_handle`. Set `pdp_mode` to `rego` to remove remote evaluation.

Signet sends an AuthZEN Evaluation request with an `X-Request-ID` and verifies the response echo. HTTPS failures, malformed responses, and evaluations exceeding two seconds fail closed. The remote request includes typed identity, operation, target, budget, grant and context facts. Raw provider arguments and credentials stay out of the evaluation body.

Standard AuthZEN `decision: true` allows and `decision: false` denies. With `pdp_wallet_extensions: true`, Signet also understands a false decision with `context.signet_verdict: "step_up"` and the typed `context.obligations` above. A remote PDP requiring step-up must return a fresh positive decision after receiving `context.owner_approved: true`.

See [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md) and the [verification evidence](acceptance.md#policy-decision-engine).
