---
title: Wallet authorization policies
---

Suppose you want to review refunds over $25. You can write that restriction once and reuse it. Publishing the rule gives nobody permission to issue refunds. That permission comes from a grant. Installing a provider pack also creates no grant.

To try this without writing a rule by hand, [review a refund in the browser](../operators/gui.md). To check why a request was blocked, [look up its decision](../reference/decisions.md#look-up-a-denial).

Signet generates one permit for each grant and tracks its usage. The local rules engine, Cedar, evaluates the permit together with restrictions that can block a request, pause it for approval or tighten a limit. Signet uses the same local decision for simulation, invocation and confirmation.

If two active, unexpired grants cover the operation, select one explicitly. Signet checks for ambiguity before comparing scope or remaining budget. It won’t switch to another grant after a denial. At the exact expiry time the grant is already unavailable.

## Publish and attach a revision

Use the authenticated loopback Owner API under `/api/v1`. Review `GET /grants` and `GET /policies` together. The owner companion also shows the affected grants. Review the exact source, scope, existing bindings and consumption before confirming any change.

Save this example as `review.cedar`. The Stripe example pack measures USD in cents. A refund of 2,500 cents ($25) passes this particular check. One cent more pauses the request for approval.

```cedar
@effect("step_up")
@reason("refund_review")
forbid(principal, action == Action::"stripe.refund.create.v1", resource)
when {
    context.cost.unit == "USD_MINOR" &&
    context.cost.amount > 2500 &&
    !context.approved_step_ups.contains("review@1")
};
```

[Test the draft](#test-before-you-install) before publishing. When you’re ready, use `signet --owner-sign-key owner-private.jwk policy create --id review --file review.cedar --revision 1`. The default is attachment-only. Add `--wallet-wide` to apply this revision to current and future grants and replace the active sibling. Older pins remain effective. Omitting the revision uses the source SHA-256. Use an explicit revision for a step-up guard.

For a new grant, include `"attachments":[{"policy_id":"review","policy_revision":"1"}]` in the reviewed `grant`. Signet regenerates the permit from reviewed fields, verifies the attachments and saves both together. For existing grants submit the full replacement bindings under `rebind` in `POST /authorization/prepare` or save this array as `changes.json` and run `signet --owner-sign-key owner-private.jwk grant rebind changes.json`.

```json
[
  {"grant_id":"grt_example","grant_revision":2,
   "attachments":[{"policy_id":"review","policy_revision":"1"}]}
]
```

Every supplied grant revision must still match. A stale grant, duplicate binding or missing rule aborts the batch. A successful rebind advances only changed grant revisions and preserves calls and spend. To detach all rules use an empty array of attachments. `signet policy delete ID` reviews the whole ID and requires typing it to confirm. Any current or historical reference prevents deletion. Historical and revoked revisions keep their bindings for restoration. Inspect them with `GET /grants/{id}/revisions` or `signet grant revisions GRANT_ID`.

## Rule contract

Each source contains one Cedar policy, at most 16 KiB. There is no fixed limit on stored revisions or the number of rules in a decision. Signet evaluates the wallet-wide rules and the selected grant’s attachments, including each distinct revision once. A decision that misses its deadline cannot authorize dispatch. IDs, revisions and reason codes contain 1–64 ASCII letters, digits, dots, hyphens or underscores.

- A plain `forbid` is a hard denial. An optional `@reason("maintenance")` supplies an owner reason.
- An approval restriction needs `@effect("step_up")` and a mandatory negative membership check for the exact revision. A guard hidden inside a disjunction is invalid. Confirmation applies to that task and the recorded revisions only. Any new, unsatisfied step-up or changed binding invalidates consent. Submit a fresh request ID for a canceled task.
- An obligation uses a separate `permit` with a positive decimal `@max_response_bytes("65536")` for wallet-executed operations or `@max_artifact_ttl("30")` for S3. Restrict the action to adapters that can enforce the bound. Matching caps combine by minimum. A matched unsupported bound or any evaluation error denies execution.
- No owner-authored permit enters the grant authorization set. The obligation pass runs only after a concrete local allow.

For a just-in-time invocation, the approval summary lists the matching step-up revisions for the requested grant and action. For a grant-only request, Signet checks hard denials against the proposed grant and checks again with the limits and target you approve. Issuing a grant consumes no calls or spend. Future invocations still require their own policy checks.

Use `principal` for the agent, `action` for the operation and `resource` for the grant. Grant attributes include `used_calls`, `limit_calls`, `budget_spent`, `budget_max`, `revoked`, `revision` and `expires_at`.

Context includes `args`, `cost.amount`, `cost.unit`, `wallet_scid`, `caller_kid`, `app_origin`, `manifest_sha256`, `phase`, `now`, `hour_utc`, `weekday_utc` (Monday is 0), `approved_step_ups`, and wallet and agent labels as sets of strings such as `context.wallet_labels.contains("incident=active")`. Use `has` before reading optional fields.

Costs are signed 64-bit integers. Call-only operations have zero monetary cost.

For a record array named `changes`, Cedar evaluates every row with the original scalar arguments and three facts. Use `context.args.changes_item` for the complete current record, `context.args.changes_index` for its zero-based position and `context.args.changes_count` for the total. For example, a forbid condition can use `context.args.changes_item.path like "protected/*" && context.args.changes_item.op == "delete"`. Replace old column sets and maxima with row conditions.

Every row must pass. A hard denial blocks the complete invocation. Approval requirements accumulate and the tightest execution bounds apply. Signet dispatches the ordered batch once. Simulate a prohibited final row and swapped field pairings before publication.

## Test before you install

Use a wallet with the Stripe example installed. Set `wallet` to its directory and run the commands beside `review.cedar` with `jq` installed. At 3000 cents, expect the draft to require approval. Then change the amount to 2500 and repeat. That amount should pass this rule.

```sh
signet --dir "$wallet" policy sample --op stripe.refund.create.v1 > sample.json
jq '.draft={policy_id:"review",policy_revision:"1",enabled:true} |
    .resource.args.amount_cents=3000 |
    .resource.grant_target.max_amount_cents=5000' sample.json > input.json
signet --dir "$wallet" policy test --input input.json --policy review.cedar
```

Supply `--args FILE` for an operation without sample arguments. Edit the grant independently of the invocation. Each grant can specify its own `op`, `target`, `wallet_scid`, `budget_unit` and `manifest_sha256`. The action digest must match the installed operation. A stale grant digest produces `manifest_drift`.

Use JSON booleans for `revoked` and integers for `version` and `usage_version`. Invalid supplied values reject the simulation.

For selection tests supply `grants` instead of `grant` and optionally specify `action.grant_id`. The adapter derives the cost from arguments. Change `context.occurred_at` to test time boundaries.

Simulate confirmation by copying the returned `step_up_policy_ids` into `context.approved_step_ups`. Agents cannot supply these approvals on the wire.

`POST /policies/simulate` accepts the same object under `input` and an optional `policy_source` string. Drafts simulate publication alongside other installed policies. The result includes the decision ID, digest, verdict, reason, selected grant, revisions, firing policies, mandatory bounds and exclusive validity deadline. Simulation creates no tasks, consumes no quota, emits no authorization events and skips any configured remote veto.

## Signet AuthZEN 1.0 veto profile v1

Set `pdp_mode` to `authzen` in `PUT /settings`, with an HTTPS `pdp_url`, optional `pdp_discover` and optional `pdp_credential_handle` for an origin-bound AuthZEN bearer credential. Use `{"pdp_mode":"cedar"}` for local-only mode. The default endpoint is the base URL plus `/access/v1/evaluation`. Discovery must return the configured issuer and a same-origin endpoint.

Only a local allow produces a remote POST. The subject contains the agent ID, key ID and application origin. The action names the operation, provider, manifest and phase. The resource contains the validated target reference and cost. Context carries wallet SCID, time, owner confirmation state, selected grant and revision. No raw arguments, provider payloads, proofs or unrelated grants are sent.

Return HTTP 200, echo the exact `X-Request-ID` and send `{"decision":true}` or `{"decision":false}`. Optional response context keys are `reason_admin`, `reason_user` and `reason_code`. They have no enforcement effect. Timeouts after two seconds, malformed responses, remote approval instructions and remote bounds all deny execution. If the veto service fails during confirmation, the task remains pending until its deadline. Confirm again to repeat all checks. An explicit veto cancels the task. Simulation reports `authzen_skipped: true` when configured.

## Storage and transfer

Schema 21 is a breaking development cutover. Signet refuses incompatible databases and never resets them automatically. Keep older wallets intact. Use a fresh directory for this build.

Planned handoff preserves bindings, counters, revocations and settings. Backup recovery revokes restored grants. Both invalidate pending approvals. The agent document version travels with each task in the wallet snapshot. A changed version requires fresh consent for pending requests. The destination validates source digests and manifest pins before activation. Historical native grants keep their original adapter for validation after an offline manifest replacement. An active grant must still match the installed adapter.

When AuthZEN is configured, backup recovery and handoff both check the configured credential and repeat discovery if enabled. Before creating the destination, Signet sends an empty HTTPS `OPTIONS` request to the pinned evaluation endpoint with the configured bearer credential, if any. Allow two seconds for this check. A successful status is accepted unless `Allow` excludes POST. A POST-only route can return 405 with `Allow: POST`.

A failed check leaves the destination uncreated. Correct the route or credentials and retry with the same bundle. The probe verifies reachability. Each locally allowed invocation still requires a successful AuthZEN decision.

## Standing access

Schema 21 and archive format 4 require a fresh development wallet. This includes replacing development stores that lack the agent document version on tasks. Preserve older stores separately and re-author grants. There is no migration.

Start with one call for an hour. Choose a budget on metered operations. Each unlimited choice requires separate owner acknowledgement, including on a later revision. Review the risk of repeated actions and any artifact lifetime. Revocation blocks new operations and cannot recall an issued artifact.

Cedar omits absent ceiling attributes. Guard optional reads with expressions such as `if resource has limit_calls then resource.used_calls < resource.limit_calls else true`. Calls and metered usage still accumulate. Check finite limits in simulation and inspect the active grant before approving unattended use.
