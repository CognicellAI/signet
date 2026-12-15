# Standing delegation

**Accepted · Consumer validation pending · 14 December 2026** · [ADR-0021](../decisions/0021-standing-delegation.md) · [Authoritative PDP](../decisions/0019-authoritative-pdp.md)

## Owner outcome

> Let my engineering agent work in this repository until I revoke access. Allow changes on development branches, protect sensitive paths and require my approval for infrastructure changes.

An owner can delegate a recurring operation without guessing how many times it will run or choosing a fictional end date. Each operation still needs its own grant. The repository, branch and record restrictions belong in the reviewed scope and Cedar policies. A travel booking can still have a single call, a Friday deadline and a budget in the provider's declared unit.

RC4 requires a [positive limit of at most 100,000 calls and a future expiry](../../src/policy.rs). Its budget is already optional. AEPv2 reported a year-long grant with eight writes per operation. The ninth write can fail in the first hour. Raising the count and extending the date hides the owner's intent and still creates two maintenance deadlines.

## Decision

Make call count, expiry and applicable cumulative budget independently optional for every grant, whether proposed by the owner or requested by a connected agent. Keep one grant model, the existing manifest contract and the single authoritative Cedar PDP. Standing permission remains revocable at the wallet. Retain a connected agent identity, wallet identity, operation, reviewed target, credential binding and applicable manifest digest. Keep key pins, attachments, approval settings and per-operation constraints. An omitted quantitative ceiling never relaxes any of these.

The cost of removing both call and time ceilings is persistent exposure to a compromised caller. A mistaken policy may permit repeated effects until someone intervenes. Revocation prevents future issuance and dispatch. It cannot undo completed writes or recall artifacts already accepted by a downstream verifier. Show this risk before confirmation.

## Owner contract

Require all three keys on a complete owner grant. Use explicit JSON null for an absent ceiling. Reject missing keys, duplicate keys, wrong types, strings, zero and negative values. Reject unrepresentable timestamps and numbers. Preserve the distinction between missing and null during decoding. Never infer standing authority from a default, a failed parse, or a missing UI control.

| Field | Finite value | Explicit null |
|---|---|---|
| `limit_calls` | Integer from 1 through 100,000 | No cumulative call ceiling |
| `expires_at` | Representable future UTC Unix timestamp in seconds, exclusive | No scheduled expiry |
| `budget_max` | Positive integer in the adapter's declared unit, only on metered operations | No cumulative budget ceiling when metered. Inapplicable otherwise |

For example, these are the limit fields of an unmetered standing grant.

```json
{
  "limit_calls": null,
  "expires_at": null,
  "budget_max": null
}
```

### Prepare, simulate and confirm

1. Start a new guided draft at one call and one hour. For a metered operation require a positive owner-entered budget or an explicit choice to remove it. Do not invent an amount. Keep each unlimited choice separate and off by default. Apply identical validation to CLI, Owner API, companion and native Cedar workflows.
2. Prepare the full change. Return a server-derived, sorted `required_acknowledgements` list per affected grant in the digest-bound review. Use `no_call_limit`, `no_expiry` and, only if metered, `no_budget_limit`. Include unchanged unlimited dimensions when reviewing a new grant revision. Show the agent, account, operation, target, restrictions, approval behavior, current usage and any artifact lifetime. Display “No call limit”, “Until revoked”, “No budget limit” or “Not metered” as applicable. Remaining finite limits can still stop use.
3. Simulate with the exact proposed values and current snapshot. Explain the result and any remaining ceilings. Simulation grants no authority. Drafting a rule cannot disable a grant ceiling.
4. Collect affirmative owner choices for each required acknowledgement. Confirmation carries the reviewed digest and exact acknowledgement list for each grant, keyed by its reviewed change position. For the example above the list is `["no_call_limit","no_expiry"]`. Reject missing, duplicate, extra or mismatched acknowledgements. Rebuild and compare the review under the writer lock, including usage, revisions, manifest pins, policy bindings and acknowledgement requirements. A stale or partial confirmation commits nothing. Direct revocation never requires these acknowledgements.

## Agent requests over A2A

Use the same grant model for both signed [SendMessage flows](../contracts/a2a-v1.md). The operation contract supplies the target and invocation schemas, supported meter and unit, and enforcement boundary. Signet owns the request, consent and evaluation rules. No agent platform, repository, merchant or provider identifier selects a different authorization path.

| Flow | What the agent supplies | Effect of owner approval |
|---|---|---|
| `request_grant` | Operation, grant target in `args` and requested limits in `jit_grant` | Issue the reviewed grant and return its ID in authenticated task metadata. No provider call. |
| `invoke` with `jit_grant` | Operation, exact invocation arguments and a fallback request for authority | If eligible, derive the target from the validated invocation. Review both the immediate action and future access. Re-evaluate before dispatching the original action at most once. |
| `invoke` without `jit_grant` | Operation and invocation arguments | No request for new authority. Existing grant and step-up rules apply. |

For example, a connected inventory agent can request ongoing read access to one warehouse. The operation and target below are illustrative and would come from the installed catalog. This is the proposed JSON data part of a signed message.

```json
{
  "wallet_did": "did:webvh:example:wallet.example",
  "request_id": "stock-read-001",
  "action": "request_grant",
  "op": "inventory.stock.read.v1",
  "args": {"warehouse": "north"},
  "jit_grant": {
    "reason": "Monitor stock levels in the north warehouse",
    "requested_limit": null,
    "requested_ttl_secs": null,
    "requested_budget_max": null
  }
}
```

- Require a complete `jit_grant` for `request_grant`. When supplied on either flow require a reason and all three requested ceiling keys. Reject omissions and invalid values. Explicit null requests no ceiling on that dimension, or marks an unmetered budget inapplicable. Treat the reason as untrusted display text. The signed caller identity and validated operation determine the request.
- Validate finite counts and budgets as for owner grants. A finite TTL is a positive whole number of seconds. At approval, use checked arithmetic to derive a representable expiry. Bind the reviewed deadline to confirmation so a delay cannot extend it. A null TTL requests no scheduled expiry. The request proof and pending task still expire.
- An eligible request pauses at `TASK_STATE_AUTH_REQUIRED`. Bind the owner review to the authenticated agent, task ID, signed request digest, target, selected credential, policy attachments, immediate action if any and final limits. Apply the same consent checks as direct authoring. The owner may deny, retain or narrow each requested dimension. For example, approve 100 reads for 30 days instead. Reject widening a finite request to null or increasing a finite bound. The agent cannot select credentials, consent on the owner's behalf, or suppress future approvals.
- Default recurring use to step-up. Require a separate owner choice for unattended use. A one-time approval must never imply consent to future use. Allow the owner to narrow a fallback to one call with a finite deadline. Any applicable metered budget must be finite or explicitly acknowledged as uncapped. Recheck current Cedar restrictions and enforce all approval requirements before execution.
- A fallback can open review only when no matching grant exists and no explicit grant was selected. An applicable grant follows ordinary evaluation. A denial, stale explicit grant, ambiguity or exhausted grant cannot trigger automatic replacement or renewal. Preserve request idempotency and authenticated task polling. Replays never issue another grant or repeat the provider action. Each later invocation needs a fresh signed request and current authorization.

RC4 still uses finite call and TTL fields on the wire. This design changes their semantics and requires coordinated client and wallet updates.

## Enforcement

- **Cedar.** In the [Grant schema](../../src/pdp/schema.rs), make the three ceiling attributes optional. Omit absent attributes from the Cedar entity. Expose typed values when present. Use presence guards in [generated permits](../../src/pdp/rules.rs) and validate owner rules against that same schema. Never substitute a maximum integer or far-future date. For example, the call condition is `(if resource has limit_calls then resource.used_calls < resource.limit_calls else true)`. Keep nonnegative cost, exact units, identity, scope, pins, revocation and every record check unconditional. Compile and digest the revised source for every grant revision.
- **Selection and explanation.** Apply expiry only when present, including implicit selection, simulations, listings, revision review and pending tasks. Preserve ambiguity rejection. Use the same [local evaluation](../../src/pdp/cedar.rs) for simulation and invocation. Distinguish absent ceilings from remaining zero in owner evidence. A finite call cap denies at equality, expiry denies at or after the timestamp, and exact remaining budget can be spent. Restrictions can narrow a standing grant, require approval or deny it.
- **Accounting.** Keep counting calls and metered usage even without ceilings. Use checked arithmetic and deny before dispatch on overflow or invalid state. Retain the single-writer reservation, revision and usage checks, idempotency, pre-dispatch release and uncertain-outcome charging rules. A batch consumes one invocation. Rebinding or removing a ceiling must never reset counters. Treat removing a ceiling as widening authority. Preserve the existing reviewed replacement and revocation semantics.
- **Time and custody.** Keep the finite decision freshness window and policy clock boundaries. Intersect with grant expiry only when present. Keep proof, nonce, task, consent, credential and network deadlines independent. At [dispatch](../../src/runtime.rs), recheck current authority and any finite deadline. Wallet-executed calls retain transport timeouts. For target-enforced issuance, take the minimum of the mandatory finite adapter maximum, any requested or Cedar TTL and any remaining grant lifetime. Recompute immediately before issuance. Deny missing adapter bounds, zero lifetime or arithmetic errors. A 300-second adapter cap with a 60-second Cedar cap permits at most 60 seconds under a standing grant, or 20 seconds if the grant expires in 20. Preserve artifact redaction at expiry.
- **Revocation.** Recheck the writer lease, active connection and current grant revision before use. Invalidate stale reviews and pending approvals after revocation, restriction changes or key changes. No reusable decision authorization survives a revision change. A previously completed request remains subject to the existing replay and disclosure rules.

## Persistence and rollout

Use a new policy database version after RC4 schema 20. Make only grant call and expiry ceilings nullable alongside the existing nullable budget. Enforce finite bounds in the store and validate timestamps at authoring. Audit every SQL predicate, including conditional updates, for null semantics. Preserve explicit nulls in current and historical grant representations, reviews, client models, exports and evidence. Keep task and nonce deadlines mandatory. Store the reviewed limit choices with the immutable revision and include them in review integrity checks. Keep credentials and raw requests out of decision telemetry.

Portable handoff preserves absent ceilings, finite values, counters, revocations and pins. Verify regenerated permits and dependencies before activation. Retire the source writer. Backup recovery keeps restored grants revoked and invalidates pending approvals. Preserve the existing reconnect and key-rotation rules. Refuse incompatible stores and archives without modifying them. Use a fresh development wallet and re-author grants. No migration, sentinel conversion or compatibility mode.

Update the [North Star](../narrative/north-star.md), [delegated-use contract](../../delegated-use.md), [A2A contract](../contracts/a2a-v1.md), [owner API](../manual/reference/owner-api.md), client schemas, examples and operator guidance with the implementation. No new dependency, process, network round trip or provider-specific logic is needed.

## Acceptance before release

| Evidence | Required result |
|---|---|
| Authoring | Exercise all eight metered combinations and four unmetered combinations. Reject finite unmetered budgets, omitted or malformed fields, missing consent and stale or swapped reviews. Verify all authoring interfaces agree. |
| Agent requests | Exercise both signed flows, including mixed finite and null requests, narrowing, attempted widening, task expiry, missing consent, denial and replay. Verify zero dispatch for grant-only approval, one dispatch at most for JIT invocation, no fallback around a denial, and independent consent for unattended reuse. |
| Cedar and simulation | Compare simulation, signed invocation and decision explanations for absent attributes, optional-field guards, finite boundaries, wrong target, wrong unit, revoked or ambiguous grants, protected final rows, step-up and hard denial. Invalid policies fail closed. |
| Quota and recovery | Race two requests for the final call and final budget unit. Check overflow without caps, duplicate request IDs, failed preflight, unknown outcome, restart and rebind. Usage stays monotonic except for permitted releases. |
| Lifetime and revocation | Advance a controlled clock across approval, policy, grant and artifact deadlines independently. Revoke during pending approval and before dispatch. Verify that new issuance stops and existing artifacts remain usable only for their bounded lifetime. |
| Portability | Test Service Host Move and Portable Domain Rename with active and revoked standing and finite grants, including dead-host recovery. Verify counters, source lockout, new audience, backup revocation and refusal of schema 20 without data loss. |
| Consumer exercise | In a disposable environment, authorize an unfamiliar repository without filename pins. Complete more than eight permitted writes on one operation, deny protected changes, verify a head-bound merge, progress to another task without grant edits, then revoke and demonstrate denial. |

The consumer exercise validates this proposed change separately from RC4's path and batch validation. No deployment or expansion of existing grants is part of this proposal.
