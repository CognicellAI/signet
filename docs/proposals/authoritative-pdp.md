# One Authoritative Policy Decision Point: Cedar + OpenID AuthZEN 1.0

Draft for review · 14 December 2026 · Breaking development change

## Decision requested

Replace Signet's split authorization stack with **one definitive, pure local Policy Decision Point (PDP)** powered by embedded **Cedar (`cedar-policy`)**, behind Signet's `PolicyDecisionPoint` trait seam, paired with **OpenID AuthZEN 1.0** as the PEP ↔ PDP contract and optional post-`Allow` remote enterprise veto.

Specifically:

1. **Collapse two authorities into one.** Delete all authorization decision logic from `PolicyStore` (`src/policy/pdp_store.rs`, `src/policy.rs`) and `CapabilityAdapter::evaluate_grant()`. Every local authorization verdict—live invocation, step-up re-evaluation, and simulation—runs through one strictly pure, zero-I/O function on the `PolicyDecisionPoint` trait: `pdp.evaluate(RequestFacts, WalletSnapshot) -> LocalDecision`.
2. **Adopt Cedar as the single supported local implementation.** Preserve `PolicyDecisionPoint` as an internal architectural seam with `CedarPdp` as its sole supported implementation. Keep **Grants** as first-class stateful wallet entities (credential binding, running usage counters, kill switch, and revision history) whose permissions compile to **Cedar `permit` policies**. Express hard denials and step-up rules as **Cedar `forbid` policies**, and conditional dispatch-time bounds in a dedicated Cedar obligation pass. Drop `regorus` and separate JSON Schema restriction matchers.
3. **Keep OpenID AuthZEN 1.0 as the external enterprise veto.** Keep the AuthZEN `(subject, action, resource, context)` model as the evaluation contract and retain remote AuthZEN 1.0 over HTTPS as an explicit, async post-`Allow` orchestration step (narrowing veto only—can deny, never grant).
4. **Separate authorization removal from execution primitives.** Remove native provider-specific authorization logic (`evaluate_grant()`) across *all* providers, while retaining required `TargetEnforced` cryptographic execution primitives (such as S3 SigV4 presigning in `src/providers/s3.rs`) alongside declarative `WalletExecuted` packs. Both expose typed input schemas that auto-generate **Cedar Action Schemas**. Provider packs stay 100% Cedar-free.
5. **Gate ADR approval on a 6-case Cedar prototype.** Validate Cedar's two-pass step-up and obligation semantics, pack schema generation, and operational footprint before recording the successor ADR and starting implementation.

This supersedes the overlay model in [pluggable-pep-pdp-policy-engine.md](pluggable-pep-pdp-policy-engine.md) and will be finalized in a successor ADR updating [ADR-0009](../decisions/0009-declarative-capability-manifests.md) and [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md).

---

## Why change: today's two-authority split

Today Signet splits authorization across two sequential authorities:

1. **Authority #1 (`src/policy/pdp_store.rs` + `adapter.evaluate_grant`)** filters grants in SQL and Rust (`revoked`, `expires_at`, `used_calls`, `pinned_kid`, `manifest_sha256`), evaluates pack matchers (`exact`, `prefix`, `lte`, `in_grant_array`, `step_up_above`), computes `budget_amount` and `dynamic_step_up`, and checks cumulative spend.
2. **Authority #2 (`src/pdp.rs`)** runs a Regorus + AuthZEN overlay *only* on grants that survive Authority #1—looping through eligible grants until one passes (silently falling through on overlay denial), while `src/policy.rs` re-checks step-up flags and re-runs `evaluate_grant()` up to three times across invocation and approval.

Consequences:
- A single policy change spans storage queries, adapter matchers, and overlay Rego.
- Policy simulation cannot explain real rejections that happen before the overlay runs.
- Grant target constraints and custom policies live in two different models, and policies cannot be attached to individual grants.

### Proposed architecture & component boundary

```mermaid
flowchart TD
    R[Verified request + normalized facts + immutable snapshot] --> C[Pure Local PDP: CedarPdp]
    C --> D{Local decision}
    D -->|Deny| X[Reject]
    D -->|Step-up| H[Pause AUTH_REQUIRED for owner approval]
    D -->|Allow + bounds| A{Remote AuthZEN veto configured?}
    A -->|No| E[OCC commit + reserve + dispatch]
    A -->|Yes| Z[Async Remote AuthZEN 1.0 veto]
    Z -->|Allow| E
    Z -->|Deny or error| X
```

| Component | Responsibility | Explicitly forbidden |
|---|---|---|
| **Owner UI, CLI & API** | Review, create, version, attach, bulk-rebind, and revoke grants and policies through one administration API | Never trusts client-supplied summaries; wallet always regenerates and validates Cedar |
| **CapabilityAdapter (Declarative packs & `TargetEnforced` adapters)** | Define closed-world `input_schema`, extract normalized args + `(cost, unit)` + `target_ref` + flat facts, construct upstream requests or presigned artifacts strictly from validated normalized args + enforced bounds, filter outputs | Zero authorization checks (`evaluate_grant()` deleted); zero Cedar in packs |
| **PolicyStore (SQLite)** | Read immutable `WalletSnapshot` (raw grants, agent state, settings, usage counters, Cedar policies, epochs); run strict OCC verification, atomic `AUTH_REQUIRED → WORKING` transitions, and call/spend reservations at commit | Never filters grants for eligibility/revocation/expiry/budget or checks approval flags |
| **Local `PolicyDecisionPoint` (`CedarPdp`)** | Strictly pure, zero-I/O evaluation: select grant, check lifecycle/key-pin/manifest/expiry/quota/budget, run Pass 1 authorization and Pass 2 obligations, return `LocalDecision` | Never performs network I/O, touches SQLite, handles credentials, or overturns a hard Cedar `Deny` |
| **Remote AuthZEN Veto (optional)** | Explicit async PEP step invoked *only* after local `CedarPdp` returns `Allow`; sends allowlisted AuthZEN 1.0 request to enterprise PDP | Never runs before local pass; can only veto (`Deny`), never grant or widen |
| **Wallet Service & Custody** | Verify RFC 9421 / JWT proof, replay, and `(iss, request_id)` idempotency; bind owner approval; verify decision integrity & OCC; inject secrets or presign only at dispatch | Never alters PDP verdicts or releases raw secrets |

---

## Standards & why Cedar + AuthZEN

| Layer | Standard | Role in Signet |
|---|---|---|
| **Local PDP Engine** | **Cedar (`cedar-policy`)** | Sole supported implementation of `PolicyDecisionPoint`; evaluates grants (`permit`), denials & step-ups (`forbid`), and conditional bounds against auto-generated **Cedar Schemas** |
| **PEP ↔ PDP Contract & Enterprise Veto** | **OpenID AuthZEN 1.0** | Canonical `(subject, action, resource, context)` evaluation model and optional remote HTTPS enterprise veto (OPA, AWS Verified Permissions, Cerbos, OpenFGA, etc.) |

Why **Cedar** fits a cryptographic wallet:
- **Mathematically guaranteed `forbid > permit`:** Cedar's formally verified algorithm enforces default-deny and guarantees `forbid` always overrides `permit`. User-authored restrictions live in the same engine as owner grants yet *cannot* escalate authority or override revocation.
- **Static schema validation against adapters:** Every operation's closed-world `input_schema` compiles to a Cedar Schema. Both synthesized grant `permit` policies and custom owner rules are statically type-checked before saving.
- **Safe-by-construction TCB:** Pure Rust, single binary, zero daemons, checked 64-bit signed `long` integer arithmetic, native `datetime` and `duration`, ReDoS-free wildcard `like` matching, native `ip()` CIDR matching, guaranteed termination (no loops or recursion), and zero impure network/clock built-ins.
- **1-to-1 AuthZEN alignment:** Cedar's `(principal, action, resource, context)` maps directly onto AuthZEN 1.0's `(subject, action, resource, context)`.

AuthZEN 1.0 defines a Boolean `decision` with extensible `context`. Signet publishes a small, versioned **Signet AuthZEN Profile** specifying wallet-specific request/response `context` conventions with shared conformance vectors.

---

## Data model: Grants (stateful entities) + Policies (Cedar)

### Grants as first-class stateful entities
Cedar is stateless; it cannot hold credential handles, mutable spend counters, or a revocation kill switch. A **Grant** (`Grant::"<id>"`) is a first-class stateful entity in SQLite—**not** a second authorization engine—holding:
- **Ownership & binding:** `wallet_scid`, `agent_did`, optional `pinned_kid`, `credential_handle`, `op`, pinned `manifest_sha256`.
- **Lifecycle & metering:** `grant_id`, `revision`, `revoked`, `expires_at`, `used_calls`, `budget_spent`, `budget_unit`, `usage_version`. Consumption belongs to `grant_id` and survives policy edits and grant revisions.
- **Owned Cedar `permit` policy:** synthesized and schema-validated by the wallet when the owner confirms the grant.
- **Attached policy bindings:** explicit `(policy_id, immutable_revision)` references.

### Reusable Policies (Cedar)
A revisioned policy carries one explicit kind—**hard deny** (`forbid`), **approval restriction** (`forbid` with `@effect("step_up")`), or **bound-only restriction** (`permit` in the obligation set with `@max_*` annotations). A policy alone can never authorize an operation.
- **Reusable by default:** Attached policies do **not** hardcode `resource == Grant::"..."`. They write generic `resource` clauses so the same immutable `(policy_id, revision)` can be attached to many grants; the PDP scopes evaluation simply by loading only the selected grant's attached policies plus wallet-wide policies into the evaluation set.
- **Attached policies** pin an immutable `(policy_id, revision)`. Publishing a new revision leaves existing grants pinned until the owner approves rebinding. Provide **atomic bulk rebinding** in the owner API so emergency tightening across many grants takes one review.
- **Wallet-wide policies** apply immediately on owner confirmation to every evaluation in the wallet.
- **Owner review invariant:** Because determining whether an edit to an arbitrary policy weakens or tightens it is undecidable in general, *every* policy creation, edit, rebind, or removal requires explicit owner review and shows affected grants. Block deletion of referenced revisions and fail closed on missing bindings. Installing a pack creates zero authority.

### Concrete owner example

Owner creates a grant: *"Allow Agent A to purchase from Supplier X, up to $1,000 total, max 20 purchases, until Dec 31"* and attaches a reusable rule `pol_over_250@rev3`: *"Require approval over $250."*

**Synthesized Grant `permit` policy (Pass 1):**
```cedar
@grant_id("grt_01")
@grant_revision("1")
permit (
    principal == Agent::"did:webvh:...:agent-a",
    action == Action::"commerce.purchase.v1",
    resource == Grant::"grt_01"
)
when {
    !resource.revoked &&
    context.manifest_sha256 == "<pinned_manifest_sha256>" &&
    context.args.supplier == "Supplier X" &&
    context.cost.unit == "USD_CENTS" &&
    resource.budget_spent + context.cost.amount <= 100000 &&
    resource.used_calls < 20 &&
    context.now < datetime("2027-01-01T00:00:00Z")
};
```

**Reusable attached step-up `forbid` policy (`pol_over_250@rev3`, Pass 1):**
```cedar
@effect("step_up")
@reason("over_250_usd")
forbid (
    principal,
    action == Action::"commerce.purchase.v1",
    resource
)
when {
    context.cost.amount > 25000 &&
    !context.approved_step_ups.contains("pol_over_250@rev3")
};
```

**Reusable bound-only policy (`pol_cap_response@rev1`, Pass 2 obligation set):**
```cedar
@max_response_bytes("65536")
permit (
    principal,
    action == Action::"commerce.purchase.v1",
    resource
)
when {
    context.cost.amount > 10000
};
```

Assuming `$400` already spent (`budget_spent = 40000`) and `4` calls used (`used_calls = 4`):

| Request | Pass 1 (Cedar) | Pass 2 (Obligations) | Signet Verdict | Effect |
|---|---|---|---|---|
| `$150` from Supplier X | `Allow` | `max_response_bytes = 65536` | **Allow** | Reserve `1` call + `15,000` cents; enforce `65536` B cap |
| `$300` from Supplier X (initial) | `Deny` (only `@effect("step_up")` fired) | *(skipped)* | **StepUp** | Pause in `AUTH_REQUIRED` without reserving |
| `$300` from Supplier X (after bound approval) | `Allow` (`approved_step_ups` satisfies `pol_over_250@rev3`) | `max_response_bytes = 65536` | **Allow** | Atomic `AUTH_REQUIRED → WORKING`, reserve, dispatch |
| `$700` from Supplier X | `Deny` (permit false: `$1,100 > $1,000`) | *(skipped)* | **Deny** | Cumulative budget exceeded; approval cannot override |
| `$100` from Supplier Y | `Deny` (permit false) | *(skipped)* | **Deny** | Outside grant scope |
| `$100` in EUR | `Deny` (permit false) | *(skipped)* | **Deny** | Currency/unit mismatch |
| `$100` at/after `2027-01-01T00:00:00Z` | `Deny` (permit false) | *(skipped)* | **Deny** | Grant expired (exclusive boundary) |

---

## Provider packs & cryptographic execution adapters

Remove `CapabilityAdapter::evaluate_grant()` from **all** adapters, while keeping both execution models behind `CapabilityAdapter`:
- **`WalletExecuted` declarative packs** (HTTP and MCP operations such as Slack and Linear).
- **`TargetEnforced` cryptographic adapters** (such as S3 SigV4 presigning in `src/providers/s3.rs`), which implement cryptographic artifact issuance rather than proxied HTTP execution.

### Example: `packs/slack/slack.chat.post.v1.json`

- **Keep unchanged:** wire fields (`origin`, `method`, `path_template`, `auth_scheme`, `param_bindings`, `success_status`), closed-world `input_schema` (`additionalProperties: false`), `output_schema` + `output_projection`, `target_ref_template`, and `budget_field` (paired with explicit `budget_unit`, or `null` for call-only ops).
- **Delete:** `grant_target_schema`, `target_matchers`, and `step_up_rules`.
- **Add optional UI safety guard:** `required_scope_fields: ["channel"]` so the owner UI and grant API prevent issuing an unscoped Slack post grant by mistake.

### Unified adapter contract (both declarative packs and `TargetEnforced` adapters)

1. **`input_schema()` → automatic Cedar Schema:** At load time, Signet compiles each operation's closed-world `input_schema` into a Cedar JSON Schema for `Action::"<operation>"` (`args` record + standard context fields: `cost`, `now`, `caller_kid`, `manifest_sha256`, `approved_step_ups`, `wallet_labels`, `agent_labels`). Pack authors never write Cedar.
2. **`extract_facts(raw_args)`:** Validates and normalizes arguments against `input_schema`, extracts `(cost, unit)`, `target_ref`, and any flat helper facts needed for nested arrays (e.g., `max_item_cents`, `suppliers: Set<String>` for MCP tools). Makes zero permission decisions.
3. **`supported_obligations()`:** Declares which dispatch-time obligation keys this adapter enforces (e.g., `max_artifact_ttl` for S3 `TargetEnforced` presigning; `max_response_bytes` for `WalletExecuted` HTTP/MCP).
4. **`execute(normalized_args, mandatory_bounds)`:** Constructs upstream requests or presigned artifacts **exclusively** from the decision-bound `normalized_args` and enforced `mandatory_bounds`—never re-reading raw caller input.

---

## Decision contract & Cedar evaluation semantics

The local `PolicyDecisionPoint` trait exposes one strictly pure, zero-I/O evaluation method over an immutable `WalletSnapshot`:

```text
LocalDecision = pdp.evaluate(RequestFacts, WalletSnapshot)
```

Live invocation, step-up re-evaluation, and simulation all call this exact pure method.

### 1. Strict grant selection (zero silent fallback)
- **Explicit `grant_id`:** Evaluate **only** that `Grant` entity (whether active, revoked, expired, or exhausted—so Cedar and the PDP always explain the exact reason).
- **Omitted `grant_id`:** Select candidate grants by selector `(wallet_scid, agent_did, op, !revoked, now < expires_at)` **before** evaluating consumable limits (`budget_spent`, `used_calls`) or policies.
  - `0` matching grants → `Deny("no_matching_grant")`.
  - `>1` matching active grants → `Deny("ambiguous_grant_selection")` (caller must supply an explicit `grant_id`).
  - `1` matching active grant → proceed to Cedar evaluation on that unique grant.
- **Why this eliminates silent fallback:** Because overlapping active grants for `(wallet_scid, agent_did, op)` always require an explicit `grant_id`, an exhausted Grant A (`$50` remaining) can never silently fail over to Grant B (`$500` remaining) on a `$100` request. Never pool budgets or retry another grant after denial.

### 2. Fail closed on any Cedar diagnostic error
Cedar's default algorithm skips policies that error during evaluation (e.g., 64-bit `long` addition overflow or missing attributes). Both Pass 1 and Pass 2 MUST enforce:
`if !response.diagnostics().errors().is_empty() { return Deny("policy_evaluation_error"); }`

### 3. Two-pass Cedar semantics (never overturning a hard Cedar `Deny`)

To preserve Cedar's core `forbid`-means-`Deny` guarantee while supporting `StepUp` and bound-only obligations cleanly, evaluation runs in two strictly separated Cedar passes:

| Pass 1 (`main_policy_set`) | Pass 2 (`obligation_policy_set`) | Signet outcome |
|---|---|---|
| Any diagnostic error | *(not run)* | **Deny** (`policy_evaluation_error`) |
| No grant `permit` satisfied | *(not run)* | **Deny** (grant scope / expiry / quota / budget) |
| Any hard `forbid` fired (no `@effect("step_up")`) | *(not run)* | **Deny** (unconditional; approval cannot override) |
| Only `@effect("step_up")` `forbid`s fired | *(not run)* | **StepUp** (pause in `AUTH_REQUIRED`; never executes) |
| Cedar `Allow` (grant `permit` satisfied, zero `forbid`s fired) | No bound rules matched | **Allow** |
| Cedar `Allow` | One or more bound `permit` rules matched (all supported by adapter, zero errors) | **Allow** with `min()`-intersected `mandatory_bounds` |
| Cedar `Allow` | Any diagnostic error or obligation unsupported by target adapter | **Deny** (fail closed) |

Key guarantees of this split:
- **Execution occurs ONLY when Pass 1 returns Cedar `Allow`.** Signet's Rust wrapper never overturns a Cedar `Deny` into `Allow`.
- **Step-up confirmation is enforced inside Cedar itself.** Every step-up `forbid` is generated/validated to include `!context.approved_step_ups.contains("<policy_id>@<revision>")`. On initial invoke `approved_step_ups` is empty, so Cedar returns `Deny` and Signet pauses in `AUTH_REQUIRED`. On owner confirmation, Signet supplies only the confirmed policy revision IDs; if a new step-up rule or hard `forbid` was added in the meantime, Cedar still returns `Deny`.
- **Bound-only restrictions never accidentally deny.** They live in `obligation_policy_set` as `permit` policies carrying `@max_artifact_ttl` / `@max_response_bytes` annotations and are rejected if placed in `main_policy_set`.
- **Save-time validation:** Reject unknown `@annotations`, malformed bound values, step-up `forbid` policies missing the exact `!context.approved_step_ups.contains("<id>@<rev>")` guard, and any policy failing Cedar Schema validation.

### 4. Optional post-`Allow` remote AuthZEN 1.0 veto
When remote AuthZEN is configured, the wallet service (PEP) calls it asynchronously **only after** `CedarPdp::evaluate` returns `Allow`:
- Send only explicitly allowlisted AuthZEN 1.0 `(subject, action, resource, context)` fields (never secrets, signed proofs, raw provider payloads, or unrelated grants).
- Verify `X-Request-ID` echo and strict response schema.
- Remote AuthZEN may only return `Allow` (no additional restriction) or `Deny` (hard veto). Network errors, timeouts, and malformed responses fail closed (`Deny`).
- Simulations run only the pure local `CedarPdp` and explicitly mark `authzen_skipped: true` when a remote veto is configured.

### 5. Split output surfaces (owner provenance vs. agent error)
- **Owner UI, simulator & OTel telemetry:** Receive full provenance (`decision_id`, `verdict`, `reason_code`, `selected_grant_id`, `grant_revision`, `evaluated_policy_revisions`, `firing_policy_ids`, `mandatory_bounds`, `valid_until`, bound to `request_digest` and snapshot state). Never persist long-term audit archives in SQLite; never log secrets or raw provider payloads.
- **Untrusted calling agent:** Receives only minimal, non-leaking reason codes (never unrelated grant IDs, exact remaining budgets, or internal policy names).

### 6. Grant requests (`request_grant`) remain separate from execution
A `request_grant` without an existing grant checks wallet-wide hard `forbid` rules and enters owner review, but never authorizes execution. Issuance validates the synthesized grant `permit` and current wallet policies; subsequent invocations require a full execution evaluation.

---

## Enforcement, OCC concurrency & approval transitions

### Snapshot dependencies & exclusive deadlines
Evaluate pure `CedarPdp` (and optional remote AuthZEN veto) completely outside the SQLite write transaction. Compute `decision.valid_until` as `min(now + eval_window, grant.expires_at, policy_time_boundary)` using monotonic duration for short TTLs and high-water-mark UTC timestamps against NTP backward jumps. Use **strict exclusive expiration checks** everywhere (`now < decision.valid_until`, `now < grant.expires_at`, `now < task.expires_at`).

### Complete OCC invalidation set (matching `verify_write_snapshot`)
Inside `BEGIN IMMEDIATE` before any state mutation, verify single-writer custody (`instance.lock`, not `handed-off`) and verify **every** authorization-relevant snapshot dependency remained unchanged:
- **Agent identity & enrollment state:** `agent.connected`, `!agent.deactivated`, `agent.version_id` (DID/key revision), `agent.app_origin`, `agent.denial_count`, `agent.cooldown_until`.
- **Wallet authorization state:** `wallet_policy_epoch` (bumps on any wallet-wide policy edit or `authorization_settings` change, including `wallet_labels`, `agent_labels`, and AuthZEN settings).
- **Candidate set:** `subject_op_grant_epoch` for `(wallet_scid, agent_did, op)` (prevents phantom grant creation/reactivation races without causing unrelated agents/operations to livelock).
- **Selected grant state:** `grant_revision` (catches revocation, edit, policy rebind, or manifest pin change) and `grant_usage_version` (catches **any** concurrent change to `used_calls` or `budget_spent`, preventing races past cumulative-spend step-up thresholds).
- **Freshness:** `now < decision.valid_until` and `now < grant.expires_at`.

If any check fails, discard the decision and re-evaluate (bounded retries) or fail closed.

### Transaction 1: Initial invocation commit
1. Check `(iss, request_id)` idempotency; recover identical existing task without re-dispatching.
2. Verify complete OCC invalidation set above.
3. If verdict is `StepUp`: enforce pending-task limit and insert task in `STATE_AUTH_REQUIRED` with `decision_id`, `grant_id`, `grant_revision`, `evaluated_policy_revisions`, `step_up_policy_ids`, and approval deadline (**zero** call/spend reservation).
4. If verdict is `Allow`: atomically update `grants SET used_calls = used_calls + 1, budget_spent = budget_spent + ?1, usage_version = usage_version + 1` (with checked bounds in SQL), insert task in `STATE_WORKING`, commit, and dispatch.

### Transaction 2: Step-up approval transition (`AUTH_REQUIRED → WORKING`)
Owner confirmation binds to the exact `(task_id, request_digest, decision_id, grant_id, grant_revision, evaluated_policy_revisions, step_up_policy_ids)`:
1. Read task and immutable `WalletSnapshot` outside write lock. Verify task is `STATE_AUTH_REQUIRED`, `now < task.expires_at`, caller key is still active, and confirmation matches the recorded consent binding (`grant_revision` and `evaluated_policy_revisions` unchanged).
2. Re-evaluate pure `CedarPdp` with `approved_step_ups = task.step_up_policy_ids` (and optional remote AuthZEN veto if local Cedar returns `Allow`).
   - Any new hard `forbid` → `Deny` (cancel task).
   - Any newly triggered unapproved `@effect("step_up")` policy → invalidate prior consent and require fresh confirmation or fail closed.
3. Enter `BEGIN IMMEDIATE`:
   - Verify complete OCC invalidation set and `now < decision.valid_until` and `now < task.expires_at`.
   - Execute conditional transition:
     `UPDATE tasks SET state = 'WORKING', budget_reserved = ?1, effective_bounds_json = ?2, updated_at = ?3 WHERE id = ?4 AND wallet_scid = ?5 AND state = 'AUTH_REQUIRED'`
     Require **`rows_affected == 1`** so exactly one concurrent owner confirmation can succeed.
   - Atomically reserve `used_calls + 1`, `budget_spent + cost.amount`, and `usage_version + 1` on the bound grant.
   - Commit and dispatch.

Release reservations only on proven pre-dispatch failure; retain them for ambiguous outcomes.

### `did:webvh` portability
Export all grants, revisions, running consumption counters, revocations, synthesized Cedar `permit` policies + digests, attached and wallet-wide Cedar `forbid`/obligation policies + digests, manifest pins, and AuthZEN settings under the wallet `SCID`. On restore:
- Re-validate every Cedar policy against its pinned adapter's generated Cedar Schema and verify all digests and bindings before activation.
- Invalidate all outstanding decision snapshots and pending `AUTH_REQUIRED` tasks on transfer.
- Reconnect custody and remote AuthZEN dependencies; refuse issuance until verified.

---

## Delivery plan & acceptance gates

### Phase 0 — Cedar feasibility prototype (Pre-ADR gate)
Before recording the successor ADR or modifying production paths, build a small, focused Cedar prototype proving these six cases with measured results:

| Experiment | What it must establish |
|---|---|
| **Grant permits** | Identity, key pin, manifest pin, target constraint, exclusive expiry, and checked 64-bit cumulative budget enforcement |
| **Step-up restrictions** | Pass 1 `!context.approved_step_ups.contains("<id>@<rev>")` reliably pauses on initial invoke, allows on bound confirmation, and re-pauses when a new step-up rule is added |
| **Hard forbids** | Unconditional `forbid` can never be overridden by `approved_step_ups` or permissive rules |
| **Bound-only restrictions** | Pass 2 `obligation_policy_set` tightens `max_response_bytes` / `max_artifact_ttl` with `min()` without accidental denial, and fails closed on unsupported bounds or errors |
| **Generated schemas** | Automatic Cedar JSON Schema generation from `packs/slack/*` and `packs/linear/*` manifests plus S3 `TargetEnforced` schema |
| **Operational footprint** | Measured release binary size, memory usage, and p50/p99 evaluation latency relative to current `regorus` baseline |

### Implementation cutover (post-prototype & ADR approval)
Make **one breaking development cutover** (no legacy dual evaluator, no `regorus`, no silent migration; explicitly reject incompatible SQLite schemas without auto-resetting wallet data):

1. **Record successor ADR** incorporating the prototype findings, annotation grammar, Signet AuthZEN 1.0 profile, and OCC epoch schema.
2. **Refactor adapters:** Delete `CapabilityAdapter::evaluate_grant()` across declarative packs and `TargetEnforced` adapters (retaining S3 cryptographic presigning); migrate Slack and Linear manifests (removing `grant_target_schema`, `target_matchers`, `step_up_rules`); add Cedar Schema generation, `extract_facts()`, `supported_obligations()`, and strict normalized-arg dispatch.
3. **Implement `CedarPdp` behind `PolicyDecisionPoint`:** Two-pass Cedar evaluator + fail-closed diagnostics + strict grant selection + split owner/agent outputs; wire optional post-`Allow` async `RemoteAuthZenVeto`; route invoke, step-up approval, and simulation through the same pure `CedarPdp`.
4. **Update `PolicyStore` & Owner API:** Remove eligibility/approval logic from `src/policy.rs` and `src/policy/pdp_store.rs`; implement full OCC snapshot checks, atomic `AUTH_REQUIRED → WORKING` transitions, per-grant attachments, atomic bulk rebinding, and `did:webvh` transfer support.

### Required verification gates

| Gate | Pass condition |
|---|---|
| **Decision conformance** | Supplier X `$1,000 / 20 calls / Dec 31` + `$250` step-up + `$100` bound-only fixtures, Slack channel + `@channel` fixtures, S3 `TargetEnforced` presigning + `max_artifact_ttl`, unit mismatches, and overlapping-grant ambiguity all match expected verdicts and owner/agent outputs |
| **Isolation & fail-closed** | Permissive user policies cannot restore a revoked grant, widen a bound, or bypass a hard `forbid`. `i64::MAX` overflow, missing policy revisions, unknown annotations, unsupported adapter bounds, and remote AuthZEN errors/timeouts all return `Deny` |
| **OCC concurrency & idempotency** | Simultaneous `$80` spends against `$100` reserve at most one; simultaneous `$30` spends crossing a `$50` cumulative step-up threshold re-evaluate; concurrent agent disconnect/key-rotation/settings edits invalidate commit; identical `(iss, request_id)` retries never dispatch twice |
| **Approval transitions & races** | Two simultaneous confirmations on one `AUTH_REQUIRED` task reserve and dispatch at most once; revocation, policy edit/rebind, new wallet-wide step-up rule, exact-boundary expiry (`now == expires_at`), or manifest drift invalidates consent |
| **Adapter parity & schema safety** | Every pack and `TargetEnforced` adapter produces a valid Cedar Schema; policy field typos fail at save time; boundary argument changes flip outcomes; upstream requests/presigned URLs use only decision-bound normalized args and bounds |
| **Portability** | Service Host Move and Portable Domain Rename (dead old host) preserve active/revoked grants, Cedar policies, attachments, and counters; reject old audience; invalidate prior snapshots and pending approvals; prevent source issuance |
| **Operational cost** | Release binary size, p50/p99 latency, and memory meet targets from Phase 0; local-only execution makes zero policy network calls |
