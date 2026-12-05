# PEP/PDP & policy engine standards review for Signet

Research snapshot for 2026-12-05. Primary-source evaluation of Policy Enforcement Point (PEP) / Policy Decision Point (PDP) standards, embedded and remote policy engines, three-valued authorization + obligations, owner-grant composition, and OpenTelemetry audit integration for Signet ([`ADR-0010`](../decisions/0010-pluggable-pep-pdp-boundary.md)).

Baseline Signet artifacts reviewed: [`AGENTS.md`](../../AGENTS.md), [`Cargo.toml`](../../Cargo.toml), [`src/policy.rs`](../../src/policy.rs), [`src/runtime.rs`](../../src/runtime.rs), [`src/providers/mod.rs`](../../src/providers/mod.rs), [`src/telemetry.rs`](../../src/telemetry.rs), [`src/transfer.rs`](../../src/transfer.rs), [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md), [ADR-0008](../decisions/0008-wallet-security-observability.md), [ADR-0010 (Proposed)](../decisions/0010-pluggable-pep-pdp-boundary.md), [Core Engine Architecture](../architecture/core-engine.md), [Declarative Proxying Proposal](../proposals/declarative-third-party-capability-proxying.md), and [Security Observability Standards Review](security-observability-standards.md).

---

## 1. Executive verdict

Signet's proposed split—keeping `WalletService` + `SqlitePolicyStore` as the **stateful PEP** and extracting a pluggable **`PolicyDecisionPoint` (`PDP`)** trait ([`ADR-0010`](../decisions/0010-pluggable-pep-pdp-boundary.md))—matches NIST, OASIS XACML, and OpenID AuthZEN architecture while preserving Signet's single-binary and owner-authority invariants:

1. **Keep all mutable state in the PEP (`SqlitePolicyStore`), never in the PDP.** Per [NIST SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), [NIST SP 800-162](https://csrc.nist.gov/pubs/sp/800/162/upd2/final), and [XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html), the PDP is a pure evaluator over attributes/policies at a point in time, while the PEP owns enforcement and state transitions. Replay nonces (`jti`), logical idempotency (`UNIQUE(iss, request_id)`), atomic quota/budget reservations (`used_calls < limit_calls`, `budget_spent + amount <= budget_max` under `BEGIN IMMEDIATE` in [`src/policy.rs`](../../src/policy.rs)), denial cooldowns, `manifest_sha256` verification, and `TASK_STATE_AUTH_REQUIRED` human approvals MUST stay inside `SqlitePolicyStore`.
2. **Adopt a 3-valued verdict (`Allow | StepUp | Deny`) with fail-closed narrowing obligations.** Because AuthZEN (`decision: bool`), Cedar (`Allow | Deny`), and standard OPA (`allow: bool`) expose 2-valued top-level decisions, Signet's `PolicyDecisionPoint` trait should return `PdpVerdict::{Allow, StepUp, Deny}` plus typed narrowing obligations (`max_ttl_secs`, `max_budget_amount`, `max_limit_calls`, `approval_ttl`). Following XACML 3.0 §7.2.2 (*Deny-biased PEP*), **any unknown or unfulfillable obligation MUST fail closed to `Deny`**.
3. **Enforce strict narrowing composition: `EffectiveAuthority = OwnerGrant ⊓ PolicyOverlay`.** An owner's explicit SQLite `Grant` (plus `TASK_STATE_AUTH_REQUIRED` consent) is an immutable upper bound. Any embedded or remote PDP overlay can **deny**, **trigger `StepUp`**, or **tighten** bounds (`min` over TTL/budget/call count), but can **never widen** a grant, bypass `step_up: true`, override `revoked`/`expired`/`pinned_kid`/`manifest_sha256`, or authorize an action when no matching owner grant exists.
4. **Ship `LocalGrantPdp` + optional `AuthZenPdp` (`reqwest`) at zero dependency bloat; gate embedded engines behind Cargo features.**
   - **Default (`signet-core`, `<10 MB` target):** `LocalGrantPdp` (evaluates `CapabilityManifest` `target_matchers` and `step_up_rules` with `0` extra crates) plus an optional **OpenID AuthZEN 1.0** HTTPS client (`POST /access/v1/evaluation`) built on existing `reqwest` + `serde_json` (`~0 KB` new dependency footprint).
   - **Optional embedded engine (`--features pdp-rego` vs `--features pdp-cedar`):** Prefer **`regorus` (with `default-features = false`, minimal `rvm` + `opa-runtime` + `std` + `regex` + `time`)** when ecosystem alignment with Affinidi ATF Agent Gateway (embedded Rego with SHA-256 policy versions) and OPA Decision Logs is paramount; prefer **`cedar-policy`** (`--features pdp-cedar`) when formal Lean-verified semantics, static schema checking, and guaranteed termination without instruction-fuel tuning are paramount. Keep both optional so default `signet-core` stays under `<10 MB`.
5. **Emit bounded PDP provenance into `TelemetrySink` (`ADR-0008`).** Add `pdp_engine`, `policy_id`, `policy_revision`, and `decision_id` to `AuditFields` in [`src/telemetry.rs`](../../src/telemetry.rs) (paired with existing `reason_code`), strictly excluding raw PDP payloads, credentials, and request arguments.

---

## 2. PEP/PDP architecture & protocol standards matrix

| Standard (Primary Source) | Core Entities & Wire / Evaluation Model | Obligations, Advice & Multi-Valued Outcomes | Fail-Closed & Stateful-Boundary Guidance | Direct Application to Signet |
| --- | --- | --- | --- | --- |
| **OpenID AuthZEN Authorization API 1.0** ([Spec](https://openid.net/specs/authorization-api-1_0.html), [Repo](https://github.com/openid/authzen/blob/main/api/authorization-api-1_0.md)) | Standard HTTPS/JSON PEP→PDP API: `POST /access/v1/evaluation` (single), `/evaluations` (boxcarring with `execute_all`, `deny_on_first_deny`, `permit_on_first_permit`), `/search/{subject,resource,action}`, and `GET /.well-known/authzen-configuration` ([RFC 8615](https://www.rfc-editor.org/rfc/rfc8615), optional JWT `signed_metadata`). Request carries `subject` (`type`, `id`, `properties?`), `resource`, `action` (`name`, `properties?`), `context?`; echoes `X-Request-ID`. | `decision` is strictly boolean (`true` / `false`). Optional `context` object conveys `reason_admin`, `reason_user`, advice/obligations, or **step-up instructions** (Non-normative Example 3 uses `"decision": false` + `context.acr_values` / `amr_values`). Spec notes PEP *MAY* reject `decision: true` if it does not understand `context`. | Transport errors (`400`/`401`/`403`/`500`) are distinct from policy denial (`200 OK` with `{"decision": false}`). Boxcarring errors default closed (`"decision": false` + `context.error`). Unknown JSON fields must be ignored for forward compatibility. | Ideal wire contract for an **optional remote PDP** using Signet's existing `reqwest` + `EgressClient`: map `subject = {type: "agent_did", id: iss}`, `action = {name: op}`, `resource = {type: "capability_target", id: target_ref, properties: grant/args}`, `context = {wallet_scid, manifest_sha256, request_id}`. Treat `decision: false` as `Deny` unless an allowlisted `context` step-up signal is present. |
| **NIST SP 800-207 (Zero Trust Architecture)** ([PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf)) | Splits logical PDP into **Policy Engine (PE)** (runs Trust Algorithm over policy DB + external feeds to decide grant/deny/revoke) and **Policy Administrator (PA)** (executes PE decision, mints session tokens/credentials, commands PEP). **PEP** enables, monitors, and terminates subject–resource sessions on the data plane. | Section 3.3 explicitly permits the PA to **place a hold or pause on a communication session to reauthenticate and reauthorize** per policy—mirroring Signet's `TASK_STATE_AUTH_REQUIRED` pause/resume flow. | Zero implicit trust based on network location or prior auth; per-request evaluation; PA terminates sessions on revocation or security alerts. | Maps cleanly to Signet: **PE** = `PolicyDecisionPoint`; **PA** = `WalletService` + `CustodyBackend` (issues `TargetEnforced` artifacts or injects credentials); **PEP** = `WalletService` + `PolicyStore` + `CapabilityAdapter`. |
| **NIST SP 800-162 (ABAC)** ([Publication](https://csrc.nist.gov/pubs/sp/800/162/upd2/final)) | Defines **PDP** (evaluates Digital Policies *DPs* and conflict-resolving Metapolicies *MPs*), **PEP** (enforces PDP decision on resource access), **PIP** (attribute retrieval), **PAP** (policy authoring/testing/storage), and **Context Handler** (attribute workflow orchestration). | Recognizes XACML-style **Metapolicies (MPs)** to mediate hierarchical authorities and resolve conflicts across independently authored DPs. | Explicitly recommends caching or pre-fetching attributes via Context Handler when deterministic/disconnected evaluation is required. | Signet's **Owner Grant** + **Org/Admin Policy Overlay** is a two-tier DP composition governed by a strict **Metapolicy**: `OwnerGrant ⊓ PolicyOverlay` (narrow-only meet). `SqlitePolicyStore` acts as PEP + local PIP for grant metadata. |
| **OASIS XACML 3.0** ([Spec](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)) & **IRTF RFC 2904** ([RFC 2904](https://datatracker.ietf.org/doc/html/rfc2904)) | XACML separates `<Rule>`, `<Policy>`, `<PolicySet>` with deterministic combining algorithms (`deny-overrides`, `ordered-deny-overrides`, `permit-overrides`, `deny-unless-permit`). RFC 2904 defines Agent, Pull, and Push authorization sequences across domains and PRP/PIP/PDP/PEP roles (noting conditional/provisional approvals). | **Obligations vs. Advice (§1.1.1, §7.2, §7.18):** *Obligations* (`FulfillOn="Permit"\|"Deny"`) **must** be discharged by the PEP; *Advice* (`AppliesTo`) is optional supplementary information. Obligations bubble up **only** from branches whose local decision matches the final combined decision. | **§7.2.2 Deny-biased PEP:** PEP *SHALL* permit *only* if decision is `Permit` **and** PEP understands and can/will discharge all Obligations; `Indeterminate`, `NotApplicable`, `Deny`, or any undischarged Obligation *SHALL* deny. §9.1.6 warns never to treat `NotApplicable` as `Permit` in open environments. | Adopt XACML §7.2.2 verbatim for Signet's PEP: treat any non-`Allow`, evaluation error, timeout, or **unknown mandatory obligation** as `Deny` (fail-closed). Keep `advice` (e.g., `reason_user`) strictly informational and non-binding. |

### Why stateful counters must remain in the PEP (`PolicyStore`), never in the PDP

1. **Atomicity & TOCTOU prevention:** In [`src/policy.rs:1232-1244`](../../src/policy.rs#L1232-L1244), Signet validates grant limits and atomically increments `used_calls` and `budget_spent` inside a single SQLite `BEGIN IMMEDIATE` transaction (`WHERE used_calls < limit_calls AND (budget_max IS NULL OR budget_spent + ?1 <= budget_max)`), bound to `UNIQUE(iss, request_id)` business idempotency (`src/policy.rs:1015-1028`) and wire `jti` anti-replay (`nonces` table, `src/runtime.rs:1192-1203`). A stateless PDP—whether embedded or remote over HTTP—cannot serialize concurrent `SendMessage` calls against SQLite quota rows or guarantee idempotent replay safety without turning the PDP itself into a distributed transactional database.
2. **Quota release & partial failure recovery:** Signet releases reserved calls and budget in the failure transaction when it knows the authorized operation never reached dispatch. An ambiguous post-dispatch failure, including HTTP `4xx`, consumes the reservation and records `outcome_unknown`. [Delegated use](../../delegated-use.md#4-unified-task-engine-business-idempotency--capabilityadapter). Only the PEP sits across both admission and dispatch completion.
3. **Rule of thumb:** The PEP passes *immutable point-in-time attributes* (e.g., `grant.remaining_calls`, `grant.budget_remaining`, `agent.denial_count`, `request.budget_amount`) into the PDP as read-only inputs; the PEP alone mutates `policy.sqlite`.

---

## 3. Embedded & external policy engines comparison

| Engine / System (Primary Source) | Language & Model | Determinism, Combining & DoS Safety | Rust Crate Footprint vs. Signet `<10 MB` Goal | Ecosystem Alignment & Key Tradeoffs |
| --- | --- | --- | --- | --- |
| **`LocalGrantPdp`** (Signet baseline + [`ADR-0010`](../decisions/0010-pluggable-pep-pdp-boundary.md)) | Rust structs + declarative `CapabilityManifest` `target_matchers` (`exact`, `prefix`, `lte`, `in_grant_array`) and `step_up_rules`. | 100% deterministic, zero loops, zero I/O, microsecond evaluation inside SQLite transaction. | **0 KB** additional dependencies (`signet-core` stays `~9.0 MB`). | Sufficient for single-owner grants and per-manifest bounds (`budget_field`, `step_up_above`). Cannot express arbitrary cross-capability org guardrails (e.g., time-of-day windows, agent-tier matrices) without a general policy language. |
| **Cedar (`cedar-policy` `4.15.0`)** ([Docs](https://docs.cedarpolicy.com/), [Security](https://docs.cedarpolicy.com/other/security.html), [Cargo.toml](https://github.com/cedar-policy/cedar/blob/main/cedar-policy/Cargo.toml), [crates.io](https://crates.io/api/v1/crates/cedar-policy)) | Pure-Rust `PARC` (`principal`, `action`, `resource`, `context`) + entity hierarchy. Apache-2.0. Formally modeled in Lean + differential testing. | **Default-deny**; **`forbid`-overrides-`permit`**; **non-Turing-complete** (no loops, no recursion, no I/O — bounded-size policies guaranteed to terminate; `stacker` bounds AST depth). Strict schema validation catches typos/missing `has` checks at load time. Note: **skip-on-error** means PEP must check `response.diagnostics().errors()` and fail closed! | **Medium-heavy (~21K LOC in `cedar-policy` + `cedar-policy-core` + `cedar-policy-formatter`):** pulls `lalrpop-util`, `regex` (unicode), `unicode-security`, `miette`, `linked-hash-map`, `linked_hash_set`, `itertools`, `smol_str`, `stacker`, `semver`, `educe`, `serde_with`. | Strongest formal safety and guardrail semantics (`forbid` always wins). Tradeoffs: (1) binary size pressure against `<10 MB` default target unless behind `--features pdp-cedar`; (2) `Decision` is strictly `Allow \| Deny` (no native `StepUp` or structured obligations—annotations `@id`/`@advice` do not evaluate dynamically); (3) less alignment with AGS/Affinidi's Rego stack. |
| **Regorus (`regorus` `0.15.0`)** ([Repo](https://github.com/microsoft/regorus), [Cargo.toml](https://github.com/microsoft/regorus/blob/main/Cargo.toml), [Time Limits](https://github.com/microsoft/regorus/blob/main/docs/limits/execution_time.md), [VM Runtime](https://github.com/microsoft/regorus/blob/main/docs/rvm/vm-runtime.md), [crates.io](https://crates.io/api/v1/crates/regorus)) | Pure-Rust Rego interpreter + **RVM** bytecode VM (`no_std`-capable core). MIT / Apache-2.0 / BSD-3-Clause. OPA v1.2.0 conformance. | Rego forbids recursion (`rego_recursion_error`) and `while` loops ([OPA Docs](https://www.openpolicyagent.org/docs/errors/rego-recursion-error/rule-name-is-recursive)). Regorus adds **3 explicit DoS guards**: cooperative `ExecutionTimerConfig` (`limit`, `check_interval`), RVM `max_instructions` (default `25,000`), and native rule-call depth cap (`16`) + optional `allocator-memory-limits`. | **Configurable:** `default` (`full-opa`) example binary is **6.3 MB** stripped and pulls `jsonschema 0.61.2`, `yaml_serde`, `chrono-tz`, `globset`, `ipnet`; `--no-default-features` drops example binary to **1.9 MB** (core + `num-bigint`, `vstd`, `spin`, `thiserror`). | **Best embedded alignment with Affinidi ATF Agent Gateway** ([Docs](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/opa-policies/)), which runs embedded Rego in-process with SHA-256 content-hashed immutable versions. Expresses `deny`, `step_up`, `allow`, and structured `obligations` natively in one JSON query. Disable `http` / non-deterministic I/O and `yaml`/`jsonschema` features in Signet builds. |
| **Remote OPA / AuthZEN PDP** ([OPA REST API](https://openpolicyagent.org/docs/rest-api), [Decision Logs](https://openpolicyagent.org/docs/management-decision-logs), [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html)) | External HTTP daemon (`POST /v1/data/{path}` or `/access/v1/evaluation`). | OPA returns `result`, `decision_id`, `bundles[].revision`, `ids`, `rule_labels`. Subject to network latency, availability, and cache staleness—PEP must enforce strict timeouts and **fail closed**. | **~0 KB** new dependencies (reuses `reqwest` + `serde_json` + `EgressClient`). | Preserves `<10 MB` single-binary target while letting enterprise deployers use central OPA, Cerbos, Topaz, or AWS Verified Permissions. Violates standalone zero-daemon simplicity if *required*, so it must remain **strictly optional** (disabled by default). |
| **Envoy `ext_authz` / Agentgateway (`cel` / `mcpAuthorization`) / Google Zanzibar (`SpiceDB`, `OpenFGA`)** | **Envoy:** gRPC/HTTP filter (`failure_mode_allow: false`). **Agentgateway:** Rust proxy using `cel-fork` ([Cargo.toml](https://github.com/agentgateway/agentgateway/blob/main/Cargo.toml), [Docs](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz/)). **Zanzibar:** ReBAC graph tuples + set algebra (`+`, `&`, `-`, `->`) + Zookies/ZedTokens ([SpiceDB](https://authzed.com/docs/spicedb/concepts/zanzibar), [OpenFGA](https://openfga.dev/docs/concepts)). | Agentgateway CEL supports `allow` / `deny` / `require` over `jwt.*` and `mcp.tool.name` (not `mcp.tool.arguments` in `mcpAuthorization`). Zanzibar guarantees causal consistency (preventing the New Enemy Problem) and supports CEL caveats, but evaluates **boolean graph reachability** only. | Agentgateway pulls a full proxy stack (`tonic`, `openapiv3`, `opentelemetry_sdk`, `hickory-resolver`); SpiceDB/OpenFGA are external server/DB clusters. | **Why complementary, not wallet-core:** ReBAC (Zanzibar/OpenFGA/SpiceDB) answers *"is `agent_did` in Org X's Finance group?"*—which an upstream host or AuthZEN PDP can resolve—whereas Signet's wallet-side PEP needs deterministic ABAC/PBAC over per-call arguments, cumulative budgets, and `StepUp` owner consent without running an external graph DB. |

---

## 4. Answers to Signet's four design questions

### 4.1 Three-valued decision (`Allow | StepUp | Deny`) + narrowing obligations model

Standard AuthZEN (`decision: bool`), Cedar (`Allow | Deny`), and OPA (`allow: bool`) optimize for binary access checks, whereas Signet's unified `Task` state machine (`src/policy.rs`, `src/runtime.rs`) requires three distinct outcomes plus bounded execution parameters:

```rust
pub enum PdpVerdict {
    Allow,
    StepUp, // maps to TASK_STATE_AUTH_REQUIRED
    Deny,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyObligations {
    /// Tighter upper bound on TargetEnforced artifact TTL (e.g. SigV4 max_ttl_secs).
    pub max_ttl_secs: Option<u64>,
    /// Tighter upper bound on per-call budget (minor units, e.g. amount_cents).
    pub max_budget_amount: Option<i64>,
    /// Tighter upper bound on total calls (for JIT/approval creation).
    pub max_limit_calls: Option<i64>,
    /// Tighter expiry for pending TASK_STATE_AUTH_REQUIRED approvals.
    pub max_approval_ttl_secs: Option<i64>,
}

pub struct PdpDecision {
    pub verdict: PdpVerdict,
    pub obligations: PolicyObligations,
    pub pdp_engine: &'static str,
    pub policy_id: Option<String>,
    pub policy_revision: Option<String>,
    pub decision_id: String,
    pub reason_code: String,
}
```

**How each engine/protocol expresses `StepUp` and obligations deterministically:**

1. **In Rego / `regorus` (Single structured decision query `data.signet.policy.decision`):**
   Evaluate one structured rule (never three uncoordinated boolean queries that could drift across versions) with explicit **deny > step_up > allow** precedence:
   ```rego
   package signet.policy

   default decision := {
       "verdict": "deny",
       "reason_code": "default_deny",
       "obligations": {},
   }

   # 1. Explicit hard guardrails (always win)
   deny_reasons contains "weekend_blocked" if {
       input.context.weekday in {"Saturday", "Sunday"}
       input.action.op == "stripe.refund.create.v1"
   }

   # 2. Dynamic step-up triggers
   step_up_reasons contains "high_value_refund" if {
       input.action.op == "stripe.refund.create.v1"
       input.request.budget_amount > 5000
   }

   # 3. Allow + optional narrowing obligations
   allow if {
       count(deny_reasons) == 0
       input.grant.active == true
   }

   obligations := {"max_ttl_secs": 30} if {
       input.action.op == "s3.presign.get.v1"
   } else := {}

   decision := {"verdict": "deny", "reason_code": sort(deny_reasons)[0], "obligations": {}} if {
       count(deny_reasons) > 0
   } else := {"verdict": "step_up", "reason_code": sort(step_up_reasons)[0], "obligations": obligations} if {
       count(deny_reasons) == 0
       count(step_up_reasons) > 0
   } else := {"verdict": "allow", "reason_code": "policy_allow", "obligations": obligations} if {
       allow
   }
   ```
   - **Why `sort(...)[0]`:** Rego sets are unordered; sorting reasons guarantees deterministic `reason_code` emission.
   - **Obligation aggregation:** If multiple policies emit `max_ttl_secs` or `max_budget_amount`, take `min(...)` across all applicable obligations; reject unknown obligation keys per XACML §7.2.2 (*Deny-biased PEP*).

2. **In Cedar (`cedar-policy`):**
   Cedar combines `permit` and `forbid` into binary `Allow | Deny`, and Cedar annotations (`@step_up(...)`, `@max_ttl_secs(...)`) are static strings that do not evaluate dynamically ([Cedar Syntax](https://docs.cedarpolicy.com/policies/syntax-policy.html)). Do **not** abuse `skip-on-error` to signal `StepUp`. Instead, use **two-phase evaluation over separate policy sets**:
   - **Phase 1 — Hard Guardrails (`guardrail_policies`):** Run `Authorizer::is_authorized` (`permit` + `forbid`). If `!response.diagnostics().errors().is_empty()`, fail closed to `Deny` (`policy_eval_error`). If `Decision::Deny`, return `PdpVerdict::Deny` with the determining `@id` in `policy_id`.
   - **Phase 2 — Step-Up Policy Set (`step_up_policies`):** Evaluate `Action::"RequireStepUp"` (using `permit` rules for conditions that require owner confirmation). If `Decision::Allow` (and `errors().is_empty()`), return `PdpVerdict::StepUp` with the determining policy ID/reason; otherwise `PdpVerdict::Allow`.
   - **Obligations in Cedar:** Read static `@max_ttl_secs("30")` / `@max_budget_amount("5000")` annotations from `response.diagnostics().reason()` (`determining_policies`) *only* after verifying that **all** annotation keys are in Signet's allowlist (unknown `@mandatory_...` annotations fail closed to `Deny`). Take `min(...)` across determining policies.

3. **In OpenID AuthZEN 1.0 (Remote PDP):**
   AuthZEN's `decision` is strictly `boolean` ([AuthZEN §5.5](https://openid.net/specs/authorization-api-1_0.html)). Map responses conservatively:
   - `{"decision": true}` with no unknown mandatory keys in `context.obligations` → `Allow` (applying `min(...)` on recognized narrowing keys in `context.obligations`).
   - `{"decision": true}` with any unrecognized key in `context.obligations` → **`Deny`** (`unknown_obligation`, XACML §7.2.2).
   - `{"decision": false}` → **`Deny` by default**; upgrade to **`StepUp` only** if `context` contains an explicitly configured step-up marker (e.g., `context.signet_verdict == "step_up"` or an allowed `acr_values` challenge mapped by configuration).
   - Any HTTP non-200, timeout, malformed JSON, or TLS failure → **`Deny`** (`pdp_unavailable`).

---

### 4.2 Precedence & composition ("Owner Grant + Policy Overlay")

Per [`AGENTS.md`](../../AGENTS.md), Signet is an **owner-controlled** cryptographic lock. Therefore, Alice's explicit SQLite `Grant` (plus `TASK_STATE_AUTH_REQUIRED` human approval) **must always be a hard upper bound**. An external or organization-level policy overlay can **never widen** authority beyond what Alice approved.

Formally, define the verdict lattice `Deny (0) < StepUp (1) < Allow (2)` and compose authority as a **meet (`⊓`)**:

$$\text{EffectiveDecision} = \text{OwnerGrantCheck} \sqcap \text{PdpOverlayCheck}$$

| Owner Grant Check (`PolicyStore` + `CapabilityAdapter`) | PDP Overlay Verdict | Effective PEP Outcome |
| --- | --- | --- |
| **No matching active grant** (expired, revoked, quota/budget exhausted, `pinned_kid` mismatch, `manifest_sha256` drift, target out of bounds) | `Allow` / `StepUp` / `Deny` | **Ignore PDP `Allow`:** either `Deny` (if `grant_id` pinned or no `jit_grant`), or `PendingAuth` (`jit_grant` requires Alice's `TASK_STATE_AUTH_REQUIRED` approval). A PDP can **never** mint or bypass a missing grant. |
| **`Grant.step_up == true`** or **`PolicyDecision.dynamic_step_up == true`** | `Allow` | **`StepUp` (`TASK_STATE_AUTH_REQUIRED`)** — PDP cannot downgrade owner-configured step-up. |
| **`Grant` valid & unattended (`step_up == false`)** | **`Deny`** (or PDP error / timeout / unknown obligation) | **`Deny`** (`PolicyDenied`, no quota reserved, no approval prompt created). |
| **`Grant` valid & unattended (`step_up == false`)** | **`StepUp`** | **`StepUp` (`TASK_STATE_AUTH_REQUIRED`)** — policy overlay forces human confirmation. |
| **`Grant` valid & unattended (`step_up == false`)** | **`Allow`** + `PolicyObligations` | **`Allow` (`ExecuteNow`)** under **tightened** bounds: `effective_ttl = min(remaining_seconds, adapter_max_ttl, obligations.max_ttl_secs)`; reject if `request.budget_amount > obligations.max_budget_amount` or `grant.limit_calls > obligations.max_limit_calls` (or treat over-budget as `Deny`). |

**Evaluation order inside `WalletService::handle_send_message_task_traced` (`src/runtime.rs`):**
1. Authenticate caller (`did:webvh` + `SignetProof` `content_sha256` + `jti` anti-replay).
2. Check business idempotency `(iss, request_id)` in SQLite first (`IdempotentTaskResult::Existing` returns cached terminal/pending task without re-running external PDPs).
3. Validate `manifest_sha256` + `args` schema + evaluate owner's standing `Grant` candidate(s) (or `jit_grant` bounds).
4. **If an external or embedded PDP is configured** and the local check did not already `Deny`: invoke `PolicyDecisionPoint::evaluate(...)` *before* committing quota reservation (`BEGIN IMMEDIATE`) or dispatching upstream. Because remote AuthZEN/OPA calls perform network I/O, do **not** hold the SQLite `BEGIN IMMEDIATE` write lock across an external HTTP PDP call—evaluate the PDP before acquiring the write transaction, then re-verify `grant.version`, `revoked`, `expires_at`, and atomic `used_calls`/`budget_spent` inside the write transaction!
5. Also note **JIT approval narrowing (`src/policy.rs:1565-1589`):** When Alice approves a `TASK_STATE_AUTH_REQUIRED` task in `TaskTransition::Approve`, re-run the PDP against the approved `EffectiveGrant` (or require PDP `Allow` before creating the standing grant) so a stale approval cannot violate a newly tightened guardrail.

---

### 4.3 Engine choice, binary footprint, ecosystem alignment & `did:webvh` portability

| Criterion | `LocalGrantPdp` (Default) | Remote `AuthZenPdp` / OPA HTTP (Built-in Option) | Embedded `regorus` (`--features pdp-rego`) | Embedded `cedar-policy` (`--features pdp-cedar`) |
| --- | --- | --- | --- | --- |
| **Determinism & DoS safety** | Pure typed Rust matchers; `O(1)`/`O(N)` bounded; zero recursion/I/O. | Non-local network call; requires `EgressClient` timeout + TLS + fail-closed handling. | Deterministic RVM/interpreter; forbids Rego recursion; **3 explicit bounds** (`ExecutionTimerConfig`, `max_instructions`, `max_native_rule_call_depth`). Disable `http` / non-deterministic builtins. | Formally verified Lean semantics; non-Turing-complete (guaranteed termination on bounded policies); no I/O; `stacker` depth guard. Must fail closed on `diagnostics.errors()`. |
| **Release binary impact** (`<10 MB` target; currently `9.0 MB`) | **0 KB** (already in `signet-core`). | **~15–30 KB** (reuses existing `reqwest` + `serde_json`). | **~1.9–2.5 MB** stripped with `default-features = false` + minimal `rvm`/`opa-runtime`/`regex` (avoid `full-opa`'s `jsonschema` + `yaml_serde`, which push `regorus` example binary to `6.3 MB`). | **~2.0–3.5 MB** estimated (`cedar-policy-core` + `lalrpop-util` + `regex` + `unicode-security` + `miette` + `cedar-policy-formatter`). |
| **KennelAMS / AGS / Gateway alignment** | Native Signet `CapabilityManifest` schema. | Interoperates with **any** enterprise PDP (OPA, Cerbos, Topaz, OpenFGA, Verified Permissions) via OpenID AuthZEN 1.0. | **Direct alignment with Affinidi ATF Agent Gateway**, which executes embedded Rego with SHA-256 content-hashed policy revisions (`docs.affinidi.com`). | Strong alignment with AWS Verified Permissions / Cedar tooling, but not used by ATF Gateway (`Rego`) or Agentgateway (`CEL`). |
| **`did:webvh` Portability (`src/transfer.rs`)** | Policies live inside `grants` & `manifests` tables in `policy.sqlite`; exported automatically in `age`-encrypted `Bundle` v3. | Store pinned `policy_decision_point` HTTPS URL + expected issuer/JWK fingerprint in `policy.sqlite` `settings`; re-verify `/.well-known/authzen-configuration` on `restore` (fails closed if unreachable). | Store local Rego modules + data JSON in a **`policies` table in `policy.sqlite`** (`policy_id`, `policy_revision = sha256`, `engine = "regorus"`, `source`, `enabled`). Exported inside `Bundle` v3 (`< 64 MiB` limit in `src/transfer.rs:17`). | Same `policies` table in `policy.sqlite` (`engine = "cedar"`, storing Cedar policy set + Cedar schema JSON). Hash-pinned (`policy_revision = sha256`) and restored atomically inside `Bundle` v3. |

**Recommendation for Signet:**
1. **Always compile `LocalGrantPdp` as the default `PolicyDecisionPoint`** (`0 KB` overhead, keeps `<10 MB` single-binary guarantee intact).
2. **Include `AuthZenPdp` as a zero-new-dep built-in adapter** (activated only when the owner configures an HTTPS `pdp_url` / `policy_decision_point` in settings, pinned via `EgressClient::hardened()`). This gives enterprise AGS/KennelAMS deployments full OPA/Zanzibar/Cerbos policy overlays with zero binary bloat for Raspberry Pi / laptop users.
3. **Add `regorus` first behind an opt-in Cargo feature (`--features pdp-rego`, `default-features = false`)** for single-binary local Rego guardrails matching Affinidi ATF Agent Gateway; keep `cedar-policy` as an equally clean `--features pdp-cedar` option behind the exact same `PolicyDecisionPoint` trait seam.
4. **Portability invariant for `policies` in `policy.sqlite`:** Bind every local policy row to `wallet_scid` (just like `grants` and `manifests`), verify `SHA-256(canonical_policy_bytes) == policy_revision` on load/evaluation (fail closed on tamper), and write policies referencing **immutable `wallet_scid` / `agent_did` (or `agent_scid`)** rather than mutable host domains so both **Service Host Move** and **Portable Domain Rename** (`did:webvh` rename) preserve identical policy decisions after `transfer::restore`.

---

### 4.4 5-Ws OTel audit integration (`ADR-0008` & `src/telemetry.rs`)

In [`src/telemetry.rs`](../../src/telemetry.rs), `ConnectionEvent::to_attributes()` (lines 552–567) already flattens `AuditFields` fields into OTLP `signet.<field>` attributes, and `WalletService::handle_send_message_task_traced` (`src/runtime.rs:1503-1695`) already wraps policy evaluation in a `signet.policy.check` span and emits `task.idempotent_replay`, `task.auth_required`, `a2a.conflict`, and `a2a.policy_denied` events.

To close the PDP observability gap under [NIST SP 800-53 AU-3(1)](https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/sp800-53r5-controls.xlsx) (*access control rules invoked*) and OPA Decision Log provenance without violating `AGENTS.md`'s zero-secret/zero-payload rule:

1. **Extend `AuditFields` in [`src/telemetry.rs:340-399`](../../src/telemetry.rs#L340-L399) with four non-secret PDP provenance fields:**
   - `pdp_engine: Option<String>` → serialized as `signet.pdp_engine` (`"local_grant" | "regorus" | "cedar" | "authzen_http"`).
   - `policy_id: Option<String>` → serialized as `signet.policy_id` (bounded identifier, e.g., `"org.refund.guardrails"` or comma-joined determining Cedar `PolicyId`s capped at 128 chars; `None` when only `LocalGrantPdp` ran with `grant_id` already set).
   - `policy_revision: Option<String>` → serialized as `signet.policy_revision` (immutable `"sha256:<hex>"` of Rego/Cedar source, OPA `bundles[].revision`, or `manifest_sha256`).
   - `decision_id: Option<String>` → serialized as `signet.decision_id` (unique per-evaluation UUID v4 / `dec_<nonce>`, matching OPA `decision_id` and AuthZEN `X-Request-ID`).
   - Reuse existing `ConnectionEventDraft.reason_code` (`signet.reason_code`) for deterministic PDP outcomes (`"policy_allow"`, `"step_up_threshold"`, `"policy_forbid"`, `"pdp_unreachable"`, `"pdp_timeout"`, `"unknown_obligation"`, `"policy_eval_error"`), and existing `ConnectionEventDraft.decision` (`"allow" | "require_approval" | "deny"`).
   - Optionally add `obligations_applied: Option<String>` (low-leakage summary of *which* narrowing bounds tightened the grant, e.g., `"max_ttl_secs=30,max_budget_amount=5000"`, never raw args or provider payloads).

2. **Add a child span & bounded metric when a non-trivial PDP (`regorus`, `cedar`, `authzen_http`) runs:**
   - Child span `signet.pdp.evaluate` (`kind: 1` INTERNAL, under `signet.policy.check`) with attributes `signet.pdp_engine`, `signet.policy_id`, `signet.policy_revision`, `signet.decision_id`, `signet.decision`, and `error.type = reason_code` on non-allow/error outcomes.
   - Bounded counter in `MetricsRegistry` (`src/telemetry.rs`): `signet_pdp_evaluations_total{wallet_scid, pdp_engine, verdict, reason_code}` (keeping `pdp_engine`, `verdict`, and `reason_code` strictly bounded enums/codes to prevent Prometheus cardinality explosion).

3. **Strict content-free guardrail (`AGENTS.md` / `ADR-0008`):**
   - **Never** log raw AuthZEN `subject.properties`/`resource.properties`/`context`, Rego `input`/`result`, Cedar `Entities`, raw `proof_jws`, `credential_handle` secrets, or raw provider `args` into `AuditFields`, spans, or `MetricsRegistry`. Log only identifiers, hashes (`policy_revision`, `canonical_request_digest`), `decision_id`, and allowlisted reason codes.
