# Proposal: Pluggable PEP/PDP Authorization Boundary (`PolicyDecisionPoint`)

> **Status:** Implemented and verified for Slices 1–2. [Acceptance evidence](../operations/acceptance.md#policy-decision-engine) · [Operator guide](../operations/wallet-policy.md)
> **Date:** December 2026  
> **Repository:** `signet`  
> **Related:** [`AGENTS.md`](../../AGENTS.md) · [ADR-0010 (Accepted)](../decisions/0010-pluggable-pep-pdp-boundary.md) · PEP/PDP Standards Review · [Core Engine Architecture](../architecture/core-engine.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [ADR-0012](../decisions/0012-authenticated-operation-discovery.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [Declarative Proxying Proposal](declarative-third-party-capability-proxying.md)

---

For the proposed replacement of this overlay, see [One authoritative policy decision point for Signet](authoritative-pdp.md).

## 1. Executive Summary & Architectural Invariants

Signet’s v3 engine enforces per-grant call limits, cumulative `budget_max`, and exact target bounds inside `CapabilityAdapter::evaluate_grant` and `SqlitePolicyStore` (`src/policy.rs`, `src/runtime.rs`). Long term, owners and enterprise deployments also need **expressive policy overlays**—such as business-hour windows, per-amount dynamic step-up thresholds, org-wide `forbid` guardrails, or external enterprise authorization services—without sacrificing single-binary portability or owner sovereignty.

This proposal separates Signet’s authorization path into a **stateful Policy Enforcement Point (PEP)** and a **pluggable, stateless Policy Decision Point (`PolicyDecisionPoint` / PDP)** aligned with **NIST SP 800-207**, **NIST SP 800-162**, **OASIS XACML 3.0**, and **OpenID AuthZEN 1.0**:

1. **All mutable state stays in the PEP (`WalletService` + `SqlitePolicyStore`), never in the PDP:**
   Wire `jti` anti-replay (`nonces`), logical business idempotency (`UNIQUE(iss, request_id)`), `manifest_sha256` pinning, atomic `BEGIN IMMEDIATE` reservation (`used_calls < limit_calls`, `budget_spent + amount <= budget_max`), reservation release on proven pre-dispatch failures, denial cooldowns, and `TASK_STATE_AUTH_REQUIRED` human approval remain exclusively inside `SqlitePolicyStore` and `WalletService`.
2. **Three-valued verdict (`Allow | StepUp | Deny`) + fail-closed narrowing obligations:**
   Standard PDPs emit binary decisions, whereas Signet requires `Allow | StepUp | Deny` plus typed narrowing bounds (`max_ttl_secs`, `max_budget_amount`, `max_limit_calls`, `max_approval_ttl_secs`). Per XACML 3.0 §7.2.2 (*Deny-biased PEP*), any PDP error, timeout, unreachable endpoint, or **unrecognized mandatory obligation** fails closed to `Deny`.
3. **Narrow-only composition (`EffectiveAuthority = OwnerGrant ⊓ PolicyOverlay`):**
   An owner’s SQLite `Grant` (plus `AUTH_REQUIRED` consent) is a hard ceiling. A PDP overlay can **deny**, **force `StepUp`**, or **tighten** bounds (`min(...)`), but can **never widen** limits, bypass `Grant.step_up == true`, or authorize a call without an active owner grant.
4. **Standard policy engines by default (`RegorusPdp` OPA Rego + optional `AuthZenPdp`), keeping a minimal single-binary footprint:**
   Rather than inventing a custom Signet policy engine (`LocalGrantPdp`) or building four separate engines up front, Signet ships **embedded OPA Rego (`regorus` with `default-features = false`)** as the single built-in default PDP alongside an optional **OpenID AuthZEN 1.0** HTTPS client reusing Signet’s existing `reqwest` + `EgressClient::hardened()`. This keeps single-binary, zero-daemon operation with a best-effort minimal footprint while deferring additional engines such as Cedar (`cedar-policy`) until a concrete deployment demands them.

---

## 2. PEP / PDP Seam & Composition Model

### 2.1 `PolicyDecisionPoint` Trait & Data Types (`src/policy.rs` / `src/pdp.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PdpVerdict {
    Deny = 0,
    StepUp = 1, // forces TASK_STATE_AUTH_REQUIRED
    Allow = 2,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyObligations {
    pub max_ttl_secs: Option<u64>,
    pub max_budget_amount: Option<i64>,
    pub max_limit_calls: Option<i64>,
    pub max_approval_ttl_secs: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct PdpDecision {
    pub verdict: PdpVerdict,
    pub obligations: PolicyObligations,
    pub pdp_engine: &'static str, // "regorus" | "authzen_http"
    pub policy_id: Option<String>,
    pub policy_revision: Option<String>, // sha256:<hex> or OPA bundle revision
    pub decision_id: String,             // dec_<uuid/nonce>
    pub reason_code: String,
}

#[async_trait]
pub trait PolicyDecisionPoint: Send + Sync {
    async fn evaluate(&self, input: &PdpInput) -> PdpDecision;
}
```

`PdpInput` passes **read-only point-in-time attributes** (never raw secrets, `proof_jws`, or vault handles), constructed **after** `normalize_task_integers` (`ADR-0013`) so numeric arguments are exact `i64` values rather than ProtoJSON floats:
- `subject`: `agent_did`, `caller_kid`, `agent_scid`, `app_origin`, `denial_count`
- `action`: `op`, `provider`, `enforcement_boundary`, `manifest_sha256`, `dynamic_step_up`
- `resource`: `target_ref` (allowlisted identifier), structured `args` / `grant_target` summary attributes, `budget_amount` *(for remote HTTP PDPs such as `AuthZenPdp`, pass only typed scalar/target attributes by default rather than arbitrary prose fields unless explicitly opted in)*
- `grant`: `grant_id`, `grant_version`, `used_calls`, `remaining_calls`, `limit_calls`, `budget_spent`, `budget_remaining`, `budget_max`, `expires_at`, `step_up`
- `context`: `wallet_scid`, `request_id`, `canonical_request_digest`, `occurred_at`, `weekday_utc`, optional owner-configured `wallet_labels` / `agent_labels`

### 2.2 Lattice Precedence (`OwnerGrantCheck ⊓ PdpOverlayCheck`)

| Owner Grant Check (`PolicyStore` + `CapabilityAdapter`) | PDP Overlay Verdict | Effective PEP Outcome |
|---|---|---|
| No matching active grant (expired, revoked, quota/budget exhausted, `pinned_kid` mismatch, `manifest_sha256` drift, target out of bounds) | `Allow` / `StepUp` / `Deny` | **PDP `Allow` ignored:** `Deny` (or `TASK_STATE_AUTH_REQUIRED` if valid `jit_grant`). PDP cannot mint or bypass a missing grant. |
| `Grant.step_up == true` or `PolicyDecision.dynamic_step_up == true` | `Allow` | **`StepUp` (`TASK_STATE_AUTH_REQUIRED`)** — PDP cannot downgrade owner step-up. |
| Valid unattended grant (`step_up == false`) | `Deny` (or PDP error / timeout / unknown obligation) | **`Deny` (`PolicyDenied`)** — zero quota/budget reserved. |
| Valid unattended grant (`step_up == false`) | `StepUp` | **`StepUp` (`TASK_STATE_AUTH_REQUIRED`)** — forces owner confirmation (approval TTL clamped by `min(grant.approval_ttl, obligations.max_approval_ttl_secs)`). |
| Valid unattended grant (`step_up == false`) | `Allow` + `PolicyObligations` | **`Allow` (`ExecuteNow`)** with tightened bounds: `effective_ttl_secs = min(remaining_secs, adapter_max_ttl, obligations.max_ttl_secs)` carried on `TaskRecord` / `ExecuteNow` to `execute_working_task`; reject (`Deny`) if `budget_amount > obligations.max_budget_amount` or `grant.used_calls >= obligations.max_limit_calls` (treating `max_limit_calls` as an effective call ceiling on the grant). |

### 2.3 Evaluation Order & SQLite Locking Discipline (`src/runtime.rs`, `src/policy.rs`)

Inside `WalletService::handle_send_message_task_traced`:
1. Verify `did:webvh`, `Authorization: Bearer <request-proof+jwt>` (`content_sha256`), and `jti` anti-replay (`ADR-0013`), then run `normalize_task_integers` before `canonical_request_digest`.
2. Check logical business idempotency `(iss, request_id)` and read candidate matching `Grant`s (`ORDER BY created_at ASC` when `grant_id` is omitted) + `manifest_sha256` + `CapabilityAdapter::evaluate_grant` **outside** a write lock (splitting `SqlitePolicyStore::create_or_get_task`'s current single `BEGIN IMMEDIATE` transaction into read-only preparation and atomic commit).
3. If `action == "request_grant"` or no standing grant matched (`jit_grant` fallback), evaluate the PDP with `grant = None` strictly to allow org-wide `Deny` guardrails, then open `BEGIN IMMEDIATE` to persist the pending task. The owner still has to grant access.
4. **Evaluate `PolicyDecisionPoint::evaluate(&input)` *outside* SQLite’s `BEGIN IMMEDIATE` write transaction** so remote AuthZEN/OPA HTTP latency never stalls the SQLite writer lock. If `grant_id` was omitted and multiple active grants match, evaluate candidates in order and pick the first non-denied grant (or surface the last denial reason).
5. Enter SQLite `BEGIN IMMEDIATE`, **re-verify** `grant.version`, `revoked`, `expires_at`, `used_calls`, `budget_spent`, and `obligations`, and commit the atomic reservation (carrying narrowed `effective_ttl_secs` on `ExecuteNow`, or clamping `PendingAuth` `expires_at` via `max_approval_ttl_secs`).
6. On `approve_task_inner` (`src/runtime.rs`), compute the candidate owner-approved `EffectiveGrant` bounds outside `BEGIN IMMEDIATE`, re-evaluate the PDP against that `EffectiveGrant` before committing the approval, and treat **`PdpVerdict::StepUp` as satisfied by the owner’s fresh approval** (while `Deny`, failed obligations such as `budget_amount > max_budget_amount` or `used_calls >= max_limit_calls`, or PDP errors still reject).
7. **`GetExtendedAgentCard` (`ADR-0012`) remains PDP-free:** Discovery reads `operation_listings` + `grants` locally with zero side effects and zero PDP network I/O; live PDP enforcement runs at `SendMessage` and `approve_task`.

---

## 3. Supported PDP Engines

### 3.1 `RegorusPdp` (Default Built-in Embedded PDP — OPA Rego)
- Pure-Rust Rego/RVM interpreter (`regorus` `0.15.0` with `default-features = false` and without optional `yaml` or `jsonschema` features), aligning directly with OPA v1.2.0 and Affinidi ATF Agent Gateway’s embedded Rego model.
- Ships with a minimal built-in default Rego policy (`default decision := allow` / `step_up` when `input.grant.step_up` or `input.action.dynamic_step_up` is true) so single-binary wallets work out of the box with zero external daemons and zero custom Signet policy language.
- Evaluates one structured query `data.signet.policy.decision` per stored module. Signet composes evaluated modules with `deny > step_up > allow` precedence and takes the strictest value for each bound. A module supplies an optional fixed `reason_code`.
- Configures all three Regorus DoS guards (`ExecutionTimerConfig`, RVM `max_instructions`, native call-depth cap) and disables HTTP/non-deterministic builtins.

### 3.2 `AuthZenPdp` (Optional Built-in Remote PDP — OpenID AuthZEN 1.0)
- Activated only when the owner configures an HTTPS `pdp_url` in `settings` (pinned via `EgressClient::hardened()`, rejecting private IPs and redirects).
- Optional discovery via `GET /.well-known/authzen-configuration` at configuration/`restore` time (pinned `access_evaluation_endpoint`, never re-fetched blindly per call).
- Sends `POST /access/v1/evaluation` with `X-Request-ID = decision_id` and `{ subject, action, resource, context }`.
- Maps `{"decision": true}` → `Allow` (with wallet extensions enabled, applying `min(...)` on recognized narrowing keys in `context.obligations`; failing closed to `Deny` on any unrecognized key inside `context.obligations`, while ignoring benign metadata fields outside `obligations`).
- Maps `{"decision": false}` → `Deny` by default, upgrading to `StepUp` only if wallet extensions are enabled and `context` contains the configured step-up marker (e.g., `context.signet_verdict == "step_up"`).
- Any HTTP error, timeout (bounded e.g. `2s`), or malformed response fails closed to `Deny` (`authzen_evaluation_failed` / `pdp_timeout`).

### 3.3 Deferred Engines (`CedarPdp`, etc.)
- Because `PolicyDecisionPoint` is a clean trait seam, additional engines such as `CedarPdp` (`cedar-policy` under an opt-in Cargo feature) can be added later without changing PEP enforcement or `policies` schema if a concrete deployment demands them.

---

## 4. Storage, `did:webvh` Portability & Owner API (`:8091`)

- **SQLite `policies` table (`policy.sqlite`):** Extends the current 7-table schema (`settings`, `agents`, `grants`, `tasks`, `nonces`, `manifests`, `operation_listings`) with `policies` (`policy_id`, `wallet_scid`, `engine`, `policy_revision = sha256`, `source`, `enabled`, `created_at`, `updated_at`), while `settings` stores optional pinned `pdp_url` / `pdp_mode` and optional owner-configured `wallet_labels` / `agent_labels` JSON maps exposed read-only in `PdpInput`.
- **Integrity & Portability (`src/transfer.rs`):**
  - Every local policy verifies `SHA-256(canonical_policy_bytes) == policy_revision` before evaluation (fail-closed on tamper).
  - Because `policies` live inside `policy.sqlite` bound to immutable `wallet_scid`, `transfer::export` / `transfer::restore` (`Bundle` v3) exports them automatically with no bundle format bump across both **Service Host Move** and **Portable Domain Rename** (provided policies match immutable `wallet_scid` / `agent_did` rather than mutable host URLs).
  - On non-handoff backup `restore` (where active grants are revoked), local `policies` remain intact (or optionally disabled until reviewed, mirroring `manifests` integrity checks) and on `restore` with a configured `AuthZenPdp`, Signet re-verifies the pinned `pdp_url` / `authzen-configuration` before resuming unattended grants.
- **Owner Control API (`:8091`, authenticated + CSRF-guarded):**
  - `GET /api/v1/policies`, `POST /api/v1/policies` (validates syntax/schema and computes `policy_revision` before persisting), `DELETE /api/v1/policies/{id}`, and `PUT /api/v1/settings` (`pdp_url`, `pdp_mode`, `wallet_labels`).

---

## 5. 5-Ws OTel Audit Integration (`ADR-0008`)

Extend `AuditFields` (`src/telemetry.rs`) and `MetricsRegistry` with strictly non-secret PDP provenance:
- **Fields:** `pdp_engine` (`signet.pdp_engine`), `policy_id` (`signet.policy_id`), `policy_revision` (`signet.policy_revision`), `decision_id` (`signet.decision_id`), and optional bounded `obligations_applied`.
- **Span & Metric:** Emit child span `signet.pdp.evaluate` under `signet.policy.check` for PDP evaluations (`regorus`, `authzen_http`), plus bounded counter `signet_pdp_evaluations_total{wallet_scid,pdp_engine,verdict,reason_code}`.
- **Zero-leakage guardrail:** Never log raw AuthZEN `properties`/`context`, Rego `input`/`result`, raw `proof_jws`, or provider arguments.

---

## 6. Incremental Slicing & Acceptance Gates

| Slice | Scope | Acceptance Evidence |
|---|---|---|
| **Slice 1: `PolicyDecisionPoint` Trait + Default Embedded `RegorusPdp` (OPA Rego) + OTel Provenance** | Extract `PolicyDecisionPoint` (`PdpVerdict`, `PolicyObligations`, `PdpDecision`), split `create_or_get_task` read/prep from `BEGIN IMMEDIATE` reservation commit, wire `OwnerGrant ⊓ PdpOverlay`, carry `effective_ttl_secs` to `execute_working_task`, add `approve_task_inner` PDP re-check (`StepUp` satisfied by approval), add `policies` table (`policy_revision` SHA-256 pinning) + `:8091` policy CRUD + optional `wallet_labels`/`app_origin` in `PdpInput`, ship `RegorusPdp` (`regorus` `default-features = false` with DoS guards + built-in default rule) as the default PDP, and add `AuditFields` PDP provenance + `signet.pdp.evaluate`. | All existing `tests/wallet.rs` and `tests/support/manifests.rs` pass unchanged; tests verify business-hour/`app_origin`/`wallet_labels` guardrails, dynamic `StepUp` + approval completion without deadlock, lattice narrowing (`max_ttl_secs`, `max_limit_calls` ceiling, `max_approval_ttl_secs`), unknown-obligation & DoS instruction-limit fail-closed, `GetExtendedAgentCard` staying PDP-free, tamper rejection, `Service Host Move` + `Portable Domain Rename` policy preservation, and best-effort minimal footprint without unnecessary crates (`yaml`/`jsonschema`). |
| **Slice 2: Built-in `AuthZenPdp` (OpenID AuthZEN 1.0)** | Implement `AuthZenPdp` over existing `reqwest` + `EgressClient::hardened()`, `settings` persistence (`pdp_url`), redacted scalar/target `resource` defaults, and non-blocking evaluation before SQLite `BEGIN IMMEDIATE`. | Mock AuthZEN server integration tests in `tests/wallet.rs` covering `Allow`, `Deny`, `StepUp` marker, narrowing `obligations`, unknown obligation fail-closed, timeout fail-closed, and zero SQLite lock held across HTTP. |
| **Deferred: Optional Engines (`CedarPdp`, etc.)** | Plug additional engines (such as `cedar-policy` under `--features pdp-cedar`) behind `PolicyDecisionPoint` if demanded by concrete deployments. | Conformance parity suite matching Slice 1 guardrail, step-up, fail-closed, and portability assertions. |
