# ADR-0010 · Pluggable PEP/PDP Authorization Boundary (`PolicyDecisionPoint`)

**Proposed · 5 December 2026** *(Refines [ADR-0007](0007-a2a-wallet-agent-architecture.md) and pairs with [ADR-0008](0008-wallet-security-observability.md) once implemented and verified.)*

## Context

In `ADR-0007`, authorization rules beyond exact/numeric grant matching are coupled to compiled adapter code (`CapabilityAdapter::evaluate_grant`). Owners and enterprise deployers need expressive policy overlays (business-hour windows, amount-based dynamic step-up, org-wide `forbid` guardrails, or central policy services) without turning `signet-core` into a heavy daemon or forfeiting deterministic owner authority.

Full standards research and slicing design live in [Pluggable PEP/PDP Policy Engine Proposal](../proposals/pluggable-pep-pdp-policy-engine.md), [PEP/PDP Standards Review](../research/pep-pdp-policy-standards.md), and [Core Engine Architecture](../architecture/core-engine.md).

## Proposed Decision

1. **Separate stateful enforcement (PEP) from rule evaluation (`PolicyDecisionPoint` PDP):**
   - Keep `WalletService` + `SqlitePolicyStore` as the stateful **PEP** owning `did:webvh` / `Bearer` proof verification, `normalize_task_integers` (`ADR-0013`), `jti` anti-replay, `(iss, request_id)` business idempotency, `manifest_sha256` verification, atomic `BEGIN IMMEDIATE` quota/budget reservation and reservation release on proven pre-dispatch failures, denial cooldowns, and `TASK_STATE_AUTH_REQUIRED` human approval. Authenticated `GetExtendedAgentCard` discovery (`ADR-0012`) remains local and PDP-free.
   - Extract a pluggable **`PolicyDecisionPoint` (`PDP`)** trait returning a three-valued verdict (`Allow | StepUp | Deny`) plus typed narrowing `PolicyObligations` (`max_ttl_secs` carried on `TaskRecord`, `max_budget_amount`, `max_limit_calls` as an effective call ceiling, `max_approval_ttl_secs`) and provenance (`pdp_engine`, `policy_id`, `policy_revision`, `decision_id`, `reason_code`).
2. **Enforce narrow-only composition and deny-biased fail-closed semantics:**
   - Compose `EffectiveDecision = OwnerGrantCheck ⊓ PdpOverlayCheck` (`Deny < StepUp < Allow`, `min(...)` over bounds): a PDP can never widen a grant, bypass `Grant.step_up == true`, or authorize an action without an active owner grant. On `approve_task`, fresh owner confirmation satisfies `PdpVerdict::StepUp` while `Deny` and failed obligations still block approval.
   - Per XACML 3.0 §7.2.2, fail closed to `Deny` on any evaluation error, timeout, unreachable remote PDP, or unrecognized obligation, and split SQLite read/prep from `BEGIN IMMEDIATE` commit so external HTTP PDP calls never hold the SQLite writer lock.
3. **Standard PDPs by default (`RegorusPdp` OPA Rego + optional `AuthZenPdp`):**
   - Compile **OPA Rego (`regorus` with `default-features = false`)** as the built-in default PDP with a minimal default Rego policy (`grant.step_up` / `dynamic_step_up`) and store operator policies in `policy.sqlite` (`policies` table bound to `wallet_scid` with `policy_revision = sha256`) for `did:webvh` portability, rather than inventing a custom Signet policy engine.
   - Include built-in optional **OpenID AuthZEN 1.0** HTTPS evaluation (`EgressClient::hardened()`) for external enterprise PDPs; defer additional engines (such as Cedar behind an opt-in Cargo feature) until demanded by concrete deployments.

## Consequences & Verification

- Preserves Signet’s lightweight single-binary, zero-daemon architecture (best-effort minimal footprint without unnecessary bloat) on laptops, Pis, and hardware companions while using standard OPA Rego and OpenID AuthZEN 1.0 out of the box.
- Remains **Proposed** until Slices 1–2 in [the PEP/PDP proposal](../proposals/pluggable-pep-pdp-policy-engine.md) pass integration and portability tests in `tests/wallet.rs`; `AGENTS.md`’s four-seam invariant will be updated to five seams (`PolicyDecisionPoint`) once this ADR is Accepted.
