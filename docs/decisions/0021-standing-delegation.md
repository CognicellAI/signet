# ADR-0021 · Explicit standing delegation

**Accepted · 14 December 2026**

Refines [ADR-0019](0019-authoritative-pdp.md). The [standing delegation proposal](../proposals/standing-delegation.md) specifies the owner contract and acceptance tests.

## Context

A recurring operation may have a well-defined agent, account, target and policy without a predictable end date or total call count. RC4 requires both. Artificially large limits hide intent and create avoidable renewal failures.

## Decision

Keep one grant type and one local Cedar PDP. Let an owner explicitly remove the call ceiling, expiry or applicable cumulative budget independently. Start with finite defaults. Require explicit nulls and separate digest-bound acknowledgement of every unlimited dimension. A connected agent may request standing authority via A2A `request_grant` or the `jit_grant` fallback on `invoke`. Only the owner may grant it. Apply one provider-independent consent model to both flows and direct authoring. Approval may narrow a request but cannot widen it. Grant-only approval never dispatches an operation. Review the immediate invocation and future access separately for just-in-time requests. Keep approval deadlines finite. Keep scope, identity, credential custody, revocation, accounting, replay protection and current policy evaluation mandatory.

Represent absent ceilings as optional Cedar attributes and nullable grant fields. Never encode infinity as a sentinel. Every target-enforced artifact retains a finite provider-enforceable lifetime. Revocation stops future use through Signet but cannot recall an issued artifact.

## Consequences and alternatives

A compromised agent can repeat allowed actions indefinitely when both time and call limits are absent. Owners must see that risk and retain immediate revocation. Automatic renewal would introduce another path to extend authority. A separate recurring grant type would duplicate authorization semantics. Both are excluded.

This introduces a breaking store, wire and authoring change before 1.0. Preserve previous stores untouched. Verify consent, simulation parity, reservation races, revocation, bounded issuance and both portability paths using the proposal's acceptance matrix before release.
