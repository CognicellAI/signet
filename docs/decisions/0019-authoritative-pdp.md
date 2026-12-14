# ADR-0019 · One local Cedar policy decision point

**Accepted · 14 December 2026**

## Context and evidence

The [proposal](../proposals/authoritative-pdp.md) moves eligibility, target matching, approval and restrictions into one local decision. Previously the store and adapter rejected some requests before the policy engine saw them. Simulation therefore could not explain all denials. This decision replaces the overlay in [ADR-0010](0010-pluggable-pep-pdp-boundary.md) and revises matcher ownership in [ADR-0009](0009-declarative-capability-manifests.md).

The [Phase 0 results](../../experiments/authoritative-pdp/README.md) establish the key distinction. With USD 600 remaining, Cedar sees the same step-up forbid on USD 300 and USD 700. Only the first also matches the grant. The prototype obtained both facts from one main evaluation. All eight adapter schemas passed the probe.

## Decision

Keep the internal PolicyDecisionPoint trait. Its sole production implementation is a pure CedarPdp over normalized facts and a versioned wallet snapshot. No I/O or implicit clock. Retain the wallet's deterministic owner ceilings, single-writer SQLite reservation, idempotency and custody. Remove Regorus and the independent Rust grant evaluators in one breaking release. Reject incompatible stores without resetting them.

- Select the explicitly named grant or require exactly one active, unexpired grant for the wallet, agent and operation before considering usage or scope. Never pool grants or switch after denial.
- Generate one owner-reviewed permit per grant with @grant_id and @grant_revision. Bind identity, optional key, operation, grant, manifest, target, expiry, unit, counters and ceilings. Keep the reviewed values and generated policy pinned together. Use checked integer costs and exclusive deadlines.
- Include attached immutable revisions and wallet-wide forbids. Only @effect("step_up") with an enforced negative membership guard on the exact approved revision ID can request approval. Treat other valid forbids as hard denials. @reason carries a bounded reason code. Reject unknown annotations, malformed values, missing bindings and policies in the wrong set. User rules cannot add permits to the main set.
- Pin cedar-policy 4.15.0 with the experimental partial-eval feature. Use complete requests. In Pass 1 verify a definitely satisfied grant permit, reject residuals and errors, and honor every hard denial. Return StepUp only if the permit matched and all determining forbids require approval. Require concrete Allow before Pass 2. Evaluate bound-only permits in isolation and minimize positive @max_response_bytes and @max_artifact_ttl values by key. Fail closed on diagnostics or unsupported obligations. Re-run decision vectors before any engine upgrade.
- Generate action context records from closed input schemas, preserving required fields and optionality. Use String, Boolean and checked Long values. Require explicit deterministic flat facts for unsupported nested collections. Reject unrepresentable constraints. Keep original input validation, including length and range checks. Dispatch only normalized arguments and enforced bounds. Keep S3 cryptographic presigning.
- Model requests using AuthZEN subject, action, resource and context. For the Signet v1 veto profile send only approved identity, operation, target and context attributes after local Allow. Require the echoed request ID and a valid Boolean decision. False, timeout, malformed response or unsupported mandatory response semantics block dispatch. Simulation reports a configured veto as skipped. Local evaluation needs no network.
- Bind consent to task, request digest, decision, grant and revision, evaluated rules and exact step-up IDs. On changed bindings discard stale consent. Require a fresh evaluation and approval where applicable. Recheck exclusive deadlines, agent state, wallet policy and settings epoch, subject-operation grant epoch, selected grant revision and usage version under the writer lock. Reserve calls and spend with task creation or a single conditional transition from AUTH_REQUIRED to WORKING. Keep identical retries idempotent and reject mutated retries.
- Transfer the SCID-bound grants, usage, revocations, policy sources, digests, attachments, manifest pins and settings. Revalidate before activation, reconnect custody and remote dependencies, invalidate pending approvals and prohibit source issuance. Preserve minimal agent errors and redacted owner decision evidence.

## Alternatives and consequences

The current overlay keeps two places responsible for grant semantics. Ordinary Cedar denial diagnostics alone cannot distinguish the two purchases above. An extra authorization pass would change the requested two-pass design. The proposed approach adds a pinned experimental API to the trusted implementation. A remote authoritative engine would transfer owner trust to an external service. Keep the optional remote veto outside the local evaluator.

## Verification before release

Run every [acceptance gate](../proposals/authoritative-pdp.md#required-verification-gates), including simultaneous confirmations, both portability modes, target enforcement and live versus simulation parity. Repeat the Phase 0 workload on the same target and measure the integrated wallet independently. Keep the [existing release size check](0018-size-optimized-release-profile.md). The [cutover report](../../experiments/authoritative-pdp/cutover/README.md) records 65 passing Rust tests, mock provider coverage, release measurements and verification limits.
