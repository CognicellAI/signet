# ADR-0009 · Declarative Capability Manifests and Pluggable PEP/PDP Boundary

**Proposed · 5 December 2026** *(Refines [ADR-0007](0007-a2a-wallet-agent-architecture.md) once implemented and verified.)*

## Context

`ADR-0007` established the `CapabilityAdapter` seam (`WalletExecuted` vs. `TargetEnforced`) and `PolicyStore` in SQLite. Today, adding any third-party `WalletExecuted` provider requires writing compiled Rust (`src/providers/stripe.rs`, `src/providers/github.rs`) and adding provider-specific variants to `vault::Credential`, while authorization rules beyond exact/numeric grant matching are coupled to adapter code.

Full research and architecture details live in [Declarative Third-Party Capability Proxying](../proposals/declarative-third-party-capability-proxying.md), [OpenAPI vs. MCP Research](../research/openapi-vs-mcp-capability-generation.md), and [Core Engine Architecture](../architecture/core-engine.md).

## Proposed Decision

1. **Separate vendor integrations from `signet-core` via hash-pinned `CapabilityManifest`s:**
   - Keep **only protocol crypto primitives** (`TargetEnforced`: AWS SigV4 presigning, future SD-JWT/Verifiable Presentations, and signed payment mandates) compiled inside `signet-core`.
   - Execute third-party REST and remote MCP capabilities through generic runtime executors (`DeclarativeHttpAdapter` supporting a constrained 1-hop read-only `preflight` GET + field assertions, and `DeclarativeMcpAdapter` requiring `structuredContent` + strict `output_projection`), retiring hardcoded vendor Rust modules (`stripe.rs`, `github.rs`) long term.
   - Generate draft manifests **offline / at import time** from OpenAPI 3.0–3.2 specs or MCP `tools/list` snapshots (`signet-import`), require explicit owner/author policy overlays (`grant_target_schema`, `budget_field`, `step_up`, `output_projection`), and pin `manifest_sha256 = SHA-256(JCS(manifest))` in `policy.sqlite` (`manifests` and `grants.manifest_sha256`), failing closed on any drift.
2. **Generalize `CustodyBackend` HTTP credentials (`Credential::HttpAuth`):**
   - Add reusable auth profiles (`bearer`, `header_key` with protected-header denylist, `basic`, and `oauth2` with RFC 6749 §2.3.1 single `client_auth_method` and vault-contained singleflight refresh over `EgressClient::hardened()`).
3. **Separate stateful enforcement (PEP) from rule evaluation (`PolicyDecisionPoint` PDP):**
   - Keep `WalletService` + `PolicyStore` as the stateful **PEP** (owning `did:webvh` proof checks, `jti` anti-replay, `request_id` idempotency, atomic `used_calls`/`budget_spent` reservation, `manifest_sha256` verification, and `TASK_STATE_AUTH_REQUIRED` human approval).
   - Extract a pluggable **`PolicyDecisionPoint` (`PDP`)** trait (`Allow | Deny | StepUp`, returning `policy_revision` + `reason_code`), defaulting to `LocalGrantPdp` (zero extra deps) and enabling future embedded Rego/Cedar or optional remote OPA guardrails without duplicating stateful SQLite invariants.

## Consequences & Verification

- `signet-core` stays a lightweight, zero-LLM single binary (`<10 MB` best-effort target) with zero runtime OpenAPI/YAML parsers or vendor lock-in.
- Remains **Proposed** until Slices 1–4 in [the declarative proxying proposal](../proposals/declarative-third-party-capability-proxying.md) and the `PolicyDecisionPoint` seam have passing conformance and integration test evidence in `tests/wallet.rs`; `AGENTS.md`’s four-seam summary will be updated to include `PolicyDecisionPoint` once this ADR is Accepted.
