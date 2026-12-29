# Signet contributor guidance

Signet is an open-source, owner-controlled **Wallet Agent**: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy that external agents negotiate with over **A2A 1.0**. An owner grants a specific agent permission to perform a bounded operation on a target within call, spend, and time limits. The agent signs each request with a generic content-bound proof, the deterministic wallet checks it against the current grant and applicable Cedar restrictions (or pauses with `TASK_STATE_AUTH_REQUIRED` for owner approval), and a pluggable `CapabilityAdapter` enforces the approved limits.

## North star

Read the [Signet North Star Narrative](docs/narrative/north-star.md) first (*"Give untrusted machines narrow, revocable power to act—while keeping custody, physics, and the kill switch permanently in the hands of the owner."*). Optimize every design choice for four invariants:

- **Deterministic owner authority (zero LLM in the trust path).** Signet is a cryptographic lock, never a probabilistic agent. Keep one signed authorization contract (a content-bound proof over exact raw request bytes — IETF RFC 9421 + RFC 9530 `Content-Digest` headers as the primary profile, or `request-proof+jwt` in `Authorization`) across all transports. Never release more authority than the limits shown to the owner: `CustodyBackend` acts with secrets (`inject_*`, `sign_*`, `presign_*`) and never returns raw credentials; `PolicyDecisionPoint` (embedded Cedar) evaluates the grant and restrictions together and fails closed on error. Only a local allow can reach the optional AuthZEN veto; quota/budget reservations and `(iss, request_id)` business idempotency commit before dispatch under single-writer custody (`instance.lock` / `handed-off`). `WalletExecuted` adapters construct upstream HTTP requests from scratch using only validated typed fields, inject credentials only at dispatch, and return strictly allowlisted outputs; `TargetEnforced` adapters issue cryptographic artifacts only when the downstream provider or verifier mathematically enforces every limit shown to the owner. Changing any security-relevant argument must change the authorization decision. Emit deterministic 5-Ws security-decision and perimeter signals (`did`/`kid`, `grant_version`, `reason_code`, rate-limit/CSRF/auth rejections) to OTel-compatible sinks without storing long-term audit history in `policy.sqlite`; keep credentials, signed proofs, issued capability URLs, and raw provider payloads out of routine telemetry.
- **Pluggability behind strict seams (zero host coupling).** Preserve the Layer-3 transport boundary (`src/a2a.rs`, `src/owner.rs`) and the `PolicyStore`, `PolicyDecisionPoint`, `CustodyBackend`, and `CapabilityAdapter` trait seams. Keep A2A JSON-RPC types, provider SDK types, and agent-host identifiers strictly inside their adapters—never inside Layer 1 or Layer 2. External agent platforms, outbound gateways, and DID custodians must interoperate using open, Signet-agnostic primitives (`A2A 1.0`, `did:webvh`, RFC 9421 + RFC 9530, and generic `content_sha256` request proofs). **A2A 1.0 is the primary transport; OpenVTC VTA is one custody option.**
- **Lightweight single-binary operation.** Can an owner still run Signet as one lightweight Rust binary (best-effort minimal footprint; avoid unnecessary bloat) with SQLite and local custody (cloud VM, Raspberry Pi, laptop, or hardware companion) with zero external daemons, zero LLMs, and zero heavy protocol SDKs? Keep optional integrations independently selectable. When a change adds a default dependency, daemon, or network round trip, name the requirement it serves.
- **True `did:webvh` portability.** `did:webvh` (anchored by its immutable `SCID` with `portable: true` and `nextKeyHashes` pre-rotation) is the sole persistent root of trust—never a host domain, never a static shared secret. For each persisted field or credential type, define what exports, what rotates or reconnects, and how restoration works. Test both **Service Host Move** (same DID) and **Portable Domain Rename** (`did:webvh` rename with dead-host recovery) with active and revoked grants; verify the destination enforces both and the source can no longer issue authority.

- **Provider configuration belongs in Signet Registry packs.** Core starts empty. Keep provider names, endpoints, operations, defaults, credential conventions and approval layouts out of runtime logic. Extend generic contract primitives when needed. Exercise real pack snapshots only as explicit fixtures.

- **Caller-agnostic authorization.** Apply the same authentication, authorization and enforcement contracts to AI agents, applications, enterprise services and other wallets. Evaluate each request using the authenticated identity, requested operation, applicable grants and policies. Never grant implicit trust or special privileges based on caller type.

## Proposal discipline

Apply these rules when writing or revising proposals and when reviewing implementation scope.

1. Start with the smallest enforceable invariant. Name the actor, decision and consequence of failure.
2. Inventory existing mechanisms first. Explain why reuse or a small extension falls short before adding another mechanism.
3. Require a demonstrated use case for new complexity. Identify the concrete failure or operator need it addresses.
4. Separate production requirements from hypothetical future needs. Preserve essential security guarantees and list deferred work explicitly.
5. Identify what can be removed, consolidated or left out, including redundant state, protocols and workflows.
6. Define observable acceptance tests before expanding scope. Cover the intended journey, denied actions, failure behavior and evidence that would prove the design wrong.

## Compatibility before 1.0

Until Signet releases v1.0.0, do not maintain backwards compatibility. Replace superseded contracts and remove obsolete code, aliases and fallback paths. Update the affected documentation, examples and tests together. Document breaking changes and safe upgrade steps. Never silently reset owner data or broaden existing authority.

## Working in this repository

- Creating, curating, or verifying a manifest pack: load [skills/pack-authoring/SKILL.md](skills/pack-authoring/SKILL.md) and follow its pipeline.
- Start scope and architecture work with the [v3 A2A Wallet Agent proposal](docs/v3-a2a-wallet-agent-proposal.md), [A2A 1.0 wire contract](docs/contracts/a2a-v1.md), and [ADR-0007](docs/decisions/0007-a2a-wallet-agent-architecture.md). Earlier v1/v2 context is preserved in git history.
- For enrollment/Connect, signatures, replay, business idempotency, approval, revocation, or portability changes, read the [delegated-use contract](delegated-use.md) and update the affected conformance cases.
- For consequential implementation choices, consult the [ADR index](docs/decisions/README.md). Record the tradeoff and how to verify it. Treat **Proposed** as open, **Accepted** as agreed, and linked implementation or test evidence as the basis for claiming a capability works.
- For observability, audit signals, and OTLP telemetry changes, consult the [OpenTelemetry observability proposal](docs/proposals/opentelemetry-observability.md) and [ADR-0008](docs/decisions/0008-wallet-security-observability.md).
- For engine boundaries, read [Core Engine Architecture](docs/architecture/core-engine.md). For manifest execution, see [ADR-0009](docs/decisions/0009-declarative-capability-manifests.md). For policy evaluation, approval, or grant enforcement changes, read [ADR-0019](docs/decisions/0019-authoritative-pdp.md).

## Developing Signet alongside Signet Cloud

Treat Cloud and Enterprise Lab feedback as input to Signet design. When a customer decision requires a missing wallet fact or control, improve the smallest generally useful Signet primitive and test it locally. Call out additional opportunities with an example and an acceptance check. Keep Signet independently operable without Cloud or Lab.

Preserve owner consent and wallet enforcement. Review bridge disclosure separately from owner access. Test both the intended result and what an untrusted caller cannot see or do. Document contract changes for downstream consumers so they can update their pins and conformance tests.
