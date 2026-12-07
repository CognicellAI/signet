# ADR-0013 · Python Client SDK, Wire Normalization, and Runtime Adapter Seam

**Accepted · 6 December 2026** · Refines [ADR-0007](0007-a2a-wallet-agent-architecture.md) and [ADR-0012](0012-authenticated-operation-discovery.md).

## Context

`ADR-0007` and `ADR-0012` established Signet’s A2A 1.0 wire surface and authenticated `GetExtendedAgentCard` operation discovery. While hosted gateway + delegated-signer integration was proven in staging, independent callers faced high integration friction: no shared client library existed, `signet-core sign-request` acquired an exclusive directory lock and decrypted `wallet.age` on every invocation, `SendStreamingMessage` kept SSE streams open across `TASK_STATE_AUTH_REQUIRED`, Protobuf-backed A2A v1.x SDKs (`google.protobuf.Struct`) turned integer bounds into floats (`1.0`), `discovery::verify_card` rejected 1-second future `issued_at` clock skew, and `AgentCard` advertised both `Bearer` and `SignetProof`.

Full diagnosis and design are recorded in [SDK & Cross-Runtime Interoperability Proposal](../proposals/sdk-and-runtime-interoperability.md) and [Google ADK Interop Research](../research/google-adk-signet-interop.md).

## Decision

1. **Keep `signet-core` as the single authoritative verifier behind a thin Python SDK (`sdk/python/`):**
   - Do not reimplement `did:webvh` log validation or JCS card verification in Python. `signet-client` wraps `signet-core verify-wallet` and `signet-core verify-discovery` behind `CardVerifier` (`RustCliVerifier`) and enforces client-side description/schema/count bounds (`<= 256` chars, closed schemas, `<= 32` operations).
   - Separate hot-path request signing from DID verification via `ProofSigner` (`LocalKeySigner` in-process Ed25519/P-256 via `cryptography`, `SignetCliSigner`, and `HttpProofSigner`) plus `signet-core init --agent-jwk-stdin` so callers can provision a `did:webvh` identity from an existing Ed25519 key without per-call vault locks.
   - Provide an `A2aTransport` seam (`DirectA2aTransport` and `SignetHttpxAuth`) so both direct callers and outbound signing gateways (which compute `content_sha256` on egress) share `CardVerifier`, `TaskOutcome`, and tool projection.
2. **Tighten Signet’s A2A 1.0 wire interoperability on `main`:**
   - Standardize on `Authorization: Bearer <compact_jws>` (`bearerFormat: "request-proof+jwt"`) in `AgentCard.securitySchemes` / `securityRequirements`, retaining `SignetProof` only as a compatibility alias in request verification.
   - Normalize finite whole-number binary64 floats within $\pm(2^{53} - 1)$ on declared integer fields (`normalize_task_integers`) before `canonical_request_digest` and policy evaluation, preserving `(iss, request_id)` idempotency for ProtoJSON callers while rejecting fractional/out-of-range values.
   - Close `SendStreamingMessage` SSE streams on `TASK_STATE_AUTH_REQUIRED` as well as terminal states, while keeping `SubscribeToTask` open across approval transitions until terminal state.
   - Allow up to 30s future `issued_at` clock skew and enforce `safe_description` inside `discovery::verify_card`; add `GET /api/v1/agents/{did}/operation-listings` and emit `agent.operation_listings_updated` telemetry on `PUT`.
3. **Integrate external runtimes via typed pausable tool adapters rather than framework chat wrappers:**
   - Validate stock `google-adk` (`adapters/google_adk/`) via `BaseToolset` + `LongRunningFunctionTool` and align `adapters/langchain/` onto `signet-client` without modifying upstream frameworks.
   - Record empirically tested limits of framework chat wrappers (e.g., Microsoft `A2AAgent` sending `TextPart`s and Strands pinning `a2a-sdk` 0.3.x) in [Interoperability Candidates](../research/interoperability-candidates.md).

## Consequences & Verification

- Independent callers can start a local wallet, pair, discover an unconfigured operation, approve once, and run unattended follow-ups in plain Python or stock Google ADK with zero third-party signer dependency (`sdk/python/README.md`).
- Verified by `cargo test --locked --all-features`, `sdk/python/tests/test_live_client.py`, `adapters/google_adk/tests/test_wallet_binding.py`, `adapters/langchain/tests/test_worker_isolation.py`, `sdk/python/examples/native_probe.py` (`a2a-sdk 1.4.0`), `sdk/python/examples/adk_probe.py`, and `sdk/python/examples/adk_live_probe.py` (`openrouter/z-ai/glm-5.3-flash`). [Acceptance evidence](../operations/acceptance.md#sdk-and-runtime-interoperability)
