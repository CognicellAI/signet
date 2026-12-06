# Signet Client SDK & Cross-Runtime Interoperability Proposal

> **Status:** Accepted and closed · 6 December 2026
> **Target Base:** `main` (`d1fb7c5`)  
> **Related:** [v3 A2A Proposal](../v3-a2a-wallet-agent-proposal.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [Delegated-Use Contract](../../delegated-use.md) · [Authenticated Operation Discovery](authenticated-a2a-operation-discovery.md) · [Google ADK Interop Research](../research/google-adk-signet-interop.md) · [Interoperability Candidates](../research/interoperability-candidates.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0011](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md) · [ADR-0012](../decisions/0012-authenticated-operation-discovery.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md)

The SDK and runtime adapters merged into Signet’s `main`. In the live Google ADK run, GLM 5.3 Flash selected the wallet-discovered operation from a plain-language question. The local fixture recorded two signed reads under one owner approval. [Merged PR #7](https://github.com/CognicellAI/signet/pull/7) · [Live GLM test evidence](../operations/acceptance.md#live-google-adk-model-run)

[Implementation goal](../goals/sdk-runtime-interoperability.md) · [SDK quickstart](../../sdk/python/README.md) · [Verification results](../operations/acceptance.md#sdk-and-runtime-interoperability)

---

## 1. Executive Summary & Interoperability Diagnosis

On `main` (`d1fb7c5`), Signet has solved much of the **wallet and provider-side** integration bottleneck:
- **Declarative capability manifests** (`src/providers/declarative/`, `examples/connectors/*.json`) + `signet-import` (`OpenAPI 3.x` and remote `MCP`) remove the need to compile Rust for every new API (`ADR-0009`).
- **OAuth 2.1 + PKCE** (`src/oauth.rs`) and **outbound MCP Streamable HTTP** (`src/providers/declarative/mcp.rs`) expand provider coverage (`ADR-0011`).
- **Authenticated operation discovery** (`GetExtendedAgentCard` + `urn:signet:operation-discovery:v1`, `ADR-0012`) eliminates hardcoded caller-side operation catalogs.

However, **caller-side interoperability**—for developers integrating external agent runtimes with Signet—remains unnecessarily high-friction:

1. **No standalone `signet-client` SDK:** Both `examples/finbrief/protocol.py` and `adapters/cognition/signet_peer/__init__.py` duplicate RPC/signing plumbing and lack a shared Python package. While reusing Signet's authoritative Rust verifier (`signet-core` / `didwebvh-rs`) is the right security choice for `did:webvh` history and card verification, per-call `signet-core sign-request` forces an exclusive directory lock and `scrypt` vault decryption on every `/a2a` call.
2. **Signet wire assumptions trip standard A2A v1.x clients:** Primary-source inspection of `google/adk-python` (`2.16.0`) and `a2a-sdk` (`1.4.0`) uncovered two general wire incompatibilities in Signet (`Part.data` ProtoJSON float coercion and `SendStreamingMessage` hanging open on `TASK_STATE_AUTH_REQUIRED`), plus a dual `Bearer` / `SignetProof` header ambiguity and zero `issued_at` clock-skew tolerance in `discovery::verify_card`.
3. **Framework A2A wrappers vary widely in v1.x readiness and HTTP hooks:** Several popular frameworks still pin A2A `v0.3.x`, and even v1.x frameworks like Google ADK's `RemoteA2aAgent` hardcode conversational `TextPart` assumptions that conflict with Signet's deterministic security boundary.

This proposal keeps **Authenticated Operation Discovery (`ADR-0012`) intact** as designed and defines:
1. **Clean, dev-phase Signet wire & verifier fixes** (reproducible client failures first—no backwards-compatibility burden required).
2. **A small Python `signet-client` SDK** pairing **one authoritative Rust verifier** (`signet-core` behind a small Python interface) with **in-process `request-proof+jwt` signing** (no 3rd-party signer required, zero hardcoded connector schemas), proven first by a **plain-Python 5-minute terminal quickstart**.
3. **Runtime validation** running that exact same Python caller inside **Google ADK** (unmodified `google-adk` via `BaseToolset` + `LongRunningFunctionTool`) alongside **Cognition**, followed by a native A2A v1.x client check.

> **Primary success criterion (5-minute developer test):** A fresh developer at a terminal can start a local wallet, pair their agent, discover a read operation they never configured in their app, approve it once, retrieve the result, and run a second unattended invocation under the standing grant in roughly five minutes.

---

## 2. Pre-SDK Wire & Spec Cleanups (Dev-Phase Simplifications)

Because Signet is still in active development, we should fix protocol ambiguities directly on `main` before publishing `signet-client`.

### 2.1 Accept ProtoJSON Whole-Number Floats (`1.0` → `1`)
- **Problem:** A2A v1.0's normative schema is `a2a.proto` + ProtoJSON, where `Part.data` is `google.protobuf.Struct` / `Value`. Protobuf `Struct` has **no integer type**—only `number_value` (`double`). Consequently, official Protobuf-backed A2A v1.x SDKs (such as `a2a-sdk` in Python) convert JSON integers into floats (`1` → `1.0`). Signet's `JitGrantRequest` (`requested_limit`, `requested_ttl_secs`, `requested_budget_max`), built-in adapters (`stripe.refund.create.v1` `amount_cents`, `github.issue.comment.v1` `issue`), and declarative integer schemas deserialize strictly into `i64`/`u64`, rejecting `1.0` with `-32602`.
- **Change:**
  - Add a shared strict integer deserializer / normalizer for `SendMessagePayload`, `JitGrantRequest`, and `CapabilityAdapter` integer fields (`src/policy.rs`, `src/providers/declarative/schema.rs`, `src/providers/{stripe,github}.rs`) that accepts either JSON integers (`i64`) **or** finite whole-number floats within the safe binary64 integer range (±(2⁵³ − 1)), normalizing them to exact integer values before `canonical_request_digest` computation and policy evaluation.
  - Continue rejecting fractional numbers (`1.5`), `NaN`, `Inf`, and out-of-range values.
- **Invariant preserved:** Security bounds and `(iss, request_id)` idempotency remain deterministic; only wire representation tolerance for ProtoJSON `Struct` improves.

### 2.2 Streaming & `TASK_STATE_AUTH_REQUIRED` Lifecycle (**Option A Locked In**)
- **Problem:** Signet advertises `capabilities.streaming: true` (`src/runtime.rs:700`) and handles `SendStreamingMessage` and `SubscribeToTask` with the same `async_stream_loop` (`src/a2a.rs:852-873`), which only closes the SSE stream when `task.is_terminal()` (`COMPLETED | FAILED | CANCELED | REJECTED`). Because official A2A v1.x SDKs default to `streaming=True` whenever `capabilities.streaming` is `true`, callers automatically invoke `SendStreamingMessage`; when an action pauses at `TASK_STATE_AUTH_REQUIRED`, Signet holds the SSE socket open indefinitely while waiting for human approval until client/proxy read timeouts fail the call.
- **Decision (Long-Term Optimal):** Keep `capabilities.streaming: true`, and differentiate the two streaming methods cleanly:
  1. **`SendStreamingMessage`:** Emit the initial `StreamResponse.task` (and any immediate updates) and **close the SSE stream on `TASK_STATE_AUTH_REQUIRED` as well as terminal states**. Interrupted tasks return control to the caller immediately with `task.id`, matching A2A 1.0 SDK expectations without hanging.
  2. **`SubscribeToTask`:** Keep the SSE stream open across `TASK_STATE_AUTH_REQUIRED` → `TASK_STATE_WORKING` → terminal states for callers/UIs explicitly subscribing to wait for live owner approval without polling (essential because Signet intentionally sets `capabilities.pushNotifications: false` to avoid outbound SSRF).

### 2.3 Canonical Wire Auth Scheme: **`Authorization: Bearer <compact_jws>`**
- **Problem:** Signet currently advertises *both* `bearer` (`scheme: "Bearer"`) and `signetProof` (`scheme: "SignetProof"`) in `AgentCard.securitySchemes` / `securityRequirements` and accepts both prefixes in `verify_a2a_inner` (`src/runtime.rs:704-731,1177-1188`), while `docs/contracts/a2a-v1.md` only documents `SignetProof`.
- **Decision (Long-Term Optimal):** Standardize on **`Authorization: Bearer <compact_jws>`** with `bearerFormat: "request-proof+jwt"` as the canonical advertised HTTP authentication scheme:
  - **Zero Signet branding in the HTTP layer:** Aligns with `AGENTS.md` (*"interoperate using open, Signet-agnostic primitives"*).
  - **Native gateway & SDK compatibility:** Works cleanly through Envoy, Agentgateway, Cloudflare, OpenAPI/A2A `httpAuthSecurityScheme` validators, and framework `Bearer` auth interceptors without custom scheme whitelisting.
  - **Identical cryptographic guarantees:** Security rests on the `request-proof+jwt` claims (`iss`, `aud`, `purpose: "request-integrity"`, `content_sha256`, `jti`, `exp - iat <= 120s`), not the `Authorization` prefix string.
  - *(Dev-phase choice: advertise only `bearer` in `AgentCard.securitySchemes` and update `docs/contracts/a2a-v1.md` + `delegated-use.md`; optionally keep or drop the `SignetProof ` fallback parser cleanly on `main`.)*

### 2.4 Discovery Verifier & Owner-API Fixes (Without Reopening `ADR-0012`)
Keep the signed catalog protocol (`urn:signet:operation-discovery:v1`, `request_sha256`, `<= 60s` TTL, and live grant enforcement on `SendMessage`) unchanged, and fix four concrete edge cases found in review:
- **Issuance clock skew (`src/discovery.rs:85-88`):** Change `issued <= now` to `issued <= now + 30` (matching `RequestProofClaims::check` in `src/identity.rs:150`) while preserving `now < expires` and `expires <= issued.saturating_add(60)` so cross-host 1-second clock drift does not break `verify-discovery`.
- **Client-side description hygiene (`src/discovery.rs:45-94`, `adapters/cognition/signet_peer/__init__.py:51-77`):** Enforce `safe_description` (`<= 256` chars, no control chars) inside `discovery::verify_card` (covering `verify-discovery`) and enforce `<= 256` chars, no control chars, and `<= 32` operations in Python `project()`.
- **Local quickstart discovery verification (`src/main.rs:183-211`):** Because `inspect-discovery-peer` enforces HTTPS + public DNS via `EgressClient::hardened()`, local `http://127.0.0.1` quickstarts should fetch `did.jsonl` and `agent-card.json` in the client and verify them via `signet-core verify-wallet` / `verify-discovery` on stdin (matching `examples/finbrief/protocol.py`), reserving `inspect-discovery-peer` for public HTTPS peers (or adding an explicit opt-in `--allow-loopback` dev flag).
- **Owner listing visibility & telemetry (`src/owner.rs:330-347`, `src/discovery.rs:11-32`):** Add `GET /api/v1/agents/{did}/operation-listings` + an `ADR-0008` telemetry event on `PUT`, and document (or allowlist static ASCII enums for) declarative manifests like `examples/connectors/stripe.refund.create.v1.json`.

### 2.5 Legacy v2 Script Hygiene
- Move or remove stale v2 `/mcp` + `Signet-Intent` / `/attempts` scripts (`scripts/accept-s3.py`, `scripts/accept-stripe.py`, `scripts/accept-ags.py`, `scripts/mcp-signing-proxy.py`, `scripts/connect-agent.py`) so `scripts/` contains only v3 A2A 1.0 tooling (`scripts/verify-wire.py`, `scripts/accept-kennel.py`, and new SDK acceptance scripts).

---

## 3. `signet-client` Python SDK Design

### 3.1 Goals & Architecture Split (Single Authoritative Verifier + Fast Signer)
- **Keep ONE authoritative Rust verifier (`signet-core`):** Do **not** reimplement `did:webvh` log validation (`didwebvh-rs`), `Multikey` decoding, or JCS card verification in Python. Wrap `signet-core verify-wallet` and `signet-core verify-discovery` behind a small Python `CardVerifier` protocol (`verifier.py`)—invoked once per pairing or once per 60s catalog TTL (with a clean seam for an optional future PyO3 wheel if zero-binary `pip install` is wanted later).
- **Keep hot-path `request-proof+jwt` signing in-process:** Mint per-request JWS proofs in Python using `cryptography` (`LocalKeySigner`) so `/a2a` calls avoid `signet-core sign-request`'s exclusive directory lock (`transfer::lock`) and per-call `scrypt` vault decryption.
- **Keep dependencies minimal:** `httpx` (async HTTP + SSE), `cryptography` (Ed25519 / P-256 signing—already pulled by `google-adk`), and `jsonschema` (Draft 2020-12 validation).
- **Keep the connector catalog 100% wallet-supplied:** Zero hardcoded provider schemas in `signet-client` or example apps.
- **Avoid `a2a-sdk` `protobuf.Struct` serialization bugs:** Serialize strict A2A 1.0 JSON-RPC payloads directly with `json.dumps(..., separators=(",", ":"), ensure_ascii=False).encode("utf-8")` so integer arguments stay integers on the wire.

### 3.2 Core Modules

```text
signet_client/
├── __init__.py
├── verifier.py     # CardVerifier protocol + RustCliVerifier (wraps signet-core verify-wallet / verify-discovery)
├── signer.py       # ProofSigner protocol + LocalKeySigner (in-process), SignetCliSigner, HttpProofSigner
├── transport.py    # A2aTransport protocol + DirectA2aTransport (httpx + ProofSigner) & gateway passthrough seam
├── connect.py      # Browser ConnectPayload builder/signer + callback verifier (delegating proof checks to CardVerifier)
├── client.py       # SignetClient (GetExtendedAgentCard, SendMessage, GetTask, CancelTask, SubscribeToTask)
└── auth.py         # SignetHttpxAuth(httpx.Auth) with requires_request_body=True for framework A2A hooks
```

#### Key Abstractions

1. **Pluggable `ProofSigner` + `A2aTransport` Seam (Direct Signers vs. Outbound Gateways)**
   ```python
   class ProofSigner(Protocol):
       @property
       def agent_did(self) -> str: ...
       async def sign_request(self, wallet_did: str, raw_body: bytes) -> str: ...

   class A2aTransport(Protocol):
       def exchange(self, endpoint: str, wallet_did: str, raw_body: bytes, *,
                    streaming: bool = False) -> AbstractAsyncContextManager[Exchange]: ...
   ```
   - **Direct client-to-wallet (`DirectA2aTransport` + `ProofSigner`):**
     - **`LocalKeySigner` (Default for standalone Python / ADK agents):** Loads an Ed25519 (`EdDSA`) or P-256 (`ES256`) keypair + `kid` (`<agent_did>#<fragment>`), computes `content_sha256` over `raw_body`, generates a 128-bit `jti`, and mints `request-proof+jwt` in-process (<1 ms, lock-free, async-safe, zero external signer dependency). An agent can initialize its `did:webvh` identity with an Ed25519 key it already controls via `signet-core init --agent-jwk-stdin` and publish the resulting DID log. A caller with an existing P-256 identity can supply its existing key.
     - **`SignetCliSigner`:** Optional sidecar wrapper around `signet-core sign-request` for CLI parity.
     - **`HttpProofSigner`:** Generic HTTP signer adapter for external signing APIs (such as AGS `/v1/operator/agents/{id}/identity-proofs`, Vault, or KMS) when key custody lives in a remote signing service.
   - **Outbound signing gateway passthrough (`A2aTransport` without client JWS signing):**
     - When a runtime operates behind an outbound signing gateway that computes `content_sha256` and injects the request proof on the egress path (such as Agentgateway + `ags-enforcement`, Cognition's `OutboundA2aTransport`, or other A2A gateways), the caller swaps in a gateway `A2aTransport` (workload auth + target metadata, zero client-side JWS signing) while reusing `CardVerifier`, `TaskOutcome`, and tool projection. The exchange reports the digest of the final bytes authenticated by the wallet. A governed host supplies its separately authorized Connect signer.

2. **Authoritative Discovery & Card Verification (`verifier.py`, `client.py`)**
   - Fetches `/.well-known/did.jsonl` and `/.well-known/agent-card.json` (over HTTPS, or HTTP loopback in local quickstart) and verifies them through `CardVerifier` (`signet-core verify-wallet`).
   - Implements `get_extended_agent_card(...)` with a fresh `disc_<uuid>` JSON-RPC `id`, hashes the exact raw POST body (`request_sha256`), and delegates signature, DID history, `wallet_did`/`agent_did`/`request_sha256` binding, and lifetime verification to `signet-core verify-discovery`.
   - Enforces client-side description bounds (`<= 256` chars, no control chars), closed JSON Schemas (`additionalProperties: false`), and `<= 32` operations before projecting tools.

3. **Explicit `TaskOutcome` State Machine (`client.py`)**
   `SignetClient` returns a `TaskOutcome` with the wire state, task ID, context ID, grant, reason and any artifact. The application supplies a stable business request ID for retries. ADK derives it from the bound session, wallet and tool call. `SubscribeToTask` streams task events and `GetTask` returns the latest state, including an expired artifact marker or an `outcome_unknown` failure.

4. **Browser Connect Helpers (`connect.py`)**
   - `build_signed_connect_request(...)` for web apps initiating `/api/v1/connect/inspect` → `/confirm`.
   - `verify_connect_callback(...)` delegating DID history, card hash, and `signet-connect-proof+jwt` verification to `CardVerifier` (`verify-wallet`) and checking `app_origin`, `account_id_hash`, `aud == agent_did`, and single-use session `challenge`.

---

## 4. Runtime Validation Strategy

### 4.1 Landscape Context (A2A v1.x Readiness as of Dec 2026)
Surveyed from primary framework manifests and docs (`docs/research/interoperability-candidates.md`):
- **A2A v1.x-capable runtimes:** Microsoft Agent Framework (`.NET`/`Python`/`Go`), AG2 (`ag2[a2a]` `a2a-sdk>=1.1.0,<2`), AWS Strands (`a2a-sdk` v1.1 / `@a2a-js/sdk`), Google ADK (`a2a-sdk>=0.3.4,<2`), Mastra (`protocolVersion: '1.0'`), LangSmith Agent Server (`v1.0` JSON-RPC server).
- **Still pinned to A2A `v0.3.x` / partial / none:** CrewAI (`a2a-sdk~=0.3.10`), LlamaIndex (`workflow_as_a2a` on `0.3.26`; experimental v1.0 client), Pydantic AI / FastA2A (`v0.3.0`), Agno (`<1.0`), BeeAI (`<0.4.0`), OpenAI Agents SDK (no native A2A; function tools only).

### 4.2 Target 1: Plain-Python Caller & 5-Minute Terminal Quickstart
Before wrapping any LLM framework, prove `signet-client` with **one standalone plain-Python caller** and a 5-minute terminal quickstart:
- The walkthrough starts a local wallet with a disposable account and prepares a local agent identity. The developer confirms pairing, and the wallet exposes one read to that agent. The caller learns its operation ID and input schema from the signed catalog.
- Caller discovers the read operation via `GetExtendedAgentCard`, invokes it (`TASK_STATE_AUTH_REQUIRED`), the developer explicitly approves two reads (`step_up: false`), caller collects the result via `GetTask`, and a second invocation completes unattended under the standing grant.

### 4.3 Target 2: Google ADK Adapter (`adapters/google_adk`, Unmodified `google-adk`)
Once the plain-Python caller passes, run that **exact same `signet-client` caller** inside stock **`google-adk`**. As established in `docs/research/google-adk-signet-interop.md`, `RemoteA2aAgent` is **not** viable out of the box even after Phase 0 fixes (because `RemoteA2aAgent` skips `AgentCard` signatures and `GetExtendedAgentCard`, forwards chat history as `TextPart`s, wraps generic `DataPart` artifacts into `<a2a_datapart_json>` text tags, and resumes `TASK_STATE_AUTH_REQUIRED` via `SendMessage(taskId, TextPart)`).

Instead, wrap `signet-client` using stock `google-adk` extension points:

```text
Google ADK Host App (stores verified target_url, target_did in session state)
  └─► LlmAgent(tools=[SignetToolset(...)])
        ├─ BaseToolset.get_tools(readonly_context):
        │    calls signet-client discovery (backed by Rust CardVerifier) -> projects peer_<op_slug> tools
        ├─ LongRunningFunctionTool per discovered operation:
        │    stamps wallet_did + deterministic request_id + least-privilege jit_grant
        │    returns TaskCompleted payload OR {"status": "auth_required", "task_id": ...}
        └─ Host resumes paused LongRunningFunctionTool via FunctionResponse after GetTask/SubscribeToTask
```

**ADK Prototype Acceptance Cases (Standalone `LocalKeySigner`, Zero AGS):**
1. **Discovery & schema projection:** Paired ADK agent discovers `github.issue.read.v1` / `linear.issue.read.v3` via `GetExtendedAgentCard`, hides unlisted operations, and prevents tool shadowing.
2. **Immediate standing grant:** Approved read executes with exact integer args (`i64`) and returns allowlisted output.
3. **JIT `TASK_STATE_AUTH_REQUIRED` pause & resume:** Sensitive operation triggers `LongRunningFunctionTool` pause; owner approves on `:8091`; host polls `GetTask` (or watches `SubscribeToTask`) and resumes ADK seamlessly with `FunctionResponse` (zero duplicate invocation via stable `request_id`).
4. **Revocation & multi-wallet isolation:** Revoking Alice's grant stops the next ADK call cold while Carol's session state remains strictly isolated (`wallet_did` invisible to the LLM).

### 4.4 Target 3: Align Cognition Middleware (`adapters/cognition/signet_peer`)
- Refactor `adapters/cognition/signet_peer/__init__.py` to call `signet-client`'s `CardVerifier` and schema projection helpers instead of maintaining separate subprocess glue, while preserving `did:webvh` verification through `signet-core` and keeping Cognition core 100% Signet-free (`OutboundA2aTransport` remains generic).
- Verify all existing worker-isolation tests (`adapters/cognition/tests/test_worker_isolation.py`) pass with zero regressions.

### 4.5 Target 4: Native A2A v1.x Client Check (Follow-On)
Once Phase 0's ProtoJSON integer normalization and `SendStreamingMessage` `AUTH_REQUIRED` fix land on `main`:
- Test `SignetHttpxAuth` (`httpx.Auth(requires_request_body=True)`) directly inside **`a2a-sdk` `ClientFactory`**, **Microsoft Agent Framework (`AuthInterceptor`)**, and **AWS Strands (`ClientConfig(httpx_client=...)`)** to measure how close Signet is to zero-custom-adapter native A2A client consumption.

---

## 5. Impact on Developer Experience & Non-Goals

| Developer Role | Today (`main` `d1fb7c5`) | After This Proposal |
|---|---|---|
| **Wallet Operator / API Extender** | Low–Moderate (declarative manifests + `signet-import` + OAuth 2.1) | **Low–Moderate** (unchanged + listing inspection `GET`, clock-skew resilience, unambiguous `Bearer` contract) |
| **External Agent Builder (Python)** | Moderate–High (no shared SDK, per-call `sign-request` lock, `1.0` float & SSE traps) | **Low–Moderate** (`signet-client` with Rust `CardVerifier` + in-process signer, 5-minute quickstart, ADK & Cognition adapters) |
| **Enterprise / Governed Builder (AGS)** | Proven for KennelAMS + Cognition + AGS | **Unchanged + cleaner** (single `Bearer` scheme + shared `signet-client` verification) |

### Explicit Non-Goals (Deferred)
- **No reopening `ADR-0012`:** Keep wallet-signed `GetExtendedAgentCard` + live-grant enforcement design intact.
- **No Python reimplementation of `did:webvh` / JCS verification** for Gate 2–3 (keep `signet-core` as the single authoritative verifier; PyO3 packaging is an optional later packaging step).
- **No modifications or forks** to `google-adk`, `a2a-sdk`, or Cognition core.
- **No production Owner Web UI** inside `signet-core` (wallet stays headless `:8091` JSON + SSE).
- **No promotion of `signet-mcp-bridge`** (`ADR-0011` remains in effect).
- **No TypeScript `@signet/client`** until the Python `signet-client` API stabilizes across plain Python, Google ADK, and Cognition.

---

## 6. Phased Delivery Plan & Acceptance Gates

| Gate | Scope | Verification Criteria |
|---|---|---|
| **Gate 1 — Signet Wire & Discovery Cleanups (`main`)** | ProtoJSON whole-number float normalization; `SendStreamingMessage` close on `AUTH_REQUIRED` (keeping `SubscribeToTask` open); `discovery::verify_card` `issued <= now + 30` skew + `safe_description` checks; canonical `Bearer` `securityScheme` + doc updates (`delegated-use.md`, `docs/contracts/a2a-v1.md`); `GET .../operation-listings` + OTel; prune v2 scripts. | `cargo test --locked --all-features` passes new tests for `1.0` floats, `1.5` rejection, `SendStreamingMessage` closing on `AUTH_REQUIRED`, `SubscribeToTask` staying open until terminal state, `issued <= now + 30` discovery skew, and client-side description rejection. |
| **Gate 2 — `signet-client` SDK + Plain-Python 5-Minute Quickstart** | Implement `verifier.py` (wrapping `signet-core verify-wallet` / `verify-discovery`), `signer.py` (`LocalKeySigner` + `SignetCliSigner` + `HttpProofSigner`), `transport.py` (`A2aTransport` + `DirectA2aTransport`), `connect.py`, `client.py`, `auth.py`, plus a runnable 5-minute terminal quickstart with zero caller-configured operation schemas. | Fresh terminal walkthrough completes wallet start → pair → discover unconfigured read op → approve once → `GetTask` result → second unattended invocation under ~5 minutes; automated tests cover `409`, `outcome_unknown`, and expired `TargetEnforced` redaction. |
| **Gate 3 — Google ADK + Cognition Validation** | Wrap the Gate 2 caller in `adapters/google_adk` (`SignetToolset` + `LongRunningFunctionTool`) using `LocalKeySigner` (no AGS); align `adapters/cognition/signet_peer` onto `signet-client`. | ADK end-to-end test passes discovery, `AUTH_REQUIRED` pause/resume, revocation, and two-wallet isolation; `adapters/cognition/tests/test_worker_isolation.py` passes cleanly. |
| **Gate 4 — Native A2A v1.x Client Probe** | Exercise `a2a-sdk` `ClientFactory` + `SignetHttpxAuth` (and Microsoft Agent Framework / Strands) against Gate 1 Signet. | Document exact compatibility matrix in `docs/research/interoperability-candidates.md` (what works out of the box vs. where framework tool wrappers remain necessary). |
