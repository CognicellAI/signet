# Signet Client SDK & Cross-Runtime Interoperability Proposal

> **Status:** Proposed · 6 December 2026  
> **Target Base:** `main` (`d1fb7c5`)  
> **Related:** [v3 A2A Proposal](../v3-a2a-wallet-agent-proposal.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [Delegated-Use Contract](../../delegated-use.md) · [Authenticated Operation Discovery](authenticated-a2a-operation-discovery.md) · [Google ADK Interop Research](../research/google-adk-signet-interop.md) · [Interoperability Candidates](../research/interoperability-candidates.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0011](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md) · [ADR-0012](../decisions/0012-authenticated-operation-discovery.md)

---

## 1. Executive Summary & Interoperability Diagnosis

On `main` (`d1fb7c5`), Signet has solved much of the **wallet and provider-side** integration bottleneck:
- **Declarative capability manifests** (`src/providers/declarative/`, `examples/connectors/*.json`) + `signet-import` (`OpenAPI 3.x` and remote `MCP`) remove the need to compile Rust for every new API (`ADR-0009`).
- **OAuth 2.1 + PKCE** (`src/oauth.rs`) and **outbound MCP Streamable HTTP** (`src/providers/declarative/mcp.rs`) expand provider coverage (`ADR-0011`).
- **Authenticated operation discovery** (`GetExtendedAgentCard` + `urn:signet:operation-discovery:v1`, `ADR-0012`) eliminates hardcoded caller-side operation catalogs.

However, **caller-side interoperability**—for developers integrating external agent runtimes with Signet—remains unnecessarily high-friction:

1. **No standalone `signet-client` SDK:** Both `examples/finbrief/protocol.py` and `adapters/cognition/signet_peer/__init__.py` duplicate RPC/signing plumbing and shell out to `signet-core` subprocesses (`sign-request`, `verify-wallet`, `inspect-discovery-peer`, `verify-discovery`).
2. **Signet wire assumptions trip standard A2A v1.x clients:** Primary-source inspection of `google/adk-python` (`2.16.0`) and `a2a-sdk` (`1.4.0`) uncovered two general wire incompatibilities in Signet (`Part.data` ProtoJSON float coercion and `SendStreamingMessage` hanging open on `TASK_STATE_AUTH_REQUIRED`), plus a dual `Bearer` / `SignetProof` header ambiguity.
3. **Framework A2A wrappers vary widely in v1.x readiness and HTTP hooks:** Several popular frameworks still pin A2A `v0.3.x`, and even v1.x frameworks like Google ADK's `RemoteA2aAgent` hardcode conversational `TextPart` assumptions that conflict with Signet's deterministic security boundary.

This proposal defines:
1. **Clean, dev-phase Signet wire fixes** (no backwards-compatibility burden required) to make Signet cleanly consumable by A2A v1.x SDKs and gateways.
2. **A lightweight Python `signet-client` SDK** (supporting in-process `did:webvh` signing with **no 3rd-party signer required**, plus optional `signet-core` CLI and AGS signers).
3. **A two-runtime validation plan** against **Cognition** (LangChain middleware refactor) and **Google ADK** (unmodified `google-adk` via `BaseToolset` + `LongRunningFunctionTool`), followed by a native A2A v1.x client check.

---

## 2. Pre-SDK Wire & Spec Cleanups (Dev-Phase Simplifications)

Because Signet is still in active development, we should fix protocol ambiguities directly on `main` before publishing `signet-client`.

### 2.1 Accept ProtoJSON Whole-Number Floats (`1.0` → `1`)
- **Problem:** A2A v1.0's normative schema is `a2a.proto` + ProtoJSON, where `Part.data` is `google.protobuf.Struct` / `Value`. Protobuf `Struct` has **no integer type**—only `number_value` (`double`). Consequently, official Protobuf-backed A2A v1.x SDKs (such as `a2a-sdk` in Python) convert JSON integers into floats (`1` → `1.0`). Signet's `JitGrantRequest` (`requested_limit`, `requested_ttl_secs`, `requested_budget_max`), built-in adapters (`stripe.refund.create.v1` `amount_cents`, `github.issue.comment.v1` `issue`), and declarative integer schemas deserialize strictly into `i64`/`u64`, rejecting `1.0` with `-32602`.
- **Change:**
  - Add a shared strict integer deserializer / normalizer for `SendMessagePayload`, `JitGrantRequest`, and `CapabilityAdapter` integer fields (`src/policy.rs`, `src/providers/declarative/schema.rs`, `src/providers/{stripe,github}.rs`) that accepts either JSON integers (`i64`) **or** finite whole-number floats (`f.is_finite() && f.fract() == 0.0` within integer bounds), normalizing them to exact integer values before `canonical_request_digest` computation and policy evaluation.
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

### 2.4 Legacy v2 Script Hygiene
- Move or remove stale v2 `/mcp` + `Signet-Intent` / `/attempts` scripts (`scripts/accept-s3.py`, `scripts/accept-stripe.py`, `scripts/accept-ags.py`, `scripts/mcp-signing-proxy.py`, `scripts/connect-agent.py`) so `scripts/` contains only v3 A2A 1.0 tooling (`scripts/verify-wire.py`, `scripts/accept-kennel.py`, and new SDK acceptance scripts).

---

## 3. `signet-client` Python SDK Design

### 3.1 Goals & Footprint
- **Eliminate runtime `signet-core` subprocess shell-outs** (`sign-request`, `verify-wallet`, `inspect-discovery-peer`, `verify-discovery`) on the hot path.
- **Keep dependencies minimal:** `httpx` (async HTTP + SSE), `cryptography` (Ed25519 / P-256 verification and signing—already pulled by `google-adk` and most modern Python stacks), and `jsonschema` (Draft 2020-12 validation).
- **Avoid `a2a-sdk` `protobuf.Struct` serialization bugs** by serializing strict A2A 1.0 JSON-RPC payloads directly with `json.dumps(..., separators=(",", ":"), ensure_ascii=False).encode("utf-8")` while still conforming 100% to A2A v1.0 wire schemas.

### 3.2 Core Modules

```text
signet_client/
├── __init__.py
├── did.py          # did:webvh did.jsonl fetcher/mirror, SSRF-safe HTTP rules, Multikey parsing, monotonic log validation
├── cards.py        # JCS canonicalization, AgentCard & GetExtendedAgentCard signature/digest/expiry verification
├── signer.py       # SignetProofSigner protocol + LocalKeySigner (in-process), SignetCliSigner, AgsProofSigner
├── connect.py      # Browser ConnectPayload signer + signet-connect-proof+jwt callback verifier
├── client.py       # SignetA2aClient (SendMessage, GetTask, CancelTask, SubscribeToTask, GetExtendedAgentCard)
└── auth.py         # SignetHttpxAuth(httpx.Auth) with requires_request_body=True for framework A2A hooks
```

#### Key Abstractions

1. **Pluggable `SignetProofSigner` (No 3rd-Party Signer Required)**
   ```python
   class SignetProofSigner(Protocol):
       @property
       def agent_did(self) -> str: ...
       async def sign_request(self, wallet_did: str, raw_body: bytes, *, purpose: str = "request-integrity") -> str: ...
   ```
   - **`LocalKeySigner` (Default for standalone Python / ADK agents):** Loads an Ed25519 (`EdDSA`) or P-256 (`ES256`) keypair + `kid` (`<agent_did>#<fragment>`), computes `content_sha256` over `raw_body`, generates a 128-bit `jti`, and mints `request-proof+jwt` in-process (<1 ms, lock-free, async-safe, zero AGS dependency). An agent can initialize its `did:webvh` log once via `signet-core init` or a Python `did:webvh` helper and serve/mirror `did.jsonl`.
   - **`SignetCliSigner`:** Optional sidecar wrapper around `signet-core sign-request` for local test parity.
   - **`AgsProofSigner`:** Optional HTTP client calling AGS `/v1/operator/agents/{id}/identity-proofs` when central organizational key custody, OAuth workload binding, and `block_outbound_a2a` kill switches are required.

2. **Discovery & Card Verification (`did.py`, `cards.py`)**
   - Resolves `did.jsonl` (or reads from a configured local mirror in dev/air-gapped tests), validates the `did:webvh` entry chain + `SCID` + active `authentication`/`assertionMethod` keys (`Ed25519` `z6Mk...` and `P-256` `zDn...`).
   - Verifies `/.well-known/agent-card.json` `signatures[0]` over JCS-canonicalized JSON (`sort_keys=True`), checks `supportedInterfaces[0].url` is present in DID `service` endpoints, and validates `urn:signet:protocol:v1`.
   - Implements `get_extended_agent_card(...)` with a fresh `disc_<uuid>` ID, verifying `signatures[0]`, `wallet_did`, `agent_did`, `request_sha256 == sha256(exact_raw_post_bytes)`, and `issued_at` / `expires_at` (`<= 60s`), while bounding description lengths (`<= 256` plain-text chars) and validating closed schemas (`additionalProperties: false`).

3. **Explicit `TaskOutcome` State Machine (`client.py`)**
   Instead of blocking blindly or hiding approvals inside exceptions, `SignetA2aClient.send_message(...)` returns a discriminated outcome:
   - `TaskCompleted(task_id, grant_id, artifact, artifact_expires_at)`
   - `TaskAuthRequired(task_id, context_id, grant_id, message)`
   - `TaskRejected(task_id, code, reason)`
   - `TaskFailed(task_id, reason, outcome_unknown: bool)`
   Plus deterministic `uuid5` `request_id` derivation, `409 Conflict` detection, `SubscribeToTask` SSE streaming, `GetTask` polling, and expired `TargetEnforced` artifact (`artifact.expired == True`) handling.

4. **Browser Connect Helpers (`connect.py`)**
   - `build_signed_connect_request(...)` for web apps initiating `/api/v1/connect/inspect` → `/confirm`.
   - `verify_connect_callback(...)` validating `signet-connect-proof+jwt`, `card_sha256`, `wallet_scid`, `app_origin`, `account_id_hash`, and single-use session `challenge`.

---

## 4. Runtime Validation Strategy

### 4.1 Landscape Context (A2A v1.x Readiness as of Dec 2026)
Surveyed from primary framework manifests and docs (`docs/research/interoperability-candidates.md`):
- **A2A v1.x-capable runtimes:** Microsoft Agent Framework (`.NET`/`Python`/`Go`), AG2 (`ag2[a2a]` `a2a-sdk>=1.1.0,<2`), AWS Strands (`a2a-sdk` v1.1 / `@a2a-js/sdk`), Google ADK (`a2a-sdk>=0.3.4,<2`), Mastra (`protocolVersion: '1.0'`), LangSmith Agent Server (`v1.0` JSON-RPC server).
- **Still pinned to A2A `v0.3.x` / partial / none:** CrewAI (`a2a-sdk~=0.3.10`), LlamaIndex (`workflow_as_a2a` on `0.3.26`; experimental v1.0 client), Pydantic AI / FastA2A (`v0.3.0`), Agno (`<1.0`), BeeAI (`<0.4.0`), OpenAI Agents SDK (no native A2A; function tools only).

### 4.2 Target 1: Refactor Cognition Middleware (`adapters/cognition/signet_peer`)
- Replace subprocess calls to `signet-core inspect-discovery-peer` and `verify-discovery` in `adapters/cognition/signet_peer/__init__.py` with `signet-client` (`did.py` + `cards.py`).
- Keep Cognition core 100% Signet-free (`OutboundA2aTransport` remains generic) and verify all existing worker-isolation tests (`adapters/cognition/tests/test_worker_isolation.py`) pass with zero regressions.

### 4.3 Target 2: Google ADK Adapter (`adapters/google_adk`, Unmodified `google-adk`)
As established in `docs/research/google-adk-signet-interop.md`, `RemoteA2aAgent` is **not** viable out of the box even after Phase 0 fixes (because `RemoteA2aAgent` skips `AgentCard` signatures and `GetExtendedAgentCard`, forwards chat history as `TextPart`s, wraps generic `DataPart` artifacts into `<a2a_datapart_json>` text tags, and resumes `TASK_STATE_AUTH_REQUIRED` via `SendMessage(taskId, TextPart)`).

Instead, build a clean, zero-fork ADK adapter using stock `google-adk` extension points:

```text
Google ADK Host App (stores verified target_url, target_did in session state)
  └─► LlmAgent(tools=[SignetA2aToolset(...)])
        ├─ BaseToolset.get_tools(readonly_context):
        │    calls signet-client discovery -> projects peer_<op_slug> tools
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

### 4.4 Target 3: Native A2A v1.x Client Check (Follow-On)
Once Phase 0's ProtoJSON integer normalization and `SendStreamingMessage` `AUTH_REQUIRED` fix land on `main`:
- Test `SignetHttpxAuth` (`httpx.Auth(requires_request_body=True)`) directly inside **`a2a-sdk` `ClientFactory`**, **Microsoft Agent Framework (`AuthInterceptor`)**, and **AWS Strands (`ClientConfig(httpx_client=...)`)** to measure how close Signet is to zero-custom-adapter native A2A client consumption.

---

## 5. Impact on Developer Experience & Non-Goals

| Developer Role | Today (`main` `d1fb7c5`) | After This Proposal |
|---|---|---|
| **Wallet Operator / API Extender** | Low–Moderate (declarative manifests + `signet-import` + OAuth 2.1) | **Low–Moderate** (unchanged + cleaner v3 scripts + unambiguous `Bearer` wire contract) |
| **External Agent Builder (Python)** | Moderate–High (must shell out to `signet-core` or use AGS; `1.0` float & SSE traps) | **Low–Moderate** (`pip install signet-client`, in-process Ed25519 signer, plug-and-play ADK/Cognition adapters) |
| **Enterprise / Governed Builder (AGS)** | Proven for KennelAMS + Cognition + AGS | **Unchanged + cleaner** (single `Bearer` scheme + shared `signet-client` verification) |

### Explicit Non-Goals (Deferred)
- **No modifications or forks** to `google-adk`, `a2a-sdk`, or Cognition core.
- **No production Owner Web UI** inside `signet-core` (wallet stays headless `:8091` JSON + SSE).
- **No promotion of `signet-mcp-bridge`** (`ADR-0011` remains in effect).
- **No TypeScript `@signet/client`** until the Python `signet-client` API stabilizes across Cognition and Google ADK.

---

## 6. Phased Delivery Plan & Acceptance Gates

| Gate | Scope | Verification Criteria |
|---|---|---|
| **Gate 1 — Signet Wire Cleanups (`main`)** | ProtoJSON whole-number float normalization; `SendStreamingMessage` close on `AUTH_REQUIRED`; canonical `Bearer` `securityScheme` + doc/contract updates (`delegated-use.md`, `docs/contracts/a2a-v1.md`); archive/prune v2 scripts. | `cargo test --locked --all-features` passes new tests for `1.0` floats, fractional float rejection (`1.5`), `SendStreamingMessage` closing on `AUTH_REQUIRED`, and `SubscribeToTask` staying open until terminal state. |
| **Gate 2 — `signet-client` Python SDK** | Implement `did.py`, `cards.py`, `signer.py` (`LocalKeySigner` + `SignetCliSigner` + `AgsProofSigner`), `connect.py`, `client.py`, `auth.py`. | Standalone Python suite against a live local `signet-core` binary verifying Connect, `GetExtendedAgentCard`, `SendMessage`, `GetTask`, `SubscribeToTask`, `409` conflict, `outcome_unknown`, expired `TargetEnforced` redaction, and cross-verification with `scripts/verify-wire.py`. |
| **Gate 3 — Cognition + Google ADK Validation** | Migrate `adapters/cognition/signet_peer` onto `signet-client`; build `adapters/google_adk` (`SignetA2aToolset` + `LongRunningFunctionTool`) with a runnable example using `LocalKeySigner` (no AGS). | `adapters/cognition/tests/test_worker_isolation.py` passes without `signet-core` discovery subprocesses; ADK end-to-end test passes discovery, `AUTH_REQUIRED` pause/resume, revocation, and two-wallet isolation. |
| **Gate 4 — Native A2A v1.x Client Probe** | Exercise `a2a-sdk` `ClientFactory` + `SignetHttpxAuth` (and Microsoft Agent Framework / Strands) against Gate 1 Signet. | Document exact compatibility matrix in `docs/research/interoperability-candidates.md` (what works out of the box vs. where framework tool wrappers remain necessary). |
