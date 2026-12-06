# Google ADK & Signet Wallet interoperability research

Research snapshot for 2026-12-06. Primary-source evaluation of whether **Google ADK (`google-adk`)** can communicate with **Signet Wallet (`signet-core`)** over A2A 1.0, and whether a third-party signer like **Affinidi / Agent Governance System (AGS)** is required.

> **Repository revision note:** The active working tree is checked out at `13c82b6` (`feat/governed-outbound-a2a`). All Signet primary sources below were inspected on **`main` (`d1fb7c5`)** via `git show main:<path>`. Where `main` (`d1fb7c5`) differs materially from `13c82b6`—most notably `GetExtendedAgentCard` (`src/discovery.rs`), `InspectDiscoveryPeer` / `VerifyDiscovery` (`src/main.rs`), and the Cognition discovery middleware (`adapters/cognition/signet_peer/__init__.py`), which exist on `main` and are absent on `13c82b6`—those differences are explicitly noted.

---

## 1. Executive verdict

### Question 1: Can we use Google ADK to communicate with Signet Wallet?

**Yes—with an important architectural split:**

1. **Direct `RemoteA2aAgent` (plug-and-play sub-agent): *Poor fit / requires heavy overrides; broken out-of-the-box against Signet.***
   Although `google-adk` (`2.16.0` / `main`) with `a2a-sdk >= 1.0` (`1.1.1` in ADK constraints, `1.4.0` latest) speaks A2A 1.0 (`A2A-Version: 1.0`, PascalCase JSON-RPC `SendMessage` / `SendStreamingMessage` / `GetTask` / `GetExtendedAgentCard`, `ROLE_USER`, `TASK_STATE_AUTH_REQUIRED`), and although `RemoteA2aAgent` *does* allow injecting a custom `httpx.AsyncClient` whose `httpx.Auth(requires_request_body=True)` or `event_hooks["request"]` can sign the final serialized JSON-RPC bytes, **six concrete protocol/runtime mismatches** break out-of-the-box `RemoteA2aAgent` usage against Signet:
   - **No `did:webvh` / Agent Card signature verification & no `GetExtendedAgentCard`:** `RemoteA2aAgent` fetches only `/.well-known/agent-card.json` without verifying Signet's `signatures[0]` JWS and never invokes `GetExtendedAgentCard` (`urn:signet:operation-discovery:v1`).
   - **Protobuf `Struct` float coercion breaks Signet integer bounds:** Under `a2a-sdk` 1.x (`google/adk/a2a/_compat.py:424-431`), `Part.data` is a `google.protobuf.Struct`, where all JSON numbers round-trip as `float` (`1` → `1.0`). Signet's Rust `SendMessagePayload` / `JitGrantRequest` / provider schemas deserialize bounds like `requested_limit`, `requested_ttl_secs`, and `amount_cents` into `i64`, rejecting floats.
   - **Default `streaming=True` hits Signet's 40s HTTP guard timeout:** `a2a-sdk` 1.x `ClientConfig.streaming` defaults to `True`, and Signet's card advertises `streaming: true`. On `SendStreamingMessage`, Signet keeps the SSE stream open while awaiting owner approval (`TASK_STATE_AUTH_REQUIRED`) until `public_guard`'s `REQUEST_TIMEOUT` (**40s**, `main:src/a2a.rs:43,207`) terminates the request with `504 Gateway Timeout`.
   - **`TASK_STATE_AUTH_REQUIRED` resume mismatch:** `RemoteA2aAgent` pauses on `TASK_STATE_AUTH_REQUIRED` via a synthetic `mock_function_call_for_required_user_auth`, then resumes by calling `SendMessage` with `taskId` and a `TextPart` (`_remote_a2a_agent.py:1390-1405`). Signet rejects `TextPart`-only `SendMessage` calls (`-32602`), ignores `taskId`, and requires polling `GetTask({"id": task_id})` (or replaying the identical `(iss, request_id)` `DataPart`).
   - **No typed tool projection or `SendMessagePayload` assembly:** By default `RemoteA2aAgent` forwards conversation history as `TextPart`s rather than Signet's strict `SendMessagePayload` (`#[serde(deny_unknown_fields)]`) `DataPart`.
   - **Non-ADK artifact / task-mode assumptions:** Generic `DataPart` artifacts are wrapped as `<a2a_datapart_json>` inline text blobs (`part_converter.py:182-191`), and `mode="task"` requires ADK's `finish_task` `FunctionResponse`.

2. **ADK `BaseToolset` / `FunctionTool` / `LongRunningFunctionTool` (+ optional `BasePlugin`): *Clean, first-class fit (recommended).***
   Wrapping a thin Signet A2A 1.0 `httpx` JSON-RPC client inside an ADK `BaseToolset` + `LongRunningFunctionTool` (or `FunctionTool` + `BasePlugin` per `main:docs/proposals/authenticated-a2a-operation-discovery.md:117`) solves every mismatch:
   - Preserves exact JSON integers (`json.dumps(..., separators=(",", ":"))`), binds `content_sha256` over exact raw wire bytes right before `httpx` dispatch, verifies `did:webvh` + signed public/extended cards, disables streaming (`SendMessage` + `GetTask` polling), projects discovered `urn:signet:operation-discovery:v1` schemas into typed ADK tools, and maps `TASK_STATE_AUTH_REQUIRED` cleanly onto ADK's `LongRunningFunctionTool` pause/resume lifecycle.

### Question 2: Do we need a 3rd-party signer like AGS?

**No.** AGS is an optional governance/custody deployment choice, not a protocol requirement. Signet authenticates callers via standard `did:webvh` + compact JWS (`request-proof+jwt` or `ags-request-proof+jwt`, `EdDSA` or `ES256`) and has **zero Signet-specific coupling to AGS** (`main:src/identity.rs`, `main:docs/v3-a2a-wallet-agent-proposal.md`). As proven by FinBrief's `--mock-agent` mode (`main:examples/finbrief/run.py`, `protocol.py`), Signet works end-to-end without AGS.

For a Python/ADK runtime, there are **three concrete signing options**:
1. **Pure-Python native `did:webvh` + Ed25519/P-256 JWS signer (recommended for standalone Python/ADK agents):** Uses `cryptography` (already a required dependency of `google-adk`) to mint `request-proof+jwt` in-process (<1 ms, zero subprocess locks, async-safe), paired with a published `did.jsonl`.
2. **`signet-core` CLI sidecar (`init` / `sign-request` / `verify-wallet` / `verify-discovery`):** Zero custom crypto code in Python, exact parity with Signet's `didwebvh-rs` validator, but requires an exclusive directory file lock (`transfer::lock`) and subprocess spawn per HTTP call.
3. **3rd-party HTTP signer / gateway (AGS):** Needed only when the deployment requires central organizational custody of agent `did:webvh` private keys, enterprise OAuth-to-DID policy enforcement, and outbound kill switches (`block_outbound_a2a`).

---

## 2. Signet Wallet wire, identity, and discovery contract (`main` `d1fb7c5`)

### 2.1 Public endpoints & strict A2A 1.0 JSON-RPC surface

From `main:docs/contracts/a2a-v1.md` (§1) and `main:src/a2a.rs`:

| Surface / Header | Requirement on `main` (`d1fb7c5`) | Primary Source |
| --- | --- | --- |
| `GET /.well-known/did.json` | `application/did+json`, active `did:webvh` DID Document | `main:src/a2a.rs:227-243,912` |
| `GET /.well-known/did.jsonl` | `application/jsonl`, complete `did:webvh` log (also mounted at path-scoped publication URL in `main.rs:326-343`) | `main:src/a2a.rs:218-225,913`, `main:src/main.rs:326-343` |
| `GET /.well-known/agent-card.json` | `application/json`, DID-signed A2A 1.0 Agent Card (`max-age=60`) | `main:src/a2a.rs:245-262,914` |
| `POST /a2a` `Content-Type` | `application/json` or `application/a2a+json` (else `-32005`) | `main:src/a2a.rs:264-276,388-400` |
| `POST /a2a` `A2A-Version` | Absent/empty, `"1.0"`, or `"1.0.0"` (any other value returns `-32009`) | `main:src/a2a.rs:278-284,402-414` |
| `POST /a2a` limits | **64 KiB** body cap (`DefaultBodyLimit::max(64 * 1024)`), **40s** `REQUEST_TIMEOUT` in `public_guard`, 64 concurrent requests, 120 req/10s/IP | `main:src/a2a.rs:41-43,207,918-919` |
| Supported JSON-RPC 2.0 methods | `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`, and `GetExtendedAgentCard` | `main:src/a2a.rs:487-495,513-762` |

> **Branch note (`main` `d1fb7c5` vs `13c82b6`):** `GetExtendedAgentCard` (`src/a2a.rs:514-577`, `src/discovery.rs`), `InspectDiscoveryPeer` / `VerifyDiscovery` (`src/main.rs:153-168,183-230`), and `adapters/cognition/signet_peer/__init__.py` exist on `main` (`d1fb7c5`) and are not present in `13c82b6`.

### 2.2 Message parts, payload schema, and task states

- **`SendMessage` / `SendStreamingMessage` input (`main:src/a2a.rs:578-615`, `main:src/runtime.rs:118-133,1546-1558`):**
  - `params.message.parts` MUST be an array containing at least one object with a `"data"` field (`parts.iter().find_map(|p| p.get("data").cloned())`). Text-only requests fail with JSON-RPC `-32602` (`"SendMessage requires a structured JSON DataPart"`).
  - `params.message.taskId` is **not read** by `SendMessage`. Business idempotency uses `(iss, request_id)` where `request_id` comes from `data.request_id` or falls back to `params.message.messageId` (`src/runtime.rs:1555-1558`). Reusing `(iss, request_id)` with the exact canonical JSON digest returns the existing `Task`; mutating the payload returns `409 Conflict` (`-32010`, `src/a2a.rs:876-883`).
  - `SendMessagePayload` has `#[serde(deny_unknown_fields)]`: `{ wallet_did, request_id?, action ("request_grant" | "invoke"), op?, grant_id?, args?, jit_grant? }`. Inside `jit_grant` (`main:src/policy.rs:202-214`), `requested_limit`, `requested_budget_max`, and `requested_ttl_secs` are typed as Rust **`i64`** (as are integer provider args such as Stripe `amount_cents`).
- **`TaskRecord::to_a2a_task` output (`main:src/policy.rs:25-31,269-313`):**
  - `status.state` uses A2A 1.0 proto enum strings: `TASK_STATE_SUBMITTED`, `TASK_STATE_AUTH_REQUIRED`, `TASK_STATE_WORKING`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`.
  - `status.message` (on error or `TASK_STATE_AUTH_REQUIRED`) uses `role: "ROLE_AGENT"` and `parts: [{"text": ...}]`.
  - `artifacts[0].parts[0]` uses flat A2A 1.0 shape `{"mediaType": "application/json", "data": <object>}` (redacted to `{"expired": true, ...}` when a `TargetEnforced` artifact passes `artifact_expires_at`).
- **`SubscribeToTask` / `SendStreamingMessage` SSE behavior (`main:src/a2a.rs:739-761,777-873`):**
  - Emits `StreamResponse.task` first, then `artifactUpdate` / `statusUpdate` until terminal state; subscribing to an already terminal task returns `-32004` (`UnsupportedOperationError`).
  - Because `public_guard` wraps every `/a2a` call in `tokio::time::timeout(REQUEST_TIMEOUT, ...)` (`40s`, `src/a2a.rs:43,207`), an open SSE stream waiting for asynchronous human approval will time out with HTTP `504` after 40 seconds.

### 2.3 Authentication header & JWS proof profile

- **Header scheme (`Authorization: SignetProof <jws>` vs `Bearer <jws>`):**
  - `main:docs/contracts/a2a-v1.md` (§2–§3) documents `Authorization: SignetProof <compact_jws>`.
  - In code, **both `main` (`src/runtime.rs:704-731,1177-1188`) and `13c82b6` (`src/runtime.rs:363-378,546-558`)** advertise *both* `bearer` (`scheme: "Bearer"`) and `signetProof` (`scheme: "SignetProof"`) in `AgentCard.securitySchemes` / `securityRequirements`, and `verify_a2a_inner` accepts both `Bearer ` and `SignetProof ` prefixes. (`main:docs/research/interoperability-candidates.md:5` explicitly notes this; new standalone clients should prefer `SignetProof` per the normative contract while recognizing gateways like AGS send `Bearer`.)
- **JWS Header (`main:src/identity.rs:86-92,420-444`):**
  - Strict `#[serde(deny_unknown_fields)]`: `{ "alg": "EdDSA" | "ES256", "typ": "request-proof+jwt" | "ags-request-proof+jwt", "kid": "<iss>#<fragment>" }`.
  - `kid` must resolve to an active `Multikey` under `authentication` or `assertionMethod` in the caller's validated `did:webvh` `did.jsonl` history (`src/identity.rs:277-301,420-444`).
- **JWS Claims (`main:src/identity.rs:104-165`):**
  - Strict `#[serde(deny_unknown_fields)]`:
    - `iss`: Caller `did:webvh` (must be connected and not deactivated in Signet's `agents` table).
    - `aud`: Exact active `wallet_did`.
    - `purpose`: `"request-integrity"` on `/a2a` (`src/runtime.rs:1199`); Owner Connect (`verify_connect`, `src/runtime.rs:751-756`) accepts `"request-integrity"` or `"peer-onboarding"`.
    - `content_sha256`: Lowercase 64-hex SHA-256 of the **exact raw HTTP request body bytes** (`raw_body`).
    - `jti`: 16–128 ASCII alphanumeric/`-`/`_` characters, unique per transmission (persisted in `nonces` table for `exp + 30s`).
    - `iat`, `exp`: `1 <= exp - iat <= 120`, `iat <= now + 30`, `exp > now - 30`.
- **Agent Card & Extended Card signatures (`main:src/identity.rs:66-84,458-491`, `main:src/discovery.rs:45-94`):**
  - `signatures[0]`: `{"protected": "<b64url {alg, typ: \"JOSE\", kid}>", "signature": "<b64url sig over protected_b64 + '.' + b64url(sorted-key compact JSON of card without signatures)>"}`.
  - `GetExtendedAgentCard` (`src/a2a.rs:514-577`, `src/runtime.rs:636-670`) binds `urn:signet:operation-discovery:v1` to `wallet_did`, `agent_did`, `request_sha256` (of the exact `GetExtendedAgentCard` POST body), `issued_at`, and `expires_at` (`<= 60s`).

---

## 3. How FinBrief works with vs. without AGS (and what native Python needs)

| Dimension | FinBrief `--mock-agent` (No AGS) | FinBrief `--live-config` (With AGS + KennelAMS) | Pure-Python Native Signer (No AGS, No CLI Subprocess) |
| --- | --- | --- | --- |
| **Primary sources** | `main:examples/finbrief/run.py:100-105`, `protocol.py:93-144` | `main:examples/finbrief/run.py:95-99`, `protocol.py:87-93,127-132`, `governed.py`, `tests/ags_connect.py` | `main:src/identity.rs:66-165,404-491,533-680` |
| **Identity custody** | `signet-core init` creates a `did:webvh` `LocalIdentity` in `wallet.age` + `did.jsonl`. | AGS holds the agent's `did:webvh` keys; FinBrief holds OAuth `client_credentials` secrets (`bearer(ags)` and `bearer(kennel)`). | App/agent holds an Ed25519 (or P-256) private key + serves/provides its `did:webvh` `did.jsonl`. |
| **Connect proof (`peer-onboarding` / `request-integrity`)** | Spawns `signet-core sign-request` over `payload_json` bytes (`typ: "request-proof+jwt"`). | Calls `POST <ags.url>` (`.../identity-proofs`) with `purpose: "peer-onboarding"`, `recipient`, `content_sha256`, `nonce` (`typ: "ags-request-proof+jwt"`). | Signs compact JWS in-process with `cryptography` (`typ: "request-proof+jwt"`, `purpose: "request-integrity"` or `"peer-onboarding"`). |
| **Runtime `/a2a` call path** | Direct `POST <wallet>/a2a` with `Authorization: SignetProof <jws>`. Uses `MOCK_SIGNER_LOCK` around `signet-core sign-request` because `src/main.rs:380` acquires an exclusive `transfer::lock` on `--dir`. | FinBrief calls KennelAMS (`governed.py`) with OAuth `Bearer` + `A2A-Extensions: .../outbound-peer/v1`; Agentgateway + outbound `ags-enforcement` hashes the JSON-RPC body, fetches a `request-integrity` proof from `ags-management`, and sends `Authorization: Bearer <ags-request-proof+jwt>` to Signet. | Direct `POST <wallet>/a2a` from ADK via `httpx` hook, signing `request-proof+jwt` in-memory (<1 ms, lock-free, async-safe). |
| **Discovery & card verification** | Pipes `agent-card.json` + `did.jsonl` to `signet-core verify-wallet` (`protocol.py:101-111`). | FinBrief verifies wallet card/callback with `signet-core verify-wallet`; Cognition's `WalletActions` (`adapters/cognition/signet_peer/__init__.py:18-38,111-134`) shells out to `signet-core inspect-discovery-peer` and `verify-discovery`. | Either verify `signatures[0]` + `canonical_json_bytes` (`json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`) + `did.jsonl` in Python, or call `signet-core` only for one-time `did:webvh` genesis/verification. |

**What a Python runtime needs to drop AGS and `signet-core` subprocesses completely:**
1. **Per-request JWS signing (trivial in Python):** `cryptography` (`>=42`) is already a mandatory dependency of `google-adk` (`google/adk-python/pyproject.toml`). An Ed25519 private key signs `b64url(header) + "." + b64url(claims)` in ~10 lines of Python with zero new dependencies.
2. **`did:webvh` log management & verification (non-trivial if replacing `signet-core` completely):** Signet requires the caller's `did:webvh` `did.jsonl` to be valid (`didwebvh-rs = "=0.7.0"` `DataIntegrityProof`, `SCID` binding, `Multikey` `z6Mk...`/`zDn...` encoding) and reachable over HTTPS (or mirrored locally via `--history-dir` in dev). A pragmatic split is to generate/rotate the agent's `did:webvh` log once (via `signet-core init` or a Python `did:webvh` library) and load the raw Ed25519 key in Python for zero-subprocess hot-path signing.

---

## 4. Google ADK primary-source analysis (`google-adk` `2.16.0` / `a2a-sdk` `1.4.0`)

### 4.1 `RemoteA2aAgent` & `a2a-sdk` protocol mechanics

Inspected from `google/adk-python` (`pyproject.toml`, `constraints-3.11.txt`, `src/google/adk/a2a/_compat.py`, `src/google/adk/a2a/agent/_remote_a2a_agent.py`, `src/google/adk/a2a/converters/part_converter.py`, `to_adk_event.py`) and `a2aproject/a2a-python` (`src/a2a/client/transports/jsonrpc.py`, `card_resolver.py`, `client_factory.py`, `http_helpers.py`):

- **Spec version compatibility (`_compat.py:55-61,103-147,498-529`):**
  - `google-adk[a2a]` specifies `a2a-sdk[http-server]>=0.3.4,<2` (`constraints-3.11.txt` pins `a2a-sdk==1.1.1`; PyPI latest is `1.4.0`).
  - `_compat.py` auto-detects `a2a-sdk` 1.x (`IS_A2A_V1 = True`). Under 1.x, `a2a-sdk` sends `A2A-Version: 1.0`, invokes `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`, and `GetExtendedAgentCard` (`jsonrpc.py`), reads `AgentCard.supported_interfaces` (`_compat.py:390-416`), and uses `ROLE_USER` / `TASK_STATE_AUTH_REQUIRED` / flat `Part`.
  - Under `a2a-sdk` 0.3.x (`IS_A2A_V1 = False`), ADK falls back to `message/send`, `Part(root=...)`, `Role.user`, and `auth-required`, which Signet's strict A2A 1.0 router rejects (`-32601`). **`a2a-sdk >= 1.0, < 2` is mandatory.**

### 4.2 Where HTTP signing fits (`httpx.AsyncClient` vs ADK `RequestInterceptor`)

- **Why ADK's `RequestInterceptor` is insufficient (`_remote_a2a_agent.py:2055-2088`, `a2a/agent/utils.py:48-70`):**
  `RequestInterceptor.before_request(ctx, a2a_request, parameters)` runs *before* `JsonRpcTransport` wraps `SendMessageRequest` in `{"jsonrpc": "2.0", "method": ..., "id": ..., "params": ...}` and before `httpx` serializes it to JSON bytes. Therefore, `RequestInterceptor` **cannot** compute `content_sha256` over the exact wire bytes.
- **How `httpx.AsyncClient` injection works (`_remote_a2a_agent.py:678-680,1212-1237`, `jsonrpc.py:254-262`, `http_helpers.py:56-67,183-188`, `httpx/_auth.py:39-103`, `httpx/_client.py:1645-1695`):**
  - Passing `a2a_client_factory=ClientFactory(ClientConfig(streaming=False, httpx_client=signed_httpx_client))` injects the caller's `httpx.AsyncClient` and sets `_httpx_client_needs_cleanup = False`.
  - In `JsonRpcTransport._send_request`, `self.httpx_client.build_request('POST', self.url, json=payload, ...)` serializes `payload` into `request.content` (`bytes`) *before* `self.httpx_client.send(request)` invokes `httpx.Auth.async_auth_flow(request)` (with `requires_request_body = True`) and `event_hooks["request"]`.
  - Thus, an `httpx.Auth` subclass (or `event_hooks["request"]`) on the injected `httpx.AsyncClient` **can inspect the exact final `request.content` bytes** on `POST /a2a` and inject `Authorization: SignetProof <jws>` with a fresh `jti` per transmission.

### 4.3 Six concrete mismatches in `RemoteA2aAgent` against Signet

| Issue | Observed behavior in `google/adk-python` + `a2a-sdk` | Signet `main` requirement & failure mode |
| --- | --- | --- |
| **1. Protobuf `Struct` int → float coercion** | `a2a-sdk` 1.x `Part.data` is a `google.protobuf.Value`/`Struct`. `_compat.py:424-431` explicitly warns: *"protobuf `Value`/`Struct` has no integer type, so all numbers round-trip as `float` (e.g. an int `5` becomes `5.0`)."* | Signet's `JitGrantRequest` (`requested_limit: i64`, `requested_ttl_secs: i64`, `requested_budget_max: Option<i64>`) and integer args (`amount_cents: i64`) fail `serde_json` deserialization on `1.0` (`-32602`). |
| **2. Streaming default vs 40s server timeout** | `ClientConfig.streaming` defaults to `True` (`a2a/client/client.py:42`); `_compat.make_client_config` (`_compat.py:517-527`) only defaults `streaming=False` on `0.3.x`, not `1.x`. Signet's card advertises `capabilities.streaming: true`. | `RemoteA2aAgent` uses `SendStreamingMessage`. On `TASK_STATE_AUTH_REQUIRED`, Signet holds the SSE stream open (`src/a2a.rs:852-870`) until `public_guard`'s `REQUEST_TIMEOUT` (**40s**, `src/a2a.rs:43,207`) kills it with HTTP `504`. |
| **3. `TASK_STATE_AUTH_REQUIRED` resume loop** | `RemoteA2aAgent` converts `TASK_STATE_AUTH_REQUIRED` into `mock_function_call_for_required_user_auth` (`to_adk_event.py:318-359`), then on next user turn sends **`SendMessage` with `task_id` + `TextPart`** (`_remote_a2a_agent.py:1390-1405`). It never calls `get_task`. | Signet ignores `params.message.taskId`, rejects `TextPart`-only `SendMessage` (`-32602`, `src/a2a.rs:598-609`), and expects `GetTask({"id": task_id})` polling or identical `(iss, request_id)` `DataPart` replay. |
| **4. No card verification or `GetExtendedAgentCard`** | `_resolve_agent_card_from_url` (`_remote_a2a_agent.py:766-795`) calls `A2ACardResolver.get_agent_card` without `signature_verifier`, never fetches `did.jsonl`, and never calls `get_extended_agent_card`. | `urn:signet:operation-discovery:v1` operations are never discovered; public card `signatures[0]` and `did:webvh` continuity are unverified. |
| **5. History forwarding & untyped delegation** | `_construct_message_parts_from_session` (`_remote_a2a_agent.py:1429-1606`) turns session history into `TextPart`s; parent `LlmAgent` only sees `transfer_to_agent`. | Signet rejects `TextPart` messages (`-32602`) and requires exact `SendMessagePayload` (`#[serde(deny_unknown_fields)]`). |
| **6. Non-ADK `DataPart` artifacts & `mode="task"`** | Default `convert_a2a_part_to_genai_part` (`part_converter.py:182-191`) wraps generic `DataPart`s as `<a2a_datapart_json>...</a2a_datapart_json>` `inline_data` blobs; `mode="task"` requires `finish_task` `FunctionResponse` (`_remote_a2a_agent.py:446-455,2135-2166`). | Signet returns JSON `DataPart` artifacts without ADK metadata and never emits `finish_task`. |

### 4.4 `RemoteA2aAgent` vs. ADK `BaseToolset` / `LongRunningFunctionTool` + `BasePlugin`

| Capability | `RemoteA2aAgent` | `BaseToolset` + `LongRunningFunctionTool` (+ `BasePlugin`) |
| --- | --- | --- |
| **Exact JSON integer preservation (`i64`)** | Broken by `a2a-sdk` 1.x `protobuf.Struct` unless JSON transport is rewritten | **Full control** (plain Python `dict` + `json.dumps(..., separators=(",", ":"))`) |
| **Post-serialization `SignetProof` signing** | Possible via injected `httpx.AsyncClient` (`Auth` / `event_hooks`), awkward with `card_request_interceptors` caching rules | **Direct & explicit** inside `SignetA2aClient` right before `httpx.AsyncClient.send` |
| **DID & signed card / `GetExtendedAgentCard`** | Missing (`_resolve_agent_card` skips `signatures[0]` & extended card) | **Native** in `BaseToolset.get_tools` (`disable_invocation_cache=True`) or `BasePlugin.before_model_callback` |
| **Model-invisible `(wallet_url, wallet_did)` binding** | Hard to isolate if parent LLM controls transfer text | **Native** via `ToolContext.state` / `ReadonlyContext.state` (app-written, never tool args) |
| **`TASK_STATE_AUTH_REQUIRED` pause & `GetTask` resume** | Incompatible (`SendMessage` + `taskId` + `TextPart`) | **Native**: `LongRunningFunctionTool` pauses ADK runner with `task_id`; client polls `GetTask` and resumes with `FunctionResponse` |
| **Per-operation typed tool calling (`peer_<op>`)** | Not supported without custom `context_builder` + `RequestInterceptor` | **Native** (mirrors `main:adapters/cognition/signet_peer/__init__.py`) |

---

## 5. Recommended Google ADK prototype architecture

Follow the same 4-role separation documented in `main:docs/proposals/authenticated-a2a-operation-discovery.md` (§2, §5.1–§5.2) and `main:adapters/cognition/signet_peer/__init__.py`:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Google ADK Host App                                                     │
│  • Stores verified (wallet_url, wallet_did) in model-invisible state    │
│  • Runs SignetTaskPoller (calls GetTask on paused LongRunningTool IDs)  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ ADK Agent + SignetA2aToolset (BaseToolset, disable_invocation_cache)    │
│  1. get_tools(readonly_context):                                        │
│     • Verifies wallet did.jsonl + public card + GetExtendedAgentCard    │
│     • Projects peer_<op_slug> LongRunningFunctionTools from schemas     │
│  2. Tool invocation:                                                    │
│     • Stamps wallet_did, deterministic request_id (uuid5), op, args,    │
│       and least-privilege jit_grant (when access_hint == approval_req)  │
│     • Calls SignetA2aClient.send_message() -> completed | auth_required │
└───────────────────────────────┬─────────────────────────────────────────┘
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ SignetA2aClient (httpx.AsyncClient + in-process SignetSigner)           │
│  • Serializes JSON-RPC 2.0 compact UTF-8 (preserving Python int types)  │
│  • Hashes exact request bytes -> content_sha256                         │
│  • Signs request-proof+jwt with Ed25519 (cryptography) or calls AGS     │
│  • Sends POST /a2a with A2A-Version: 1.0 + Authorization: SignetProof   │
└───────────────────────────────┬─────────────────────────────────────────┘
                                ▼
                     Signet Wallet (:8090 /a2a)
```

### Concrete implementation choices for the prototype

1. **Signer seam (`SignetProofSigner` protocol):** Start with an **in-process Ed25519 `cryptography` signer** backed by a `did:webvh` identity initialized once via `signet-core init` (no runtime `signet-core` subprocesses, no AGS dependency). Keep an `AgsProofSigner` implementation behind the same `async def sign(wallet_did: str, raw_body: bytes) -> str` interface so enterprise deployments can swap in AGS without touching ADK tools.
2. **Transport:** Use `httpx.AsyncClient` directly for A2A 1.0 JSON-RPC (`SendMessage`, `GetTask`, `GetExtendedAgentCard`) with `streaming=False` so integers stay JSON integers (`i64`) and `content_sha256` hashes exact final bytes. (Alternatively, if `a2a-sdk` 1.x is required for policy/compliance reasons, apply an `httpx` request hook *and* ensure `SendMessageRequest` payloads avoid `google.protobuf.Struct` int-to-float coercion—e.g. via a custom `ClientTransport` registered on `ClientFactory.register("JSONRPC", ...)`.)
3. **Approval pause/resume:** Wrap each projected `peer_<op_slug>` tool as a `LongRunningFunctionTool` (`google.adk.tools.LongRunningFunctionTool`). On `TASK_STATE_COMPLETED`, return the verified artifact payload directly; on `TASK_STATE_AUTH_REQUIRED`, return `{"status": "auth_required", "task_id": ..., "message": ...}` to pause the ADK invocation cleanly while the host polls Signet `GetTask` and resumes ADK with a `FunctionResponse` (matching `adk.dev/tools-custom/function-tools/#long-run-tool`).

---

## Primary sources cited

- **Signet (`main` `d1fb7c5`):** `docs/contracts/a2a-v1.md`, `src/a2a.rs`, `src/runtime.rs`, `src/identity.rs`, `src/discovery.rs`, `src/policy.rs`, `src/main.rs`, `Cargo.toml`, `examples/finbrief/{README.md,run.py,protocol.py,governed.py,tests/ags_connect.py}`, `adapters/cognition/signet_peer/__init__.py`, `docs/research/interoperability-candidates.md`, `docs/v3-a2a-wallet-agent-proposal.md`, `docs/proposals/authenticated-a2a-operation-discovery.md`, `docs/proposals/governed-outbound-a2a-architecture.md`.
- **Google ADK (`google/adk-python` `main`, PyPI `google-adk==2.16.0`):** [`pyproject.toml`](https://github.com/google/adk-python/blob/main/pyproject.toml), [`constraints-3.11.txt`](https://github.com/google/adk-python/blob/main/constraints-3.11.txt), [`src/google/adk/a2a/_compat.py`](https://github.com/google/adk-python/blob/main/src/google/adk/a2a/_compat.py), [`src/google/adk/a2a/agent/_remote_a2a_agent.py`](https://github.com/google/adk-python/blob/main/src/google/adk/a2a/agent/_remote_a2a_agent.py), [`src/google/adk/a2a/agent/utils.py`](https://github.com/google/adk-python/blob/main/src/google/adk/a2a/agent/utils.py), [`src/google/adk/a2a/converters/part_converter.py`](https://github.com/google/adk-python/blob/main/src/google/adk/a2a/converters/part_converter.py), [`src/google/adk/a2a/converters/to_adk_event.py`](https://github.com/google/adk-python/blob/main/src/google/adk/a2a/converters/to_adk_event.py), [`src/google/adk/tools/long_running_tool.py`](https://github.com/google/adk-python/blob/main/src/google/adk/tools/long_running_tool.py), [`src/google/adk/tools/base_toolset.py`](https://github.com/google/adk-python/blob/main/src/google/adk/tools/base_toolset.py), [`src/google/adk/plugins/base_plugin.py`](https://github.com/google/adk-python/blob/main/src/google/adk/plugins/base_plugin.py), [`docs/guides/a2a/agent/config/index.md`](https://github.com/google/adk-python/blob/main/docs/guides/a2a/agent/config/index.md), [ADK Docs: Consuming a remote agent via A2A](https://adk.dev/a2a/quickstart-consuming/), [ADK Docs: Function tools & LongRunningFunctionTool](https://adk.dev/tools-custom/function-tools/).
- **A2A Python SDK (`a2aproject/a2a-python` `main`, PyPI `a2a-sdk==1.4.0`):** [`src/a2a/client/client.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/client/client.py), [`src/a2a/client/client_factory.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/client/client_factory.py), [`src/a2a/client/card_resolver.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/client/card_resolver.py), [`src/a2a/client/transports/jsonrpc.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/client/transports/jsonrpc.py), [`src/a2a/client/transports/http_helpers.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/client/transports/http_helpers.py), [`src/a2a/utils/constants.py`](https://github.com/a2aproject/a2a-python/blob/main/src/a2a/utils/constants.py).
- **HTTPX (`encode/httpx`):** [`httpx/_auth.py`](https://github.com/encode/httpx/blob/master/httpx/_auth.py), [`httpx/_client.py`](https://github.com/encode/httpx/blob/master/httpx/_client.py).
