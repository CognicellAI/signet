# Authenticated operation discovery over A2A

**Status** — Accepted and closed · 6 December 2026

The wallet implementation merged into Signet’s `main`. The runtime integration merged into Cognition’s `feat/governed-outbound-a2a`. [Signet #5](https://github.com/CognicellAI/signet/pull/5) · [Cognition #245](https://github.com/CognicellAI/Cognition/pull/245) · [Staging acceptance evidence](../operations/acceptance.md#authenticated-operation-discovery)

**Audience** — Wallet implementers, connector authors, and agent-host developers  
**Related** — [ADR-0012](../decisions/0012-authenticated-operation-discovery.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [Delegated-Use Contract](../../delegated-use.md) · [Governed Outbound A2A Proposal](governed-outbound-a2a-architecture.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0011](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md)

---

## 1. Decision

Let a paired external agent discover the operations an owner has exposed to it at runtime using the standard A2A 1.0 `GetExtendedAgentCard` method carrying one optional Signet extension (`urn:signet:operation-discovery:v1`) with disclosure-safe input schemas.

A user should be able to ask naturally—for example, *“What’s the title of HER-7?”* or *“Bob, get my weekly report”*—while passing only their words and the verified wallet destination to the agent runtime, with zero provider operations or schemas preloaded in the app or runtime. The wallet supplies the caller-specific catalog at runtime and enforces the live grant (or pauses at `TASK_STATE_AUTH_REQUIRED`) when the operation is actually invoked. [A2A 1.0 specification, §§3.1 and 9.4](https://a2a-protocol.org/v1.0.0/specification/)

---

## 2. Responsibility boundary (zero Signet coupling in host runtimes)

Split responsibilities into four clean roles so KennelAMS, Cognition, AGS, and other agent frameworks (Google ADK, Microsoft Agent Framework, OpenAI Agents SDK, CrewAI) require **zero Signet-specific core code**:

| Role | Responsibility | What it does **not** own |
|---|---|---|
| **App** *(e.g. FinBrief)* | Captures the user’s natural-language request, binds the verified wallet destination `(target_url, target_did)` to the task, and displays the answer. | Provider schemas, wallet grant logic, or agent signing keys. |
| **Agent Runtime & Signer** *(e.g. Cognition + KennelAMS/Agentgateway + AGS)* | Provides generic peer binding, A2A 1.0 outbound transport (`GetExtendedAgentCard`, `SendMessage`, `GetTask`), governed outbound signing (`request-integrity`), replay ledger (`outbound_a2a_calls`), and `AUTH_REQUIRED` interrupt/resume continuation. | Signet extension parsing, `op`/`args`/`jit_grant` envelope construction, or wallet policy logic. |
| **Signet Client Adapter / Middleware** *(Signet-owned, pluggable per framework)* | Verifies the wallet-signed extended `AgentCard`, parses `urn:signet:operation-discovery:v1`, presents typed tools to the model, stamps `wallet_did` (from the trusted task destination) and `request_id`, and attaches bounded `jit_grant` requests under an explicit least-privilege policy. | Grant enforcement, credential custody, or long-term storage. |
| **Signet Wallet** (`signet-core`) | Authenticates the caller’s `did:webvh` proof, returns the caller-specific signed catalog, enforces live grants and pinned manifests on invocation, pauses for owner approval when required, and executes the provider call with sealed credentials. | LLM reasoning or host session management. |

> **Governed outbound gateway prerequisite (zero AGS code changes):** In deployments using AGS (`docs/proposals/governed-outbound-a2a-architecture.md`), `OutboundA2aPolicy::allows_method` already honors an explicit `allowed_methods` set (defaulting to `SendMessage` and `GetTask` only when unset). Configuring `allowed_methods: ["SendMessage", "GetTask", "GetExtendedAgentCard"]` in policy enables governed discovery today—with `block_outbound_a2a` already blocking it—with **zero** AGS code changes or releases.

---

## 3. Which operations a paired agent can discover

The public `/.well-known/agent-card.json` advertises `capabilities.extendedAgentCard: true` and the optional extension URI `urn:signet:operation-discovery:v1`. Existing `minimal` and `full` public-card visibility settings keep their documented meanings; owners who want private operation names keep `minimal` public visibility.

For a caller with a verified `request-integrity` proof and an active pairing, Signet builds the catalog from installed operations matching **either** rule:

1. **Explicit owner listing:** Alice explicitly marked the operation version discoverable to this paired agent (at pairing time or later via the authenticated Owner Control API `:8091`), letting Bob see how to request access before any grant exists.
2. **Active standing grant:** At least one non-revoked, non-expired, non-exhausted grant for this wallet and caller covers the operation. A grant pinned to a specific signing key (`pinned_kid`) is visible through this rule only to that key.

Lifecycle invariants:
- The explicit discoverable list defaults to **empty** (including for existing pairings). Connecting still creates **zero grants**.
- Installing a new connector or replacing an operation with a new manifest version never automatically expands an agent’s private catalog.
- Removing an explicit listing stops that discovery route immediately; revoking a grant stops execution authority immediately.
- Explicit catalog entries clear on agent disconnect and ordinary backup restore, and survive only for pairings retained by a planned handoff (`transfer::export --handoff` / `restore --resume-handoff`).

---

## 4. Wire exchange

1. The caller verifies the selected wallet’s public card against its `did:webvh` history and checks `capabilities.extendedAgentCard: true`.
2. The runtime sends a standard A2A 1.0 `GetExtendedAgentCard` JSON-RPC request to `/a2a` with a **fresh random JSON-RPC `id`** (e.g. `disc_<uuid>`) and the ordinary `Authorization: SignetProof <jws>` (or `Bearer <jws>`) content-bound proof (`iss = agent_did`, `aud = wallet_did`, `purpose = "request-integrity"`, `content_sha256` over the exact raw request bytes, fresh `jti`). No `A2A-Extensions` request header is required.

```json
{"jsonrpc":"2.0","id":"disc_01J...","method":"GetExtendedAgentCard","params":{}}
```

3. Signet verifies the proof, pairing, and replay nonce, then returns a short-lived, wallet-signed `AgentCard` in `result` using its existing JCS + `typ: "JOSE"` card-signing mechanism. Signet always includes `urn:signet:operation-discovery:v1` (`required: false`) in the extended card—just as `urn:signet:protocol:v1` is always included in the public card—so standard A2A clients that do not understand the extension simply ignore it.
4. Before exposing any operation to the model, the client adapter verifies the card’s JWS signature against the wallet’s `did:webvh` history, `wallet_did == target_did`, `agent_did == caller_did`, `request_sha256 == SHA-256(exact_raw_discovery_request_bytes)` (valid even behind an external signer like AGS that generates `jti` out-of-band), and `issued_at`/`expires_at` (`<= 60s`).

Example extension entry inside the returned `AgentCard` (matching [`examples/connectors/linear.issue.read.v3.json`](../../examples/connectors/linear.issue.read.v3.json)):

```json
{
  "uri": "urn:signet:operation-discovery:v1",
  "required": false,
  "params": {
    "wallet_did": "did:webvh:…:alice.example",
    "agent_did": "did:webvh:…:bob.example",
    "request_sha256": "<64-hex sha256 of exact GetExtendedAgentCard body>",
    "issued_at": 1765000000,
    "expires_at": 1765000060,
    "operations": [{
      "op": "linear.issue.read.v3",
      "description": "Read one Linear issue by identifier.",
      "input_schema": {
        "type": "object", "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "description": "Linear issue key or identifier (for example HER-7).",
            "minLength": 1,
            "maxLength": 100,
            "asciiClass": "slug"
          }
        },
        "required": ["id"]
      },
      "access_hint": "grant_present"
    }]
  }
}
```

*(V1 omits a separate `grant_target_schema` because Signet’s `CapabilityAdapter::invocation_target(args)` already derives the grant target from invocation `args` on JIT `invoke`. Upfront `request_grant`-only target schemas can be added later without breaking v1 callers.)*

### `access_hint` semantics (advisory only)

| Hint | Meaning at discovery time | Adapter next step |
|---|---|---|
| `approval_required` | Operation is discoverable, but no usable standing grant was found for this caller/key. | Do **not** send a bare `invoke` (Signet returns `403`). Send `action: "invoke"` with an explicit `jit_grant` governed by the adapter’s least-privilege policy (`requested_limit: 1`, short TTL `<= 900s`, `step_up: true`). |
| `grant_present` | At least one candidate standing grant existed at discovery time. Target bounds, spend, call count, expiry, or `step_up` can still pause or deny the actual call. | Send a signed `action: "invoke"` using `input_schema`. Handle `TASK_STATE_COMPLETED`, `TASK_STATE_AUTH_REQUIRED`, or `403` denial cleanly. |

An `access_hint` never grants authority and never decides user-intended bounds—Signet always decides from the live signed request.

---

## 5. Runtime integration: Target UX & framework requirements

### 5.1 Target design — Upfront typed actions via runtime middleware

Whenever a task is explicitly bound to a wallet `(target_url, target_did)`, the user’s request almost certainly involves that wallet. Presenting discovered operations as **ephemeral, typed tools up front** gives MCP-like ergonomics, eliminates an extra discovery LLM round-trip, prevents *"forgot to discover"* failures, and lets the model use native JSON-Schema tool calling instead of guessing nested `args` blobs.

Using the runtime’s native hook seam (Deep Agents `AgentMiddleware` in Cognition, `BasePlugin` in Google ADK, or `FunctionMiddleware` in Microsoft Agent Framework):
1. **`awrap_model_call`:** Calls the runtime’s generic `OutboundA2aTransport.get_extended_agent_card(target)` (which returns the signed `AgentCard` together with the locally computed `request_sha256` of the exact serialized JSON-RPC body bytes sent, keeping serialization inside the transport and Signet verification outside Cognition core), verifies the card scoped strictly to `(task, caller, wallet_did)`, and exposes each visible operation as an ephemeral, namespaced typed tool (e.g. `peer_linear_issue_read_v3(id: str)` via `request.override(tools=...)`, rejecting any collision with built-in tools).
2. **`awrap_tool_call`:** Intercepts calls to `peer_*` tools, deterministically stamps `wallet_did` (from the model-invisible task target), `request_id`, `action: "invoke"`, `op`, `args`, and least-privilege `jit_grant` (when `access_hint == "approval_required"`), and delegates through Cognition’s existing generic `a2a_peer_send` tool so Postgres replay tracking (`outbound_a2a_calls`), polling, and `interrupt()`/`Command(resume=...)` stay in Cognition core.

> **Prototype gate:** The Cognition middleware rewrite into `a2a_peer_send` must be verified end-to-end against `ToolArgumentValidationMiddleware`, `ToolSecurityMiddleware`, `tool_call_id` preservation, `interrupt()`/`resume`, and concurrent multi-wallet tasks.
> **Portable fallback (runtimes without per-call tool middleware):** Runtimes that only support static function tools (or if the Cognition prototype hits an upstream LangGraph `ToolNode`/`interrupt()` blocker) can run two static tools (`discover` + `send`) backed by the exact same Signet client library and wire contract.

### 5.2 Minimum capabilities required from any agent runtime

Any external runtime can interoperate with Signet discovery and execution with **zero Signet-specific core code** if it provides these generic primitives:

| Capability | Required for | What the runtime must support |
|---|---|---|
| **1. Post-serialization HTTP signing hook** | All callers | Attach `Authorization: SignetProof <jws>` (or `Bearer <jws>`) computed over exact final JSON-RPC bytes (`content_sha256`), with a fresh `jti` per transmission (via AGS, a local `did:webvh` signer, or an HTTP interceptor). |
| **2. A2A 1.0 JSON-RPC client** | All callers | Fetch/verify `/.well-known/agent-card.json` and call `POST /a2a` for `GetExtendedAgentCard` (with a fresh random JSON-RPC `id`), `SendMessage` (preserving typed JSON `DataPart` values), and `GetTask` (or `SubscribeToTask` SSE). |
| **3. Trusted per-task peer context** | All callers | Carry model-invisible `(target_url, target_did)` bound to `(task, caller, wallet_did)` so the model cannot redirect calls across customer wallets or forge `wallet_did`. |
| **4. Idempotent calls & async pause/resume** | All callers | Supply a stable `request_id` (or `message.messageId`) across retries, pause on `TASK_STATE_AUTH_REQUIRED` while persisting `external_task_id`, and resume by polling `GetTask` on that same task. |
| **5. Per-call model/tool middleware** | Target UX *(typed tools)* | Override model-visible tools per call and intercept tool execution without mutating shared global agent state (e.g., Deep Agents `AgentMiddleware`, Google ADK `BasePlugin`, Microsoft Agent Framework `FunctionMiddleware`). Runtimes without #5 fall back to two static function tools (`discover` + `send`). |

---

## 6. Trust, privacy, multi-tenant isolation & cost

- **Zero side effects on discovery:** `GetExtendedAgentCard` performs a bounded local read and signs the card. It creates no task, grant, approval prompt, quota reservation, credential refresh, or provider HTTP call.
- **Unpaired callers & disclosure hygiene:** Reject unpaired or disconnected callers with a generic auth error; return an empty `operations` list to paired callers with zero visible operations. Use one caller-filtered snapshot for both `skills` and extension `operations`. Omit any operation lacking a disclosure-safe, generic schema (no tenant-specific `enum` constants); never expose credential handles, account inventories, grant IDs, actual grant targets, or remaining balances.
- **Mandatory request binding & freshness:** Every `GetExtendedAgentCard` request uses a fresh random JSON-RPC `id`, and Signet binds the signed extended card with `request_sha256` (`SHA-256` of the exact raw request bytes) plus short-lived `issued_at`/`expires_at` (`<= 60s`). Mandatory `request_sha256` binding guarantees each response matches that exact fresh discovery call, while **Signet’s live grant check on `SendMessage`** stops execution immediately after revocation.
- **Tool poisoning & shadowing defenses (OWASP `LLM01`/`LLM03`):** Enforce a documented max response size and fail explicitly when exceeded. Preserve **reviewed, disclosure-safe** operation and property `description`s (so generic parameter names like `id` retain meaning), while treating all remote descriptions as untrusted data: enforce strict length caps (`<= 256` plain-text chars), discard unreviewed `examples`/`default` prose, namespace dynamically projected tools (`peer_<op_slug>`), reject built-in tool collisions, and default adapter-synthesized `jit_grant` requests to least privilege (`requested_limit: 1`, `<= 900s` TTL, `step_up: true`).
- **Multi-tenant scoping & loop caps:** Signet sends `Cache-Control: private, no-store`. Shared runtimes (such as Cognition under KennelAMS) must scope `target_url`, `target_did`, verified catalogs, and tool results strictly by **`(task, caller, wallet_did)`**—never globally and never by `thread_id` alone if a thread can switch wallets. Prefer per-run fetches (capped at e.g. `<= 2` discovery calls and `<= 32` tools per run, plus per-agent rate limiting on Signet) over long-lived session caches.
- **5-Ws OTel telemetry (`ADR-0008`):** Emit bounded security events (`a2a.discovery` and `a2a.auth_rejected` / `signet.a2a.request`) recording verified caller DID, `caller_kid`, outcome, `reason_code`, and returned operation count—never raw schemas or private parameters.

---

## 7. Acceptance

| Layer | Status | Evidence / Notes |
|---|---|---|
| **A2A `GetExtendedAgentCard` method** | **Standard** | A2A 1.0 specification (`§§3.1, 9.4`). |
| **Live execution with supplied `op`** | **Proven** | Hosted KennelAMS/Cognition/AGS agent invoked Signet over A2A to create and read a live Linear issue via Linear’s MCP server ([Acceptance](../operations/acceptance.md#declarative-connectors-on-main)). |
| **Wallet-specific catalog isolation** | **Proven (local)** | Local test verified distinct per-wallet catalogs, approved simulated read, and zero provider calls after revocation. |
| **Full live discovery chain** | **Verified on staging** | FinBrief supplied the question and peer destination. Bob discovered and read HER-7 with approval and unattended. He also created HER-8 and read it by its returned ID. A subsequent governed check used an unexpired catalog after revocation and received a denial before provider dispatch. |

---

The acceptance record includes staging trace IDs for the Linear operations, grant revocation and AGS policy restoration. It also links the local tests for concurrent wallet isolation on a shared worker. [Acceptance evidence](../operations/acceptance.md#authenticated-operation-discovery)

## 8. Delivery plan & acceptance gates

1. **Signet core & Owner API (`signet`):**
   - Persist per-pairing discoverable operation versions (`discoverable_ops` bound to `agents` / `wallet_scid`), expose owner management on `:8091`, advertise `extendedAgentCard: true` + `urn:signet:operation-discovery:v1`, implement authenticated `GetExtendedAgentCard` (returning `request_sha256`, `issued_at`, `expires_at`, and filtered `operations` unconditionally without requiring an `A2A-Extensions` header), and emit OTel discovery events.
   - **Wallet gate (`tests/wallet.rs`):** Pair Bob to Alice (exposes `read`, hides `write`) and Carol (empty list). Verify distinct catalogs, wrong-wallet rejection, cross-caller/cross-wallet replay rejection, **same-wallet, same-agent stale-card replay rejection** (`request_sha256` mismatch on fresh random JSON-RPC `id`, plus expired `expires_at`), `pinned_kid` visibility filtering, zero-grant `approval_required` hint, schema redaction, response-size cap, unchanged quota after repeated discovery, OTel `a2a.discovery`/`a2a.auth_rejected` emission, and revocation between discovery and second invocation (proving live `SendMessage` fails immediately even within `expires_at`).
2. **Governed outbound gateway (`AgentGovernanceSystem` — policy config only):**
   - Configure `allowed_methods: ["SendMessage", "GetTask", "GetExtendedAgentCard"]` under the existing `OutboundA2aPolicy` for the test agent/wallet, verify the signed `GetExtendedAgentCard` request reaches Signet, and verify `block_outbound_a2a` still blocks it—no AGS code release required.
3. **Runtime middleware prototype & narrow live proof (`cognition` + Signet middleware):**
   - Add generic `get_extended_agent_card(target) -> (card, request_sha256)` to `OutboundA2aTransport` (zero Signet code in core).
   - Build and test `SignetA2aMiddleware` (rewriting `peer_*` calls into `a2a_peer_send`):
     1. **Narrow live acceptance:** FinBrief sends only *“What’s the title of HER-7?”* and the selected wallet destination; verify the trace shows discovery (`linear.issue.read.v3`), the model selecting the discovered read operation, Alice approving (`TASK_STATE_AUTH_REQUIRED` → `interrupt()` → `Command(resume=...)`), **1** live Linear read, the issue title reaching FinBrief on the original task, and **0** further provider calls after revocation.
     2. **Concurrent multi-wallet isolation:** Run two concurrent wallet-bound tasks (Alice vs. Carol) on the same shared Cognition worker and verify each sees strictly its own catalog and results with zero cross-wallet bleed, and verify `peer_*` namespacing rejects shadowing of built-in runtime tools.
