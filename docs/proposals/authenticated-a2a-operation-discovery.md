# Authenticated operation discovery over A2A

**Status** — Proposed · 6 December 2026  
**Audience** — Wallet implementers, connector authors, and agent-host developers  
**Related** — [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [Delegated-Use Contract](../../delegated-use.md) · [Governed Outbound A2A Proposal](governed-outbound-a2a-architecture.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0011](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md)

---

## 1. Decision requested

Let a paired external agent discover the operations an owner has exposed to it at runtime using the standard A2A 1.0 `GetExtendedAgentCard` method and one optional Signet extension (`urn:signet:operation-discovery:v1`) carrying disclosure-safe input and grant-target schemas.

A user should be able to ask naturally—for example, *“What’s the title of HER-7?”* or *“Bob, get my weekly report”*—while passing only their words and the verified wallet destination to the agent runtime, with zero provider operations or schemas preloaded in the app or runtime. The wallet supplies the caller-specific catalog at runtime and still enforces the live grant (or pauses at `TASK_STATE_AUTH_REQUIRED`) when the operation is actually invoked. [A2A 1.0 specification, §§3.1 and 9.4](https://a2a-protocol.org/v1.0.0/specification/)

---

## 2. Responsibility boundary (zero Signet coupling in host runtimes)

To preserve host neutrality across KennelAMS, Cognition, AGS, and other agent frameworks (Google ADK, Microsoft Agent Framework, OpenAI Agents SDK, CrewAI), split responsibilities cleanly into three layers:

| Role | Responsibility | What it does **not** own |
|---|---|---|
| **App** *(e.g. FinBrief)* | Captures the user’s natural-language request, binds the verified wallet destination `(target_url, target_did)` to the task, and displays the answer. | Provider schemas, wallet grant logic, or agent signing keys. |
| **Agent Runtime & Signer** *(e.g. Cognition + KennelAMS/Agentgateway + AGS)* | Provides generic peer binding, A2A 1.0 outbound transport (`GetExtendedAgentCard`, `SendMessage`, `GetTask`), governed outbound signing (`request-integrity`), replay ledger (`outbound_a2a_calls`), and `AUTH_REQUIRED` interrupt/resume continuation. | Signet extension parsing, `op`/`args`/`jit_grant` envelope construction, or wallet-specific policy logic. |
| **Signet Client Adapter / Middleware** *(Signet-owned, pluggable per framework)* | Verifies the wallet-signed extended `AgentCard`, parses `urn:signet:operation-discovery:v1`, presents operations to the model, validates arguments optionally, stamps `wallet_did` (from the trusted task destination) and `request_id`, and constructs bounded `request_grant` / `jit_grant` payloads under an explicit adapter policy. | Grant enforcement, credential custody, or long-term storage. |
| **Signet Wallet** (`signet-core`) | Authenticates the caller’s `did:webvh` proof, returns the caller-specific signed catalog, enforces live grants and pinned manifests on invocation, pauses for owner approval when required, and executes the provider call with sealed credentials. | LLM reasoning or host session management. |

> **Governed outbound gateway prerequisite:** In deployments using AGS (`docs/proposals/governed-outbound-a2a-architecture.md`), `ags-enforcement` currently allowlists only `SendMessage` and `GetTask`. For live governed discovery, `ags-enforcement` must both allow read-only `"GetExtendedAgentCard"` and forward the `A2A-Extensions` request header to Signet—keeping AGS 100% Signet-agnostic.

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

## 4. Proposed wire exchange

1. The caller’s app or runtime verifies the selected wallet’s public card against its `did:webvh` history and checks `capabilities.extendedAgentCard` and `urn:signet:operation-discovery:v1`.
2. The runtime sends a standard A2A 1.0 `GetExtendedAgentCard` JSON-RPC request to `/a2a` with the ordinary `Authorization: SignetProof <jws>` (or `Bearer <jws>`) content-bound proof (`iss = agent_did`, `aud = wallet_did`, `purpose = "request-integrity"`, `content_sha256` over the exact raw request bytes, fresh `jti`) and sets the `A2A-Extensions` header requesting `urn:signet:operation-discovery:v1`.

```json
{"jsonrpc":"2.0","id":"discover-1","method":"GetExtendedAgentCard","params":{}}
```

3. Signet verifies the proof, pairing, and replay nonce, then returns a short-lived, wallet-signed `AgentCard` in `result` using its existing JCS + `typ: "JOSE"` card-signing mechanism. The caller verifies the signature, `wallet_did == target_did`, `agent_did == caller_did`, `request_sha256 == SHA-256(exact_raw_discovery_request_bytes)`, and card freshness (`issued_at`/`expires_at`) before exposing any operation to the model.

Proposed extension entry inside the returned `AgentCard` (matching [`examples/connectors/linear.issue.read.v3.json`](../../examples/connectors/linear.issue.read.v3.json)):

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
      "grant_target_schema": {
        "type": "object", "additionalProperties": false,
        "properties": {
          "id": {"type": "string", "minLength": 1, "maxLength": 100, "asciiClass": "slug"}
        },
        "required": ["id"]
      },
      "access_hint": "grant_present"
    }]
  }
}
```

### `access_hint` semantics (advisory only)

| Hint | Meaning at discovery time | Adapter next step |
|---|---|---|
| `approval_required` | Operation is discoverable, but no usable standing grant was found for this caller/key. | Do **not** send a bare `invoke` (Signet returns `403`). Build a signed `request_grant` or `invoke` with an explicit `jit_grant` governed by the adapter’s configured bound/TTL policy (defaulting to least privilege: `requested_limit: 1`, short TTL such as `<= 900s`, `step_up: true`). |
| `grant_present` | At least one candidate standing grant existed at discovery time. Target bounds, spend, call count, expiry, or `step_up` can still pause or deny the actual call. | Send a signed `invoke` using `input_schema`. Be prepared to handle `TASK_STATE_COMPLETED`, `TASK_STATE_AUTH_REQUIRED`, or `403` denial. |

An `access_hint` never grants authority and never tells an adapter what limits the user intended—the adapter must apply an explicit least-privilege policy when constructing `jit_grant` or `request_grant` bounds, and Signet always decides from the live signed request.

---

## 5. Model presentation modes (runtime adapter layer)

Both presentation modes below consume the **exact same Signet wire contract** and shared Signet client library; the model never copies a raw `did:webvh` string or hand-assembles Signet’s outer `{ wallet_did, request_id, action, op, args, jit_grant }` envelope.

### Mode A — Upfront typed actions via runtime middleware *(Prototype candidate)*
Using the runtime’s native hook seam—Deep Agents `AgentMiddleware` (`awrap_model_call` + `awrap_tool_call`) in Cognition, `BasePlugin` in Google ADK, or `FunctionMiddleware` in Microsoft Agent Framework:
1. Before a model call on a wallet-bound task, the Signet middleware fetches and verifies `GetExtendedAgentCard` via the runtime’s generic `OutboundA2aTransport` (scoped strictly to `(task, caller, wallet_did)`).
2. The middleware exposes each visible operation as an ephemeral, namespaced, typed tool for that call (e.g., `peer_linear_issue_read_v3(id: str)` via `request.override(tools=...)`, rejecting any collision with built-in runtime tools), closest to the familiar MCP tool experience.
3. On tool invocation, the middleware intercepts the call, deterministically stamps `wallet_did` from the model-invisible task target, builds the Signet `DataPart` (and `jit_grant` if configured), and delegates execution through Cognition’s existing generic `a2a_peer_send` path.

**Tradeoff & open verification question:** Gives the model flat, typed schemas in one turn, but pays the discovery fetch and tool-context cost before knowing whether the model needs the wallet. In Cognition specifically, the rewrite into `a2a_peer_send` is a **design to prove, not assumed**: a prototype test must verify exact middleware ordering against `ToolArgumentValidationMiddleware` / `ToolSecurityMiddleware` and confirm `tool_call_id` preservation, `outbound_a2a_calls` replay safety, `interrupt()`/`Command(resume=...)`, and zero cross-wallet bleed under concurrent tasks before selecting Mode A as the default.

### Mode B — Discover on demand (`discover` + `send`) *(Portable fallback)*
Expose two static tools backed by the same Signet client adapter:
1. A discovery tool invokes `GetExtendedAgentCard`, verifies the card, and returns the sanitized operations/schemas to the model only when the model asks for them.
2. A send tool accepts `(op, args, reason?)`, stamps `wallet_did` and `request_id` deterministically, optionally validates `args` locally for fast self-correction, and routes the `DataPart` through `a2a_peer_send`.

**Tradeoff:** Avoids upfront catalog fetches on turns that do not need the wallet and works in frameworks without per-call dynamic tool overrides, at the cost of one extra model turn, coarser generic input schemas, and relying on tool descriptions so the model knows when to discover.

### Minimum capabilities required from any agent runtime

Any external runtime (Cognition/Deep Agents, Google ADK, Microsoft Agent Framework, LangGraph, OpenAI Agents SDK, CrewAI, or a custom service) can support Signet discovery and invocation without Signet-specific core code if it provides six generic capabilities:

| Capability | Required for | What the runtime must support |
|---|---|---|
| **1. Post-serialization HTTP signing hook** | Both modes | Attach `Authorization: SignetProof <jws>` (or `Bearer <jws>`) computed over the **exact final serialized JSON-RPC body bytes** (`content_sha256`), with a fresh `jti` per transmission (via AGS, a local `did:webvh` signer, or an HTTP client interceptor). |
| **2. A2A 1.0 JSON-RPC client** | Both modes | Fetch/verify `/.well-known/agent-card.json` and call `POST /a2a` for `GetExtendedAgentCard` (with the A2A extensions header), `SendMessage` (preserving structured JSON `DataPart` types, e.g., integers not coerced to strings), and `GetTask` (or `SubscribeToTask` SSE). |
| **3. Trusted per-task peer context** | Both modes | Carry model-invisible `(target_url, target_did)` bound to `(task, caller, wallet_did)` so the model cannot redirect calls to another customer’s wallet or forge `wallet_did`. |
| **4. Idempotent tool calls & async pause/resume** | Both modes | Supply a stable `request_id` (or `message.messageId`) across retries, pause execution on `TASK_STATE_AUTH_REQUIRED` while persisting `external_task_id`, and resume by polling `GetTask` on that same task (never silently starting a duplicate write). |
| **5. Static custom function tools** | Mode B (baseline) | Register ordinary callable tools (`discover` + `send`) that delegate to the shared Signet client adapter—supported out of the box by virtually every agent framework. |
| **6. Per-call model/tool middleware** *(optional)* | Mode A (typed tools) | Override model-visible tool schemas per call and intercept tool invocations before execution (e.g. Deep Agents `AgentMiddleware`, Google ADK `BasePlugin`/callbacks, Microsoft Agent Framework `FunctionMiddleware`) without mutating shared global agent state. |

*(If a runtime lacks #4 async pause/resume, it can still use Signet for pre-approved standing grants or return the pending `task_id` to the calling app to resume in a new turn. If a runtime lacks #6 per-call tool override, it uses Mode B over the exact same Signet wire contract.)*

---

## 6. Trust, privacy, multi-tenant isolation & cost

- **Zero side effects on discovery:** `GetExtendedAgentCard` performs a bounded local read and signs the card. It creates no task, grant, approval prompt, quota reservation, credential refresh, or provider HTTP call.
- **Unpaired callers & disclosure hygiene:** Reject unpaired or disconnected callers with a generic auth error; return an empty `operations` list to paired callers with zero visible operations. Use one caller-filtered snapshot for both `skills` and extension `operations`. Omit any operation lacking a disclosure-safe, generic schema (no tenant-specific `enum` constants); never expose credential handles, account inventories, grant IDs, actual grant targets, or remaining balances.
- **Tool poisoning, shadowing & mandatory request binding (OWASP `LLM01`/`LLM03`):**
  - Enforce a documented maximum card size and fail explicitly when exceeded (no silent truncation).
  - Bind every signed extended card to the exact discovery request via mandatory `request_sha256` (`SHA-256` of the raw `GetExtendedAgentCard` body bytes carrying a unique `jti`), alongside `issued_at` / `expires_at` (`<= 60s`). Because an unexpired card can still outlive an owner visibility edit or grant revocation within that window, **mandatory `request_sha256` binding** ensures each discovery response matches that fresh request, while **Signet’s live grant check on `SendMessage`** stops execution immediately after revocation.
  - Preserve **reviewed, disclosure-safe** operation and property `description`s (so generic parameter names such as `id` retain whether they mean an issue, project, or customer), while treating all remote descriptions as untrusted data: enforce strict length caps (`<= 256` plain-text chars per description), discard unreviewed `examples`/`default` prose, namespace dynamically projected tools (`peer_<op_slug>`) so hostile cards cannot shadow built-in tools, and rely on runtime permissions and wallet policy as the hard enforcement boundary.
  - Default adapter-synthesized `jit_grant` requests to least privilege (`requested_limit: 1`, short TTL, `step_up: true`).
- **Multi-tenant scoping, loop caps & freshness:** Signet sends `Cache-Control: private, no-store`. Shared runtimes (such as Cognition under KennelAMS) must scope `target_url`, `target_did`, verified catalogs, and tool results strictly by **`(task, caller, wallet_did)`**—never globally and never by `thread_id` alone if a thread can switch wallets. Because `GetExtendedAgentCard` is local and quota-free, prefer per-run/per-turn fetches (capped at e.g. `<= 2` discovery calls and `<= 32` tools per run, plus per-agent rate limiting on Signet) over long-lived session caches that hide recent grants or revocations.
- **5-Ws OTel telemetry (`ADR-0008`):** Emit bounded security events (`a2a.discovery` and `a2a.auth_rejected` / `signet.a2a.request`) recording verified caller DID, `caller_kid`, outcome, `reason_code`, and returned operation count—never raw schemas or private parameters.

---

## 7. What is standard, proven, and remaining

| Layer | Status | Evidence / Notes |
|---|---|---|
| **A2A `GetExtendedAgentCard` method** | **Standard** | A2A 1.0 specification (`§§3.1, 9.4`). |
| **Live execution with supplied `op`** | **Proven** | Hosted KennelAMS/Cognition/AGS agent invoked Signet over A2A to create and read a live Linear issue via Linear’s MCP server ([Acceptance](../operations/acceptance.md#declarative-connectors-on-main)). |
| **Wallet-specific catalog isolation** | **Proven (local)** | Local test verified distinct per-wallet catalogs, approved simulated read, and zero provider calls after revocation. |
| **Full live discovery chain** | **Proposed (unproven)** | Join live execution + discovery: give the hosted agent only *“What’s the title of HER-7?”* (or FinBrief’s *“Bob, get my weekly report”*) and the verified wallet destination; verify discovery, selection, approval/resume, live provider call, and revocation. |

---

## 8. Delivery plan & acceptance gates

1. **Signet core & Owner API (`signet`):**
   - Persist per-pairing discoverable operation versions (`discoverable_ops` bound to `agents` / `wallet_scid`), expose owner management on `:8091`, advertise `extendedAgentCard: true` + `urn:signet:operation-discovery:v1`, implement authenticated `GetExtendedAgentCard`, and emit OTel discovery events.
   - **Wallet gate (`tests/wallet.rs`):** Pair Bob to Alice (exposes `read`, hides `write`) and Carol (empty list). Verify distinct catalogs, wrong-wallet rejection, cross-caller/cross-wallet replay rejection, **same-wallet, same-agent stale-card replay rejection** (`request_sha256` mismatch and expired `expires_at`), `pinned_kid` visibility filtering, zero-grant `approval_required` hint, schema redaction, response-size cap, unchanged quota after repeated discovery, OTel `a2a.discovery`/`a2a.auth_rejected` emission, and revocation between discovery and second invocation (proving live `SendMessage` fails immediately even if a prior discovery card is still within `expires_at`).
2. **Governed outbound gateway (`AgentGovernanceSystem`):**
   - Allow read-only `"GetExtendedAgentCard"` alongside `"SendMessage"` and `"GetTask"` in outbound `ags-enforcement`, forward the `A2A-Extensions` header to Signet (`block_outbound_a2a` kill switch still blocks all three), and verify in an AGS integration test that the wallet receives the requested `urn:signet:operation-discovery:v1` extension.
3. **Runtime middleware prototype & mode decision (`cognition` + Signet adapter):**
   - Add generic `get_extended_agent_card(target)` to `OutboundA2aTransport` (zero Signet code in core).
   - Run one end-to-end prototype slice comparing Mode A (`SignetA2aMiddleware` rewriting into `a2a_peer_send`) against Mode B (`discover` + `send`):
     1. Give the hosted agent an unfamiliar wallet operation (Linear *“What’s the title of HER-7?”* and/or FinBrief *“Bob, get my weekly report”* with a folder-listing + presigned-link pair where the report filename changes between runs).
     2. Verify the model discovers and selects the operation, pauses at `TASK_STATE_AUTH_REQUIRED` (`interrupt()`), resumes the exact task (`Command(resume=...)`), and completes with **1** provider call and **0** further calls after revocation.
     3. Run two concurrent wallet-bound tasks (Alice vs. Carol) on the same shared Cognition worker and verify each sees strictly its own catalog and results with zero cross-wallet bleed, and verify dynamic tool namespacing rejects shadowing of built-in runtime tools.
   - Adopt Mode A as the default only if the Cognition middleware prototype passes all three checks cleanly; otherwise ship Mode B as the default over the same wire contract.
