# Signet v3 · A2A 1.0 Wire, Connect & Portability Contract (`a2a-v1`)

> **Status:** Normative for the v3 wallet on main
> **Implements:** [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [v3 Proposal](../v3-a2a-wallet-agent-proposal.md)

---

Agents invoke the wallet directly over A2A. A manifest may use HTTPS REST or MCP to reach its provider after the wallet authorizes an operation. That provider choice does not change this wire contract. [Transport decision](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md)

## 1. Public Endpoints (`:8090`)

| Method & Path | Content-Type | Description |
|---|---|---|
| `GET /.well-known/did.json` | `application/did+json` | Active `did:webvh` DID Document (with A2A `service` endpoint) |
| `GET /.well-known/did.jsonl` | `application/jsonl` | Complete `did:webvh` verifiable log history (also served at path-scoped publication path if configured) |
| `GET /.well-known/agent-card.json` | `application/json` | DID-signed A2A 1.0 Agent Card (`supportedInterfaces`, `capabilities.extensions`, `securitySchemes`, `skills`, `signatures`) |
| `POST /a2a` | `application/json` or `application/a2a+json` | Strict A2A 1.0 JSON-RPC (`GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask` SSE) |

Body limit on `POST /a2a`: **64 KiB**. Unauthenticated or unconnected callers on `POST /a2a` are rejected before creating any task or owner notification.

---

## 2. DID-Signed A2A 1.0 Agent Card

- **`supportedInterfaces[0]`:** `{ "url": "<public_base_url>/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }`
- **`capabilities.extensions`:** Includes `{ "uri": "urn:signet:protocol:v1", "required": true, "params": { "wallet_did", "wallet_scid", "proof_header": "Authorization", "proof_scheme": "Bearer", "proof_profiles": ["rfc9421", "request-proof+jwt", "ags-request-proof+jwt"], "supported_algs": ["EdDSA", "ES256"], "rfc9421": { "headers": ["content-digest", "a2a-target-did", "signature-input", "signature"], "required_components": ["content-digest", "a2a-target-did"], "supported_algs": ["ed25519", "ecdsa-p256-sha256"], "tag": "request-integrity" } } }`.
- **`securitySchemes` & `securityRequirements`:** `{ "bearer": { "httpAuthSecurityScheme": { "scheme": "Bearer", "bearerFormat": "request-proof+jwt" } } }` and `[{ "schemes": { "bearer": { "list": [] } } }]`.
- **`skills` visibility (`agent_card_visibility`):**
  - `minimal` (default): `signet.grant.request.v1` only.
  - `full`: `signet.grant.request.v1` + all registered `CapabilityAdapter` operations.
- **`signatures[0]`:** `{ "protected": "<b64url JWS header {alg, typ: \"JOSE\", kid}>", "signature": "<b64url signature over RFC 8785 JCS canonical JSON of card without signatures>" }`.

---

## 3. Request Proof (RFC 9421 + RFC 9530 primary; `Authorization: Bearer <jws>` compatible)

Every `POST /a2a` call carries exactly **one** request proof, computed over the exact raw HTTP request body bytes and bound to the wallet DID. Presenting both profiles at once fails closed (`401`).

### 3.1 Profile `rfc9421` (primary; IETF RFC 9421 + RFC 9530)

Headers: `Content-Digest`, `A2A-Target-DID`, `Signature-Input`, `Signature` — no `Authorization` header, so gateways that reserve or strip `Authorization` never collide with the proof.

- **`Signature-Input: <label>=(...);...` / `Signature: <label>=:<b64>:`** — exactly one matching label; signature is 64 raw bytes.
- **Covered components:** `content-digest` and `a2a-target-did` required; `@method` optional. All other components (including derived, proxy-rewritten ones) and per-component parameters are rejected.
- **`Content-Digest` (RFC 9530):** exactly one `sha-256` member as an RFC 8941 byte sequence over the exact raw body.
- **`A2A-Target-DID`:** single value equal to the wallet's active `did:webvh` (audience binding on all six A2A methods).
- **Signature metadata:** `alg` in `{"ed25519", "ecdsa-p256-sha256"}`, `keyid` = `<iss>#<fragment>`, `tag` = `"request-integrity"`, `nonce` single-use (`16..=128` URL-safe chars), `created`/`expires` with `1 <= expires - created <= 120` and `±30s` skew.
- The signature base contains the covered component values in order. For `@signature-params`, serialize the parsed inner list and its ordered parameters using the Structured Fields rules in [RFC 9421 §2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.3). Equivalent wire spacing produces the same base.

### 3.2 Profile `request-proof+jwt` (bearer; unchanged)

Clients send `Authorization: Bearer <compact_jws>` on every `POST /a2a` call. The wallet also accepts the legacy `SignetProof` prefix for compatibility.

- **Header:** `{ "alg": "EdDSA" | "ES256", "typ": "request-proof+jwt" | "ags-request-proof+jwt", "kid": "<iss>#<fragment>" }`
- **Claims (strict `deny_unknown_fields`, zero Signet-specific claims):**
  - `iss`: Caller `did:webvh` (must be connected in `agents`)
  - `aud`: Exact active `wallet_did` of this wallet
  - `purpose`: Must equal `"request-integrity"`
  - `content_sha256`: Lowercase 64-char hex SHA-256 of the exact raw HTTP request body bytes
  - `jti`: Unique per-transmission nonce (`16..=128` URL-safe chars)
  - `iat`, `exp`: `exp - iat <= 120s`, `iat <= now + 30s`, `exp > now - 30s`

Both profiles resolve keys through the same pinned `did:webvh` verifier, share the single-use nonce store (`proof_typ: "rfc9421"` in audit fields distinguishes transports), and produce identical downstream authorization semantics.

---

## 4. A2A 1.0 JSON-RPC Methods

### 4.1 `SendMessage`

`params.message` has `role: "ROLE_USER"` and one JSON `Part` (`data`, optional `mediaType: "application/json"`):

```json
{
  "wallet_did": "did:webvh:QmAlice...:alice-wallet.example",
  "request_id": "req-01J...",
  "action": "invoke",
  "op": "stripe.refund.create.v1",
  "grant_id": "grt_01J...",
  "args": { "charge": "ch_3Qx99", "amount_cents": 2500, "currency": "usd", "reason": "duplicate" },
  "jit_grant": {
    "reason": "Refund duplicate charge ch_3Qx99",
    "requested_limit": 1,
    "requested_budget_max": 2500,
    "requested_ttl_secs": 3600
  }
}
```

- `action`: `"request_grant"` or `"invoke"`.
- After verifying the original request bytes, the wallet normalizes whole-number floats within the safe binary64 integer range (±(2⁵³ − 1)) for declared integer operation arguments before computing business idempotency and evaluating policy.
- `request_grant` requires a grant target in `args` and a complete `jit_grant`. Omit `grant_id`. Approval returns a grant ID without dispatch. On `invoke`, optional `jit_grant` can open review of the action and future scope only when no matching grant exists and no grant ID was supplied. Denial, ambiguity and exhaustion cannot renew a grant.
- Supply a nonempty `reason` and all three requested fields. Use integers for `requested_limit` (1–100,000), `requested_ttl_secs` (positive seconds) and `requested_budget_max` (positive declared units when metered). Explicit JSON null requests no ceiling, and is mandatory for unmetered budgets. Duplicate keys, omitted ceilings, floats and numeric strings are invalid. The signed agent cannot select a credential or authorize unattended reuse.
- Owners can narrow any ceiling. Each retained unlimited dimension needs separate consent. The reviewed time anchors finite TTLs. Pending approval and proof deadlines remain finite.
- Returns JSON-RPC `result: { "task": <A2aTask> }`.
- `SendStreamingMessage` starts with a task snapshot and closes when the task reaches a terminal state or pauses for owner approval. Clients can retain the task ID and use `GetTask` or `SubscribeToTask`.
- For a multi-call JIT grant, the owner approval must explicitly set `step_up: false` to permit unattended invocations. The default requires owner interaction on future runs.
- When a grant is assigned, the authenticated task includes `metadata.grant_id`. The caller can name that grant on later invocations. Each invocation still requires a fresh request proof and current authorization.
- Retrying an identical `(iss, request_id)` returns the existing `<A2aTask>`. Mutating payload under an existing `(iss, request_id)` returns JSON-RPC error `-32010` (HTTP `409 Conflict`).

A failed provider invocation carries its reason in `task.status.message.parts[0].text`. A reason of `outcome_unknown` means the operation may have taken effect. Signet retains the reserved call and spend and returns the same failed task on replay.

### 4.2 `GetTask` / `CancelTask` / `SubscribeToTask`

- `params`: `{ "id": "<task_id>" }`
- `GetTask` / `CancelTask` return JSON-RPC `result: <A2aTask>` (only if `task.iss == iss`).
- `SubscribeToTask` returns `text/event-stream` beginning with `StreamResponse.task` (`{ "task": <A2aTask> }`), followed by `statusUpdate` and `artifactUpdate` until terminal state; calling `SubscribeToTask` on a terminal task returns `UnsupportedOperationError` (`-32004`).
- For `TargetEnforced` artifacts, once `now >= artifact_expires_at`, `GetTask` and retries return the completed task with `{ "expired": true, "expired_at": ... }` and omit the expired URL/capability.

---

### 4.3 `GetExtendedAgentCard`

The public card advertises extended-card support and the optional
`urn:signet:operation-discovery:v1` extension. A paired caller sends a signed
JSON-RPC request with a fresh ID. Signet returns a private, wallet-signed card
with the eligible operation versions, input schemas and advisory access hints.
The signature binds the wallet, caller, exact request digest and expiry (up to
60 seconds). The verifier tolerates up to 30 seconds of future issuance skew while enforcing the signed expiry. The client verifies these bindings and the task-selected endpoint
before offering actions. Every invocation checks the current grant, including
revocation, limits and step-up requirements. Discovery does not consume quota.

The owner reads and replaces the explicit listings with `GET` and `PUT /api/v1/agents/{did}/operation-listings`. A replacement emits `agent.operation_listings_updated`. Active eligible grants can also make operations visible. [Discovery contract and examples](../proposals/authenticated-a2a-operation-discovery.md)

Installing a manifest pack is an owner action. Installation creates zero listings and zero grants. Subsequent discovery uses the same caller-specific filtering and invocation checks each operation against its own grant. [Pack installation decision](../decisions/0014-manifest-pack-installation.md)

## 5. Browser-Mediated Connect (`Owner Control API :8091`)

1. On the authenticated Connect click, the app creates a fresh session challenge and serializes `{ wallet_did, app_origin, account_label, account_id_hash, challenge, callback_url }` once as UTF-8 JSON. Both owner endpoints accept the envelope `{ "proof_jws": "...", "payload_json": "<exact JSON string>" }`. Sign the bytes of that string with the generic proof from §3 (including its 120-second lifetime cap). The signature binds those bytes, including whitespace, before payload parsing. The wallet checks both the signed audience and payload wallet DID. The callback must share the signed app origin.
2. Owner UI calls `POST /api/v1/connect/inspect` to resolve & verify Bob’s `did:webvh` and display `(app_origin, bob_agent_did, account_label)`. Inspection is repeatable and consumes neither nonce. Confirmation atomically records the proof nonce and the agent-scoped challenge alongside the connection. Re-signing a used challenge fails.
3. On owner tap, Owner UI calls `POST /api/v1/connect/confirm`, pinning Bob’s `did:webvh` with `(app_origin, account_label)` and returning `connect_proof` (`typ: "signet-connect-proof+jwt"`) signed by the wallet over `(iss: wallet_did, wallet_scid, aud: bob_agent_did, app_origin, account_id_hash, challenge, card_sha256, iat, exp)`.
4. The app verifies wallet history, card, wallet signature, expiry, SCID, card hash, agent audience, origin, account hash, and outstanding one-time browser-session challenge before accepting the callback. Connecting creates zero grants.
