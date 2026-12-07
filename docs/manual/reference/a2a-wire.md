---
title: A2A 1.0 wire contract (:8090)
---
## Public endpoints

| Method & Path | Content-Type | Purpose |
| --- | --- | --- |
| `GET /.well-known/did.json` | `application/did+json` | Active `did:webvh` DID Document. |
| `GET /.well-known/did.jsonl` | `application/jsonl` | Verifiable `did:webvh` history (also served at path-scoped publication path if configured). |
| `GET /.well-known/agent-card.json` | `application/json` | DID-signed A2A 1.0 Agent Card (`minimal` or `full` skills, `max-age=60`). |
| `POST /a2a` | `application/json` or `application/a2a+json` | Strict A2A 1.0 JSON-RPC endpoint (**64 KiB** body cap, **40 s** non-streaming timeout, 120 req/10s/IP). |

Optional header: `A2A-Version: 1.0` (absent/empty, `"1.0"`, or `"1.0.0"` are accepted; other values return `-32009`).

## Request proof

Every `POST /a2a` call must carry a request-integrity proof computed over the **exact raw UTF-8 HTTP request body bytes** and bound to this wallet's DID. Signet accepts two transport profiles (never both at once — sending `Authorization` together with `Signature`/`Signature-Input` fails closed with `401`):

### Profile 1 (default): RFC 9421 HTTP Message Signatures + RFC 9530 `Content-Digest`

```http
POST /a2a HTTP/1.1
Content-Type: application/json
A2A-Version: 1.0
Content-Digest: sha-256=:<std-base64(SHA-256(exact_raw_body))>:
A2A-Target-DID: did:webvh:QmAlice...:alice-wallet.example
Signature-Input: sig1=("content-digest" "a2a-target-did");alg="ed25519";created=1796600000;expires=1796600120;keyid="did:webvh:QmBob...:bob.example#authentication";nonce="01J...";tag="request-integrity"
Signature: sig1=:<std-base64(raw_signature)>:
```

Strict profile rules:

- Exactly one signature label in each of `Signature-Input` and `Signature`, and the labels must match.
- Covered components: `content-digest` and `a2a-target-did` are **required**; `@method` is optional. Anything else (`@authority`, `@target-uri`, `@path`, per-component parameters, …) is rejected — the profile deliberately avoids proxy-rewritten components, so Cloudflare Tunnel, Tailscale Funnel, nginx, and Kubernetes Ingress never break verification.
- `Content-Digest` (RFC 9530): exactly one `sha-256` member as an RFC 8941 byte sequence over the exact raw body.
- `A2A-Target-DID`: single value equal to this wallet's active `did:webvh` (audience binding for `GetExtendedAgentCard`, `GetTask`, `CancelTask`, `SubscribeToTask`).
- `alg` — `ed25519` or `ecdsa-p256-sha256` (64-byte raw signatures); `keyid` — `<iss>#<fragment>` under `authentication`/`assertionMethod` of the connected caller DID.
- `tag` — must be `"request-integrity"`; `nonce` — single-use (`16..=128` `[A-Za-z0-9-_]`), replay-checked exactly like the bearer `jti`.
- `created`/`expires` — `1 <= expires - created <= 120` seconds (`±30s` clock skew).

### Profile 2: `Authorization: Bearer <compact_jws>`

- **Header:** `{"alg": "EdDSA" | "ES256", "typ": "request-proof+jwt" | "ags-request-proof+jwt", "kid": "<iss>#<fragment>"}` (legacy `SignetProof <jws>` prefix accepted)
- **Claims (`deny_unknown_fields`):**
  - `iss` — caller `did:webvh` (must be connected and active)
  - `aud` — exact active `wallet_did`
  - `purpose` — `"request-integrity"` (`"peer-onboarding"` is accepted on Connect inspect/confirm only, never on `/a2a`)
  - `content_sha256` — lowercase 64-char hex SHA-256 of exact raw HTTP body bytes
  - `jti` — single-use per-transmission nonce (`16..=128` `[A-Za-z0-9-_]`)
  - `iat`, `exp` — `1 <= exp - iat <= 120` seconds (`±30s` clock skew)

Both profiles resolve the caller's key through the same pinned `did:webvh` history and share the same single-use nonce store, lifetime bounds, and audit fields (`proof_typ` records `rfc9421` vs. the bearer `typ`).

## JSON-RPC 2.0 methods

| Method | `params` | Behavior |
| --- | --- | --- |
| `GetExtendedAgentCard` | `{}` (or omitted) | Returns a personalized, DID-signed `AgentCard` (`Cache-Control: private, no-store`) with `urn:signet:operation-discovery:v1` (`request_sha256`, `<= 60s` TTL, `operations` from `operation_listings` and active eligible grants). PDP-free; zero side effects. |
| `SendMessage` | `{"message": {"messageId": "...", "role": "ROLE_USER", "parts": [{"data": {...}}]}}` | Requires a JSON `DataPart` (`wallet_did`, `action`: `"invoke"` \| `"request_grant"`, `op`, `args`, optional `request_id`, `grant_id`, `jit_grant`). Normalizes safe binary64 whole-number floats (`±(2^53 - 1)`) for declared integer fields before hashing `canonical_request_digest`. Returns `{"task": <A2aTask>}`. |
| `SendStreamingMessage` | Same as `SendMessage` | SSE stream starting with `StreamResponse.task`; closes immediately on terminal states **or** `TASK_STATE_AUTH_REQUIRED`. |
| `GetTask` | `{"id": "<task_id>"}` | Returns caller's `<A2aTask>`; redacts expired `TargetEnforced` artifacts (`{"expired": true, ...}`). |
| `CancelTask` | `{"id": "<task_id>"}` | Cancels caller's `TASK_STATE_AUTH_REQUIRED` task (`TASK_STATE_CANCELED`). |
| `SubscribeToTask` | `{"id": "<task_id>"}` | SSE stream (`task`, `artifactUpdate`, `statusUpdate`) across `TASK_STATE_AUTH_REQUIRED` until terminal state; returns `-32004` if task is already terminal. |

## HTTP & JSON-RPC error codes

| HTTP | JSON-RPC Code | Cause |
| --- | --- | --- |
| `401` | `-32001` | Invalid, expired, or replayed proof; tampered body (`content_sha256` / `Content-Digest`); dual proof mechanisms (`Authorization` + `Signature`); malformed RFC 9421 headers (`duplicate_header`, `malformed_signature_input`, `malformed_signature`, `malformed_content_digest`, `malformed_target_did`, `unsupported_covered_components`, `unsupported_signature_alg`, `invalid_nonce`) (`id: null`). |
| `403` | `-32001` | Unconnected/deactivated agent, disallowed `Host`, `PolicyDenied` (`grant_revoked`, `grant_expired`, `grant_quota_exhausted`, `grant_budget_exceeded`, `pinned_kid_mismatch`, `manifest_drift`, `pdp_obligation_exceeded`, Rego/AuthZEN `reason_code`), or task owned by another DID. |
| `404` | `-32001` | Unknown `task_id` (`Task not found`). |
| `409` | `-32010` | `request_id` reused with mutated payload (`request_id reused with different content`). |
| `429` | `-32029` | IP rate limit, denial cooldown, or too many pending approval tasks (`> 5`). |
| `400` | `-32002` / `-32004` / `-32005` / `-32009` / `-32600..32602` / `-32700` | Invalid task transition (`-32002`), subscribe on terminal task (`-32004`), wrong `Content-Type` (`-32005`), unsupported `A2A-Version` (`-32009`), malformed JSON/RPC/params (`-32700`, `-32600..32602`). |
