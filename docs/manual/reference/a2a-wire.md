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

## Request proof (`Authorization: Bearer <compact_jws>`)

Every `POST /a2a` call must include a compact JWS computed over the **exact raw UTF-8 HTTP request body bytes** (Signet also accepts the legacy `SignetProof <jws>` prefix):

- **Protected header:** `{"alg": "EdDSA" | "ES256", "typ": "request-proof+jwt" | "ags-request-proof+jwt", "kid": "<iss>#<fragment>"}`
- **Claims (`deny_unknown_fields`):**
  - `iss` — caller `did:webvh` (must be connected and active)
  - `aud` — exact active `wallet_did`
  - `purpose` — `"request-integrity"` (`"peer-onboarding"` is accepted on Connect inspect/confirm only, never on `/a2a`)
  - `content_sha256` — lowercase 64-char hex SHA-256 of exact raw HTTP body bytes
  - `jti` — single-use per-transmission nonce (`16..=128` `[A-Za-z0-9-_]`)
  - `iat`, `exp` — `1 <= exp - iat <= 120` seconds (`±30s` clock skew)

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
| `401` | `-32001` | Invalid, expired, replayed (`jti`), or tampered (`content_sha256`) proof (`id: null`). |
| `403` | `-32001` | Unconnected/deactivated agent, disallowed `Host`, `PolicyDenied` (`grant_revoked`, `grant_expired`, `grant_quota_exhausted`, `grant_budget_exceeded`, `pinned_kid_mismatch`, `manifest_drift`, `pdp_obligation_exceeded`, Rego/AuthZEN `reason_code`), or task owned by another DID. |
| `404` | `-32001` | Unknown `task_id` (`Task not found`). |
| `409` | `-32010` | `request_id` reused with mutated payload (`request_id reused with different content`). |
| `429` | `-32029` | IP rate limit, denial cooldown, or too many pending approval tasks (`> 5`). |
| `400` | `-32002` / `-32004` / `-32005` / `-32009` / `-32600..32602` / `-32700` | Invalid task transition (`-32002`), subscribe on terminal task (`-32004`), wrong `Content-Type` (`-32005`), unsupported `A2A-Version` (`-32009`), malformed JSON/RPC/params (`-32700`, `-32600..32602`). |
