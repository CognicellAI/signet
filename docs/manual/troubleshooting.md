---
title: Troubleshoot a wallet request
---
Start with the `wallet_did`, `agent_did`, `request_id`, and `task_id` (if created). For multi-user apps, confirm the binding in app state belongs to the user who initiated the request.

## Common failures & error codes

| Symptom / Error | Likely Cause & What to Check |
| --- | --- |
| `401 / -32001` (`invalid or expired request proof`) | Check `Authorization: Bearer <jws>` (exact raw HTTP POST bytes hashed into `content_sha256`), `aud == current wallet_did`, `purpose == "request-integrity"`, `exp - iat <= 120s`, clock skew (`±30s`), and unique `jti`. |
| `401 / -32001` with `dual_authentication` | The request sent `Authorization` **and** RFC 9421 `Signature`/`Signature-Input` headers. Send exactly one proof profile. |
| `401 / -32001` with `malformed_signature_input` / `malformed_signature` / `unsupported_covered_components` / `unsupported_signature_alg` / `invalid_nonce` | An RFC 9421 header failed the strict profile: keep one label per header, cover exactly `content-digest` + `a2a-target-did` (optional `@method`), use `alg` `ed25519`/`ecdsa-p256-sha256`, `tag="request-integrity"`, a 64-byte signature, and a `nonce` of 16–128 URL-safe chars. Build `@signature-params` by serializing the parsed inner list and its parameters in their received order. |
| `401 / -32001` with `malformed_content_digest` / `digest_mismatch` | `Content-Digest` must be a single `sha-256=:<std-base64>:` member over the exact raw POST body; recompute after any re-serialization. |
| `401 / -32001` with `malformed_target_did` / `audience_mismatch` | `A2A-Target-DID` is missing or does not equal this wallet's current `did:webvh` (e.g. after a domain migration). |
| `403 / -32001` (`access denied`) | Agent is not paired (`connect/confirm`), was disconnected, or `Host` header is missing from `--allowed-host`. |
| `403 / -32001` (`grant_revoked`, `grant_expired`, `grant_quota_exhausted`, `grant_budget_exceeded`, `pinned_kid_mismatch`, `manifest_drift`) | Grant is inactive/exhausted, the caller rotated to an unpinned `kid`, or the installed manifest digest does not match the grant's `manifest_sha256`. |
| `403 / -32001` (`pdp_timeout`, `authzen_evaluation_failed`, `rego_evaluation_failed`, `pdp_obligation_exceeded`, or custom `reason_code`) | A wallet Rego rule or remote AuthZEN PDP denied the call, timed out (>2s), returned an undefined decision or unknown obligation, or a `max_limit_calls` / `max_budget_amount` ceiling was reached. Check `GET /api/v1/events/recent?category=policy`. |
| `409 / -32010` (`request_id reused with different content`) | A new `args` or `op` was sent under an already-used `request_id`. Keep `request_id` identical only for exact retries; allocate a fresh `request_id` for new requests. |
| `400 / -32602` (`SendMessage requires a structured JSON DataPart`) | A chat wrapper sent a `TextPart` instead of Signet's JSON `DataPart` (`{"data": {...}}`), or passed an out-of-range/fractional float (`1.5`) for an `integer` field. |
| `400 / -32004` on `SubscribeToTask` | Task is already terminal (`COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`). Call `GetTask` instead. |
| `429 / -32029` | IP rate limit (120 req/10s), denial cooldown, or `> 5` pending `TASK_STATE_AUTH_REQUIRED` tasks for this agent. |
| Agent sees an empty catalog on `GetExtendedAgentCard` | Confirm pairing, check `GET /api/v1/agents/{did}/operation-listings`, and verify the operation is `discovery_safe` (`input_schema` has no literal `enum`s and description `<= 256` chars). |
| `TASK_STATE_FAILED` with `outcome_unknown` | The request reached the upstream provider, then errored/timed out or failed output schema validation. Signet kept the call/budget reservation—reconcile at the provider before sending a new `request_id`. |
| Artifact returns `{"expired": true}` | A `TargetEnforced` link passed `artifact_expires_at`. Signet never silently re-mints on `GetTask`; submit a new `request_id`. |
| Signed pack install fails (`400` / `409`) | Verify `--publisher` / `expected_publisher` matches `pack.json`, `version` is not a downgrade, `--history-dir` has `<sha256(did)>.jsonl` (if configured), and total manifests `<= 128`. |

To trace one request end-to-end, correlate `trace_id`, `task_id`, `request_id`, and `decision_id` in `GET /api/v1/events/recent` or your OTLP collector. A link-issuance trace proves the wallet minted a link; check the storage provider's logs to see whether it was redeemed.
