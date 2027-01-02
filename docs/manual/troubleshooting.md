---
title: Troubleshoot a wallet request
---
Before retrying a request that could change something, check whether the provider already acted. A missing reply alone can’t tell you that.

Collect the `wallet_did`, `agent_did`, `request_id` and, if the wallet created a task, its `task_id`. For multi-user apps, check that the wallet binding in your app belongs to the user who started the request.

## Before a request reaches the wallet

| What you see | First check |
| --- | --- |
| The terminal can’t find `signet` | Run `command -v signet` in this terminal. If you built from source, repeat the [PATH step](wallet-owners/quickstart.md#1-install-signet) from the checkout root. |
| The owner command can’t connect | Check the wallet is running. Compare `signet configure get` and the directory used at startup. For an explicit TCP listener on port 8091, try `signet --owner-url http://127.0.0.1:8091/api/v1 wallet status` on the wallet host. |
| The wallet shows a different DID | Stop before changing anything. Check the selected profile and `--dir`. Never create another wallet over the directory. |
| Pairing worked but discovery is empty | Ask the owner to check [operation listings](wallet-owners/accounts-and-access.md#3-pair-an-agent-and-set-discovery-listings) for this exact agent DID. |
| A change needs an owner signature | Check the [signing requirements](reference/owner-api.md#owner-authorization). Keep the private key with the owner. |
| Approval is pending | Match the task ID in [Approvals](wallet-owners/owner-companion.md). The caller should [follow the original task](app-developers/continuation.md) while the owner reviews it. |

## Common failures & error codes

For a failed proof, the caller generally sees `invalid or expired request proof` with a null RPC ID. Use the checks below to narrow down the cause.

| Symptom / Error | Likely Cause & What to Check |
| --- | --- |
| `401 / -32001` (`invalid or expired request proof`) | Check `Authorization: Bearer <jws>` (exact raw HTTP POST bytes hashed into `content_sha256`), `aud == current wallet_did`, `purpose == "request-integrity"`, `exp - iat <= 120s`, clock skew (`±30s`), and unique `jti`. |
| `401 / -32001` · two authentication profiles | The request sent `Authorization` **and** RFC 9421 `Signature`/`Signature-Input` headers. Send exactly one proof profile. |
| `401 / -32001` · signature fields | An RFC 9421 header failed the strict profile: keep one label per header, cover exactly `content-digest` + `a2a-target-did` (optional `@method`), use `alg` `ed25519`/`ecdsa-p256-sha256`, `tag="request-integrity"`, a 64-byte signature, and a `nonce` of 16–128 URL-safe chars. Build `@signature-params` by serializing the parsed inner list and its parameters in their received order. |
| `401 / -32001` · content digest | `Content-Digest` must be a single `sha-256=:<std-base64>:` member over the exact raw POST body; recompute after any re-serialization. |
| `401 / -32001` · target DID | `A2A-Target-DID` is missing or does not equal this wallet's current `did:webvh` (e.g. after a domain migration). |
| `403 / -32001` (`access denied`) | Agent is not paired (`connect/confirm`), was disconnected, or lacks access. |
| `403 disallowed Host header` | Compare the forwarded authority with `--allowed-host`. |
| Owner activity (`grant_revoked`, `grant_expired`, `grant_quota_exhausted`, `grant_budget_exceeded`, `pinned_kid_mismatch`, `manifest_drift`) | Grant is inactive/exhausted, the caller rotated to an unpinned `kid`, or the installed manifest digest does not match the grant's `manifest_sha256`. |
| `403 / -32001` (`policy_denied`) | The local grant or policy check failed, or a remote veto blocked dispatch. Check the owner decision, policy revisions, manifest pin and any AuthZEN response failure. |
| `409 / -32010` (`request_id reused with different content`) | A new `args` or `op` was sent under an already-used `request_id`. Keep `request_id` identical only for exact retries; allocate a fresh `request_id` for new requests. |
| `400 / -32602` (`SendMessage requires a structured JSON DataPart`) | A chat wrapper sent a `TextPart` instead of Signet's JSON `DataPart` (`{"data": {...}}`), or passed an out-of-range/fractional float (`1.5`) for an `integer` field. |
| `400 / -32004` on `SubscribeToTask` | Task is already terminal (`COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`). Call `GetTask` instead. |
| `429 / -32029` | IP rate limit (120 req/10s), denial cooldown, or `> 5` pending `TASK_STATE_AUTH_REQUIRED` tasks for this agent. |
| Agent sees an empty catalog on `GetExtendedAgentCard` | Confirm pairing, an explicit listing or applicable grant, and the current pack admission. Legacy enum manifests need a reviewed pack reinstall. Check the DID service matches the signed endpoint. |
| `TASK_STATE_FAILED` with `outcome_unknown` | The request reached the upstream provider, then errored/timed out or failed output schema validation. Signet kept the call/budget reservation—reconcile at the provider before sending a new `request_id`. |
| Artifact returns `{"expired": true}` | A `TargetEnforced` link passed `artifact_expires_at`. Signet never silently re-mints on `GetTask`; submit a new `request_id`. |
| Signed pack install fails (`400` / `409`) | Verify `--publisher` / `expected_publisher` matches `pack.json`, `version` is not a downgrade, `--history-dir` has `<sha256(did)>.jsonl` (if configured), and total manifests `<= 128`. |

To follow one request, match `trace_id`, `task_id`, `request_id` and `decision_id` in `GET /api/v1/events/recent` or your OTLP collector.

For a download, the wallet trace can show that Signet issued a link. To find out whether anyone used it, check the storage provider’s logs.
