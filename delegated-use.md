# Delegated credential use (v3 · A2A 1.0 Wallet Agent)

**v3 Contract (`v3-a2a`) · For agent-host, wallet, adapter, and manifest implementers.** [v3 Proposal](docs/v3-a2a-wallet-agent-proposal.md) · [A2A 1.0 Wire Contract](docs/contracts/a2a-v1.md) · [ADR-0007](docs/decisions/0007-a2a-wallet-agent-architecture.md)

## 1. Identity model (`did:webvh`)

All Signet wallets and external agents identify themselves using **`did:webvh`** (`did:webvh:<SCID>:<domain>[:path]`). Signet wallets initialize with `portable: true` and `nextKeyHashes` pre-rotation enabled so host or domain migrations remain cryptographically verifiable to connected agents even if an old host disappears.

### Mandatory `did:webvh` verification rules

1. **Algorithms (AGS + hardware parity):** Wallets MUST verify both **`EdDSA` (Ed25519)** and **`ES256` (NIST P-256)** `Multikey` verification methods referenced under `authentication` or `assertionMethod`. Path-based `did:webvh` URLs (such as `https://example.com/identity/<id>/did.jsonl`) MUST resolve cleanly.
2. **Monotonic log pinning:** Upon Connect and on every verified refresh, the wallet MUST persist `(did, scid, last_version_id, active_auth_keys, deactivated, pre_rotation, portable)` in `PolicyStore`. Any fetched `did.jsonl` that rolls back, forks, or alters history MUST be rejected.
3. **Cache-first resolution & rotation:** Verify proofs offline against pinned keys within cache TTL (`300s`). Trigger refresh on cache expiry, on an **unknown `kid`** (seamless key rotation), or before approving a pending task. Record `pre_rotation` status as advisory posture metadata without rejecting valid agents that omit `nextKeyHashes`.
4. **SSRF and DoS hardening:** The `did:webvh` HTTP fetcher MUST use `HostPolicy::PublicOnly` / guarded DNS resolution blocking loopback, RFC 1918, link-local, multicast, and metadata IP ranges; disallow unverified TLS and redirects; enforce short timeouts; and cap `did.jsonl` size (`1 MiB`) and entry count (`512`).
5. **Portability (`Service Host Move` & `Portable Domain Rename`):**
   - *Service Host Move:* `wallet_did` and `wallet_scid` remain unchanged; `did.jsonl` updates the A2A `service` endpoint and rotates keys.
   - *Portable Domain Rename:* `wallet_did` changes to the new domain while **`wallet_scid` remains immutable** and `did.jsonl` chains from genesis with `alsoKnownAs: [old_did]` and pre-rotated update keys. Internal grants bind to `wallet_scid`; after rename, `settings.wallet_did` updates and incoming `aud` addressed to the old DID is rejected. Untrusted-host exit additionally requires rotating upstream provider secrets.

## 2. Browser-mediated Connect & authorization

1. **Wallet setup:** Owner initializes a wallet (`portable: true`, `nextKeyHashes`), connects provider credentials in `CustodyBackend`, and sets `agent_card_visibility` (`minimal` default or `full`).
2. **Browser-mediated, account-bound Connect:**
   - Initiated from the caller’s authenticated browser session in the third-party application (e.g. `alice@acme.com` on `https://app.bob.example`).
   - Caller resolves the wallet’s `did:webvh` and verifies the DID-signed A2A 1.0 Agent Card (`/.well-known/agent-card.json`).
   - Connect uses the same exact-byte request-integrity proof as A2A. Inspection verifies without writing. Confirmation atomically consumes both agent-scoped nonces and pins the agent.
   - Owner reviews verified `app_origin`, `agent_did`, and exact `account_label` in their authenticated Signet Wallet UI (`/api/v1/connect/inspect` → `/api/v1/connect/confirm`), pinning `agent_did` and returning a short-lived `connect_proof` back through the initiating browser session.
   - Unconnected callers on public `/a2a` are rejected immediately with `403` and never create approval queue spam.
3. **Grants (`PolicyStore`):** Grants are bound to `(wallet_scid, agent_did, credential_handle, op, target_json)`, enforcing each finite ceiling (`limit_calls`, `budget_max`, `expires_at`), optional `pinned_kid`, and `step_up` (`auto` vs. interactive approval).

## 3. Single wire proof contract (exact-body request integrity)

Every A2A 1.0 JSON-RPC request (`SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`) carries exactly **one** request proof, computed over the exact raw HTTP request body bytes and bound to the active wallet DID. Implementations accept two transport profiles and fail closed if both appear on one request:

**Profile `rfc9421` (primary; IETF RFC 9421 + RFC 9530):** `Signature-Input` / `Signature` with exactly one label, covered components `content-digest` + `a2a-target-did` (optional `@method`, nothing proxy-rewritten), `Content-Digest: sha-256=:<std-base64>:` over the exact raw body, `A2A-Target-DID` equal to the wallet DID, `alg` in `{"ed25519", "ecdsa-p256-sha256"}`, `keyid`, `tag: "request-integrity"`, single-use `nonce`, and `created`/`expires` (`expires - created <= 120s`, `±30s` skew). The RFC 9421 §2.5 signature base reproduces the header values plus `@signature-params` verbatim.

**Profile `request-proof+jwt` (bearer):** compact JWS in `Authorization: Bearer <jws>`:

- **Protected header:** `alg` in `{"EdDSA", "ES256"}`, `typ` in `{"request-proof+jwt", "ags-request-proof+jwt"}`, `kid`.
- **Claims (zero Signet-specific fields):** `iss` (agent DID), `aud` (active wallet DID), `purpose: "request-integrity"`, `content_sha256` (lowercase hex SHA-256 of the exact raw HTTP JSON-RPC request body bytes), `jti` (unique nonce), `iat`, `exp` (`exp - iat <= 120s`, `±30s` skew).

**Shared replay protection:** the nonce (`jti` or RFC 9421 `nonce`) is inserted atomically into `nonces` per `(iss, nonce)` until `exp + 30s`; duplicates fail closed in both profiles.

## 4. Unified `Task` engine, business idempotency & `CapabilityAdapter`

1. **Business idempotency (`request_id`):** `SendMessage` requires a stable `request_id` inside its JSON `DataPart`. `(iss, request_id)` is unique per `tasks` row:
   - Identical canonical request content returns the existing `Task` (including terminal failures) without re-execution or extra quota consumption.
   - Mutated content under the same `request_id` fails closed (`409 Conflict`).
2. **Authorization and reservation.** The local Cedar PDP requires one grant, selected explicitly or by a unique active match before scope and usage. It evaluates the owner permit with attached and wallet-wide restrictions. Only local allow reaches bound evaluation and any configured AuthZEN veto. A pending task reserves nothing. Confirmation is bound to the task, request digest, decision, grant revision, the full set of applicable policy revisions (including deferred bounds), evaluated rules and exact step-up IDs. Changed bindings invalidate consent. The writer verifies enrollment, key, grant and wallet epochs, usage version and exclusive deadlines before committing.
   Quota (`used_calls += 1`) and cumulative budget (`budget_spent += amount`) are reserved inside SQLite before network dispatch. When `supports_idempotency_key` is true, upstream `Idempotency-Key` is derived deterministically from `SHA-256(wallet_scid || iss || request_id)`.
   - Owners can narrow a new grant at approval. A step-up on a standing grant authorizes a single invocation under that grant’s current limits. The wallet rejects approval overrides on this path before reserving calls or spend.
   - Signet releases both reservations when it can establish that the authorized operation never left the wallet. Examples include a rejected preflight, a changed manifest, and credential preparation failure.
   - Once the provider call starts, an HTTP error, MCP tool error, timeout, or invalid result can leave its effect unknown. Signet records `TASK_STATE_FAILED` with reason `outcome_unknown`, retains both reservations, and returns the same task on an identical retry. Recovery of an interrupted working task follows the same rule. Reconcile the provider’s state before authorizing another attempt.
   - Grant events describe the approved scope. Invocation events identify the actual target using validated values from the adapter’s declared target fields. A grant covering multiple charges can therefore omit a charge reference while each refund task identifies its charge.
3. **Universal `CapabilityAdapter` enforcement boundaries:**
   - **`WalletExecuted`:** Adapter constructs the upstream HTTP request from scratch against a built-in or owner-pinned HTTPS origin via `EgressClient` (no proxy, no redirects, guarded DNS), injects credentials at dispatch, and returns strictly allowlisted output fields (stripping PII and upstream headers).
   - **`TargetEnforced { max_ttl_secs }`:** Wallet performs pure local cryptography (e.g., AWS S3 SigV4 presigned GET) bounded by `min(grant_remaining, max_ttl_secs, max_artifact_ttl)`. Owner UI states that issued artifacts remain active until expiry. After `artifact_expires_at`, `GetTask` and retries redact the expired artifact (`artifact.expired: true`) and never silently re-mint.
4. **Unified A2A 1.0 `Task` states:** `TASK_STATE_SUBMITTED`, `TASK_STATE_AUTH_REQUIRED`, `TASK_STATE_WORKING`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`.

## 5. Required conformance evidence

| Test | Pass condition |
|---|---|
| Strict A2A 1.0 & `a2a` CLI interop | Independent A2A 1.0 client verifies DID-signed Agent Card, `SendMessage`, `GetTask`, `CancelTask`, and `SubscribeToTask`. |
| `EdDSA` + `ES256` & AGS proof parity | Both `request-proof+jwt` (`EdDSA`/`ES256`) and `ags-request-proof+jwt` (`EdDSA`, path-based `did:webvh`, `#authentication`) verify identically; body mutation fails `content_sha256`. |
| RFC 9421 + RFC 9530 profile | `Signature-Input`/`Signature` over `content-digest` + `a2a-target-did` verifies for `ed25519` and `ecdsa-p256-sha256`; tampered body, wrong `A2A-Target-DID`, replayed `nonce`, unsupported covered components, and dual `Authorization`+`Signature` all fail closed. |
| Browser Connect CSRF & spam defense | Simultaneous Connect attempts bind strictly to verified `app_origin` + `account_label`; unconnected `/a2a` calls fail `403` with zero pending tasks. |
| Standing authority | Review the exact grant, immutable source, pins, usage, dependencies and affected pending tasks. Confirm the digest once under the writer lock. A stale review or failed insert commits nothing. Revoke directly. |
| Preview parity | Compare both snapshots with the same normalized arguments and time. No approval, remote veto, reservation, live decision event or dispatch occurs. An unattached successor leaves the active sibling in force. |
| Pending usage change | Recheck a standing invocation against the local PDP when listing approvals. After a second invocation consumes budget, withdraw an unaffordable approval while keeping an affordable one available. When the final call is consumed, withdraw both. Confirming a stale task cannot dispatch. |
| Grant review | JIT invocation records every matching approval revision before confirmation. Grant-only review enforces hard denials on both proposed and owner-selected scope without dispatch. |
| Remote confirmation | An unavailable veto service leaves an unexpired task pending with zero reservations. Reconfirmation repeats authorization. An explicit veto cancels the task and exposes its reason only to the owner. |
| Policy history and custody | Stored history and applicable rules have no fixed count limit. With more than 16 active rules, a later denial still prevents reservation and dispatch. Deleting one unreferenced revision preserves historical pins. Administrative writes fail after custody release. |
| Policy deadlines and denials | An approval at its deadline is expired. Rebinding, a new restriction or a changed key cannot reuse stale consent. Concurrent confirmations dispatch at most once. A standing-grant denial and an existing-task retry can return while another transaction holds the task store's writer lock. |
| Business idempotency & cumulative budget | Retrying a lost response with fresh `jti` and same `request_id` recovers the original task with zero Stripe double-refund; mutated `request_id` fails `409`; cumulative `budget_max` blocks over-budget split calls. |
| `TargetEnforced` expiry redaction | Expired S3 presigned URL returns `artifact.expired: true` with URL omitted; new `request_id` required to mint again (respecting `limit_calls` and revocation). |
| Portability (Case 5A & Case 5B) | Service Move (same DID) and Portable Domain Rename (`did:webvh` rename, immutable `wallet_scid`, dead old host) both preserve active/revoked grants, reject old DID `aud`, and block source issuance. |
| Restored dependencies | Inactive native grant history remains verifiable after an offline manifest replacement. Restore checks the pinned AuthZEN endpoint even with discovery disabled. A failed connection prevents activation. |
| Simulation parity | Supplied grant operations and manifest pins are independent of the action. Malformed revocation and revision values fail validation. |
| Multi-owner isolation | Two connected owners (Alice & Carol) against one shared agent DID: cross-wallet calls fail `aud` check, and each owner's tasks/grants/artifacts remain strictly isolated. |
| Declarative grant and transfer | Changing the installed manifest or either SQLite pin prevents dispatch. Backup restores reviewed definitions with revoked grants. The stdio bridge signs the same wallet A2A request and uses the same approval and budget rules. |
| Relative paths and batches | A terminal path binding reaches the provider with its validated spelling. Cedar checks every record with its index and count. A disallowed or invalid last row prevents the entire dispatch. Order and duplicates survive a successful dispatch. |
| HTTP response contracts | A pinned empty response returns only acknowledgement and observed status. A status or body mismatch after dispatch retains the charge and records `outcome_unknown`. Replaying the same request cannot repeat the write. |
| Manifest pack installation | The owner can atomically install multiple reviewed operations during a signed invocation. Installation creates zero grants and zero listings. An existing grant retains its approved manifest digest across pack upgrades and restarts. |
| Failed write accounting | A pre-dispatch failure releases both the call and spend. A dispatched write with an ambiguous result consumes both. Same-ID retries return the original task, and a fresh request cannot reuse a consumed single-use grant. |
| Private provider access | An owner-reviewed HTTPS connection requires exact DNS and origin pins. Probes carry no credentials. Missing or revoked approval blocks dispatch without consuming quota. Verify ordinary restart, stale review rejection and fresh approval after transfer. |
| Provider authorization | Owner-initiated OAuth checks the resource, issuer, state, and PKCE verifier. Concurrent requests share a refresh and custody persists its rotated token before sending the provider request. |
| Pinned MCP output | Only a result conforming to the installed schema is projected. Tool errors, unapproved text fallbacks, resource links, and catalog notifications cannot become artifacts. |

## Standing delegation conformance

[ADR-0021](docs/decisions/0021-standing-delegation.md) requires explicit nullable ceilings on every grant and signed request for new authority. A null metered budget, null call ceiling and null expiry each require separate consent. Accounting continues until revoked or another bound stops the operation. A pending approval always expires.

Run `cargo test --test wallet standing_` for signed consent, replay, grant-only issuance and revocation. Run `cargo test --lib owner_travel` for all metered combinations, `cargo test --lib standing_usage` for arithmetic boundaries and `cargo test --test wallet portability_service` for handoff, rename and backup recovery. The [acceptance matrix](docs/proposals/standing-delegation.md#acceptance-before-release) also requires a disposable consumer exercise before release.

| Consent or execution boundary | Required result |
|---|---|
| Target review | Reject duplicate keys in inline and file targets. Require the signed target unless the adapter proves containment. Exercise both grant-only and just-in-time approval. |
| Owner review | Waiting at the prompt never extends the displayed expiry. Unattended reuse requires an explicit owner choice. |
| Changed identity or account | A new agent document version invalidates pending consent even when the key ID is unchanged. Disconnecting a credential cancels pending requests that could select it. Reconnecting cannot revive them. |
| Dispatch after preparation | Expiry, revocation or policy changes prevent the next effect. Release the call and spend if no operation started. Keep both after a partial dispatch. |
| Artifact signing | Recompute the remaining finite lifetime at the signing timestamp after custody waits. Reject expired authority and clock rollback. |

## Untrusted coordination conformance

Follow the [signed decision contract](docs/contracts/signed-decisions.md). Run the [bridge cases](tests/support/bridge.rs) for scoped access, live stream withdrawal, authenticated display, key and policy changes, interrupted dispatch, identical retry, exposure, restore and both transfer modes. The collector case in [wallet tests](tests/wallet.rs) checks token, proof, receipt and artifact exclusion.

## Protected owner conformance

A protected local session may inspect, prepare, simulate, deny and revoke. It cannot grant authority or approve a task on its own. The [owner signing contract](docs/contracts/signed-decisions.md#protected-wallets) distinguishes owner changes from delegated task approval. A relay never receives an Owner Key or a local session token.

Run `cargo test --locked --test wallet owner_protection` and `cargo test --locked --test owner_cli owner_enrollment`. In the [owner SDK tests](sdk/owner/tests/test_live.py), run `test_protected_owner_journey` with SIGNET_BIN set to the built executable. The disposable fixture uses local signing and synthetic credentials. Check refusal before signing, usage after approval and denial, revocation before exhaustion and JIT consent. Independent sandbox reconciliation remains a separate acceptance check.
