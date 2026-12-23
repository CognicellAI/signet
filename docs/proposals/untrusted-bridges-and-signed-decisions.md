# Untrusted bridges, engine-verified decisions, and wallet-signed receipts

**Proposed · Implementation-ready draft · 23 December 2026** · [North Star](../narrative/north-star.md) · [Core Engine](../architecture/core-engine.md) · [Authoritative PDP](../decisions/0019-authoritative-pdp.md) · [Observability](../decisions/0008-wallet-security-observability.md)

**Implementation note.** The [wire contract and deployment checks](../contracts/signed-decisions.md) define the implemented profile. Revocations additionally bind wallet_epoch. Reviews are minted on demand for operations with explicit safe displays. See the [conformance tests](../../tests/support/bridge.rs).

## Owner story

> I want to connect a chat bridge, a menu bar app, a mobile companion, or an external coordination service to my Signet wallet so I can approve or revoke agent actions from wherever I am—without ever trusting that bridge or coordinator with my wallet’s admin authority, my approval display, my decision verification, or my audit evidence.

Today, any external bridge or connector (`bridge/signet-bridge`, `bridge/menubar`, or a third-party coordination service) must hold the wallet’s single loopback `owner.token` (`src/owner.rs`). That pulls the bridge inside the Trusted Computing Base (TCB) in four ways:

1. **Unrestricted owner privilege:** `owner.token` authorizes every route on `:8091`—account deletion, OAuth setup, Cedar policy mutation, pack installation, and settings.
2. **Sensitive data disclosure:** Existing `OwnerTask` responses embed `TaskRecord` (`src/policy.rs:296`), which can contain raw task payloads, `credential_handle`, and live execution `artifact` values (such as a usable 60-second S3 presigned URL, `src/providers/s3.rs:165`).
3. **Unsigned approval & unauthenticated review requests:** `:8091` trusts whoever presents `owner.token` on `approve`/`deny`/`revoke`, and does not sign the review request itself—leaving an external approver unable to verify that transaction details genuinely came from the wallet.
4. **No durable wallet-signed receipts & ambiguous revocation retry:** OTLP telemetry (`ADR-0008`, `src/telemetry.rs`) is intentionally best-effort and lossy under queue pressure, and retrying `POST /api/v1/grants/{id}/revoke` after a lost acknowledgement returns the same `400` error (`"grant is unknown or already revoked"`, `src/owner.rs:780`) as a nonexistent grant.

## Architectural invariant: Untrusted coordination

> **Untrusted coordination.** Any external system may transport an approval request, decision, or receipt. Signet independently establishes its authenticity, scope, freshness, and applicability. Compromise or replacement of a coordinator cannot grant authority, widen permissions, disclose protected capabilities, or invalidate the owner’s ability to enforce and recover their wallet.

### Explicit trust classification

| Component | Trust classification |
|---|---|
| **`signet` engine** | Authoritative root of trust (custody, policy, verification, accounting, receipts) |
| **Owner’s local administrative client** (holding `owner.token`) | Privileged and trusted for wallet administration |
| **Independent approver client** (CLI / native / hardware app) | Trusted by owner for transaction presentation and consent capture |
| **Enrolled approver key** | Delegated decision authority bounded by engine-enforced scope |
| **Bridge / connector process** (holding `bridge` token) | **Untrusted transport** |
| **External coordinator / Cloud / Chat / ITSM** | **Untrusted coordinator & transport** |
| **Calling agent** | **Untrusted principal** |

### Scope & non-goals

- **Zero cloud or vendor coupling:** Every primitive below is generic and benefits `bridge/signet-bridge`, `bridge/menubar`, mobile companions, ITSM adapters, and any external coordinator equally.
- **No new public listeners:** All routes live on the existing loopback Owner Control API (`src/owner.rs`), keeping `Host` and anti-CSRF (`Origin` / `Sec-Fetch-Site`) guards intact.
- **Strict v1 remote decision scope:** Bridge-delivered signed decisions cover **only** `approve` (single-invocation step-up on an **existing standing grant**, `{}` with zero limit overrides—preserving `StandingGrantOverrides`), `deny`, and `revoke`. Account/OAuth setup, Cedar authoring, pack installs, settings, approver enrollment, and **new-grant creation / credential selection / narrowing** remain strictly on the local `owner.token` path.

---

## Decision: Four generic engine primitives

Signet owns the complete **three-message cryptographic lifecycle of consent**, carried over **scoped, data-restricted bridge transport**:

| Message | Signed by | Establishes |
|---|---|---|
| **`ApprovalRequest`** (`signet.approval.request.v1`) | **Signet (`did:webvh`)** | What the wallet is asking the owner to authorize (with fresh challenge) |
| **`DecisionEnvelope`** (`signet.task.decision.v1`) / **`RevocationEnvelope`** (`signet.grant.revoke.v1`) | **Enrolled Approver Key** | What the owner authorized (bound to `ApprovalRequest` challenge & digest) |
| **`DecisionReceipt`** (`signet.decision.receipt.v1`) | **Signet (`did:webvh`)** | What the wallet accepted, enforced, and observed |

---

### Primitive 1 — Scoped bridge tokens & allowlisted data projections

Preserve `owner.token` unchanged for local administration. Add owner-managed **restricted bridge tokens** stored hashed (SHA-256) in `policy.sqlite` and verified in constant time in `src/owner.rs` `guard`.

**Management routes (full `owner.token` only):**
- `POST /api/v1/bridge-tokens` — Create a named token (`{ "label": "edge-connector" }`); returns raw secret once (`token_id`, `token`, `created_at`).
- `GET /api/v1/bridge-tokens` — List token metadata (`token_id`, `label`, `created_at`, `last_used_at`, `revoked_at`). Never returns raw secrets.
- `DELETE /api/v1/bridge-tokens/{id}` — Immediately revoke a bridge token.

**Route allowlist + dedicated allowlisted projections for `bridge` tokens:**

Every administrative route (`/accounts*`, `/oauth*`, `/policies*`, `/packs*`, `/settings`, `/connect*`, `/authorization/*`, `/agents/{did}/disconnect`, `/agents/{did}/operation-listings`, `/bridge-tokens*`, `/approvers*`) returns **`403 Forbidden`** to any `bridge` token.

Critically, **bridge tokens never receive raw `OwnerTask` / `TaskRecord` structs.** Signet constructs dedicated allowlisted projections that **omit `artifact`, `credential_handle`, raw `payload`, secrets, and unallowlisted provider data**:

| Route | Bridge response projection | Explicitly excluded |
|---|---|---|
| `GET /api/v1/wallet` | `BridgeWalletView` (`wallet_did`, `wallet_scid`, `wallet_version_id`, `wallet_epoch`, `status`) | Local paths, settings, PDP credentials |
| `GET /api/v1/tasks` · `GET /api/v1/tasks/{id}` *(new)* | `BridgeTaskView` (`task_id`, `state`, `action`, `op`, `grant_id`, `agent_did`, `request_digest`, `approval_current`, `approval_summary`, `outcome_unknown`, `created_at`, `expires_at`, `approval_request_jws` when pending) | **`artifact` (e.g. S3 presigned URLs)**, **`credential_handle`**, raw `payload`, raw provider errors |
| `GET /api/v1/grants` | `BridgeGrantView` (`grant_id`, `grant_version`, `agent_did`, `op`, `target_summary`, `limit_calls`, `used_calls`, `budget_max`, `used_budget`, `expires_at`, `revoked_at`, `artifact_exposure_until`) | `credential_handle`, raw secret/network pins |
| `GET /api/v1/agents` | `BridgeAgentView` (`agent_did`, `app_origin`, `account_label`, `connected_at`) | Internal auth state |
| `GET /api/v1/events` · `GET /api/v1/events/recent` | `BridgeEvent` (explicitly allowlisted event metadata + `task_id`/`grant_id`) | Artifacts, raw arguments, account secrets |
| `POST /api/v1/tasks/{id}/approve` · `deny` | `BridgeDecisionResponse` (`task_id`, `task_state`, `outcome_unknown`, `receipt`) | Execution `artifact` |
| `POST /api/v1/grants/{id}/revoke` | `BridgeRevokeResponse` (`status`, `grant_id`, `revoked_at`, `artifact_exposure_until`, `receipt`) | Internal account data |

#### OS-level deployment isolation contract

Because `signet` writes `owner.token` into its wallet directory (`src/main.rs:553`), production deployments **must** isolate the bridge/connector process at the operating-system or container level (dedicated service account, separate container, or filesystem sandbox) so the bridge process cannot read:
- `owner.token`
- `wallet.age`
- `policy.sqlite`
- Wallet signing keys or administrative config

Without OS isolation, a scoped bridge token protects against a compromised remote coordinator, while a compromised local bridge could still escalate by reading `owner.token` from disk.

---

### Primitive 2 — Wallet-signed `ApprovalRequest` (`signet.approval.request.v1`)

Whenever a task enters `STATE_AUTH_REQUIRED` under an existing standing grant, `signet` mints and signs a compact JWS (`signet.approval.request.v1`) via `CustodyBackend` using the wallet’s `did:webvh` signing key (and exposes it on `BridgeTaskView` / `OwnerTask` as `approval_request_jws`):

```json
{
  "type": "signet.approval.request.v1",
  "review_id": "revw_01J...",
  "wallet_scid": "<immutable wallet SCID>",
  "wallet_did": "did:webvh:...",
  "wallet_version_id": "<current did:webvh log version_id>",
  "agent_did": "did:webvh:...",
  "app_origin": "https://agent.example",
  "task_id": "tsk_01J...",
  "grant_id": "grt_01J...",
  "grant_version": 3,
  "policy_snapshot_digest": "<current compiled Cedar snapshot SHA-256>",
  "op": "stripe.refund.create.v1",
  "request_digest": "<task.request_digest (normalized business payload SHA-256)>",
  "approval_summary": { "target": "ch_123", "amount_cents": 4000, "currency": "usd" },
  "summary_sha256": "<SHA-256 of canonical approval_summary>",
  "challenge": "<256-bit CSPRNG base64url challenge>",
  "iat": 1766500000,
  "exp": 1766500300
}
```

- **Why this matters:** An independently distributed approver client verifies the wallet’s `did:webvh` signature on `ApprovalRequest`, renders the wallet-authenticated `approval_summary` directly to the owner, and binds its `DecisionEnvelope` to `review_id` and `challenge`.
- **Fresh WebAuthn challenge:** `challenge` provides a wallet-originated cryptographic challenge (`W3C WebAuthn §13.4.3`) so a compromised coordinator cannot substitute or replay a browser challenge.
- **Invalidation:** Any grant revocation, grant revision change, or Cedar policy snapshot change invalidates outstanding `review_id`s (`approval_current == false`).

---

### Primitive 3 — Approver enrollment & engine-verified signed envelopes

**Enrollment routes (full `owner.token` only):**
- `POST /api/v1/approvers` — Enroll a trusted approver public key:
  ```json
  {
    "approver_id": "owner-yubikey-1",
    "profile": "ed25519",
    "public_key_jwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." },
    "allowed_actions": ["approve", "deny", "revoke"],
    "scope": null
  }
  ```
  - **v1 profiles:**
    - `ed25519`: compact JWS (`alg == "EdDSA"`, RFC 7515 / JWK RFC 7517).
    - `webauthn`: pinned COSE public key + `rp_id` + `origin` allowlist; verifies WebAuthn `authenticatorData` (`rpIdHash`, `UP`, optional `UV`), `clientDataJSON` (`type == "webauthn.get"`, allowed `origin`, `challenge == base64url(sha256(canonical_envelope_bytes))`), and signature—explicitly distinct from raw JWS signing inputs.
  - **Extensible `scope` slot (future-ready):** `null` in v1 means wallet-wide within `allowed_actions`; reserves a clean structured field for per-operation, per-grant, per-agent, monetary-ceiling, or Cedar-evaluated organizational approver roles (Finance approves refunds, Engineering approves releases, Security revokes) without breaking the enrollment schema.
- `GET /api/v1/approvers` — List enrolled approvers.
- `DELETE /api/v1/approvers/{approver_id}` — Immediately revoke an approver key.

#### Canonical `DecisionEnvelope` (`signet.task.decision.v1`)

```json
{
  "type": "signet.task.decision.v1",
  "wallet_scid": "<immutable wallet SCID>",
  "wallet_did": "did:webvh:...",
  "review_id": "revw_01J...",
  "challenge": "<from ApprovalRequest>",
  "task_id": "tsk_01J...",
  "grant_id": "grt_01J...",
  "request_digest": "<from ApprovalRequest / task>",
  "summary_sha256": "<from ApprovalRequest>",
  "decision": "approve",
  "approver_id": "owner-yubikey-1",
  "jti": "dec_01J...",
  "iat": 1766500020,
  "exp": 1766500300
}
```

#### Canonical `RevocationEnvelope` (`signet.grant.revoke.v1`)

```json
{
  "type": "signet.grant.revoke.v1",
  "wallet_epoch": "<current wallet installation epoch>",
  "wallet_scid": "<immutable wallet SCID>",
  "wallet_did": "did:webvh:...",
  "grant_id": "grt_01J...",
  "approver_id": "owner-yubikey-1",
  "jti": "rev_01J...",
  "iat": 1766500020,
  "exp": 1766500320
}
```

#### Verification rules inside `signet` (fail-closed, under single-writer lock)

1. **No unsigned bridge mutations:** `approve`, `deny`, and `revoke` on a `bridge` token without a valid signed envelope return `401`/`403`.
2. **Identity & scope:** `wallet_scid` matches this wallet’s immutable `SCID`; `approver_id` exists, is unrevoked, permits the action, and satisfies any configured `scope`.
3. **Cryptographic check:** Verify `ed25519` JWS (`EdDSA` only; reject `none` and all other `alg` values) or `webauthn` assertion against the pinned key.
4. **Freshness:** Require `iat <= now + clock_skew`, `exp > now`, `exp - iat <= MAX_ENVELOPE_TTL_SECS` (`300s`).
5. **Exact review & task binding (for `approve` / `deny`):**
   - `task_id` matches path and is in `STATE_AUTH_REQUIRED`.
   - `review_id` and `challenge` match the active, unexpired `ApprovalRequest` for `task_id`.
   - For `approve` via `bridge`: require `task.grant_id.is_some()` (reject `jit_grant` creation with `403`), exact `grant_id`, `request_digest`, `summary_sha256`, and `approval_current == true`.
   - Retain unconditional `StandingGrantOverrides` rejection and post-approval Cedar + AuthZEN recheck.

> **Trusted display honesty note:** Engine verification proves an enrolled approver key signed the exact wallet-issued `ApprovalRequest` (`review_id`, `challenge`, `request_digest`, `summary_sha256`). It cannot prevent a compromised remote web frontend from lying on screen before invoking a browser Passkey prompt. Compromise-resistant "What You See Is What You Sign" requires an independently distributed, owner-controlled approver client that verifies `ApprovalRequest`’s `did:webvh` signature and renders `approval_summary` directly before signing.

---

### Primitive 4 — Replay vs. idempotent retry, idempotent revocation, and recoverable wallet-signed receipts

#### Wallet-signed `DecisionReceipt` (`signet.decision.receipt.v1`)

Every accepted `approve`, `deny`, or `revoke` (via `owner.token` or `bridge` token) produces a compact JWS signed by `CustodyBackend` using the wallet’s `did:webvh` key:

```json
{
  "type": "signet.decision.receipt.v1",
  "receipt_id": "rcp_01J...",
  "wallet_scid": "<immutable wallet SCID>",
  "wallet_did": "did:webvh:...",
  "wallet_version_id": "<current did:webvh log version_id>",
  "action": "task.approved",
  "task_id": "tsk_01J...",
  "grant_id": "grt_01J...",
  "grant_version": 3,
  "request_digest": "<normalized business payload SHA-256>",
  "review_id": "revw_01J...",
  "approver_id": "owner-yubikey-1",
  "decision_jti": "dec_01J...",
  "task_state": "TASK_STATE_COMPLETED",
  "outcome_unknown": false,
  "artifact_exposure_until": null,
  "decided_at": 1766500042
}
```

- **Four distinct lifecycle events preserved:** `action` records authorization (`task.approved` / `task.denied` / `grant.revoked`); `task_state` and `outcome_unknown` honestly reflect execution outcome (`src/runtime.rs:1870`) without conflating authorization with downstream business completion.
- **Outstanding exposure disclosed:** `grant.revoked` receipts include `artifact_exposure_until` (max expiry of any already-issued `TargetEnforced` capability under that grant, e.g. up to 60s for S3, `src/providers/s3.rs:12`).

#### Mandatory bounded durability & Replay vs. Idempotency table

Persist `(approver_id, jti, envelope_sha256, receipt_jws, expires_at)` in a bounded `decision_receipts` SQLite table (default recovery retention window, e.g., `24h`, pruned automatically—long-term archival stays external per `ADR-0008`). This resolves the replay-vs-idempotency conflict cleanly and guarantees receipt recovery across crashes or dropped bridge responses:

| Situation | Engine behavior |
|---|---|
| First valid `DecisionEnvelope` / `RevocationEnvelope` | Execute once, commit state + signed `DecisionReceipt`, return `200 OK` + receipt |
| **Identical authenticated retry** (same `approver_id`, same `jti`, identical `envelope_sha256`) within recovery window | **Do not re-execute**; return `200 OK` with the **original persisted `DecisionReceipt`** |
| Same `(approver_id, jti)` with **different** `envelope_sha256` | Reject fail-closed (`409 Conflict`, `replayed_jti_mismatch`) |
| Fresh valid `RevocationEnvelope` for an **already-revoked** grant | Return `200 OK` `{ "status": "already_revoked", "grant_id", "revoked_at", "artifact_exposure_until", "receipt" }` |
| `RevocationEnvelope` for an **unknown** grant ID | Return `404 Not Found` (`unknown_grant`) |

---

## Portability, backup, and handoff rules (North Star Axiom 5)

| Persisted state | Service Host Move (Case 5A) & Planned Handoff | Portable Domain Rename (Case 5B) | Ordinary Backup Restore |
|---|---|---|---|
| `approvers` (pinned public keys) | Exported & preserved | Exported & preserved (bound to immutable `wallet_scid`, not domain) | Exported; owner reviews enrolled approvers |
| `bridge_tokens` (hashed local tokens) | **Never exported** (re-issued on destination so old hosts/bridges are fenced immediately) | **Never exported** | **Never exported** |
| `decision_receipts` (bounded `jti` + receipts) | Exported & preserved (blocks replay of old queued commands & preserves recovery receipts) | Exported & preserved | Exported; expired rows pruned |
| Pending `ApprovalRequest` challenges | Invalidated on handoff/restore (fresh `ApprovalRequest` required on destination) | Invalidated | Invalidated |

---

## Implementation sequence (independent work packages)

| Phase | Deliverable | Independently testable gate |
|---|---|---|
| **S1** | Scoped `bridge` tokens + dedicated `Bridge*View` allowlisted projections (REST & SSE) | Hostile-bridge test confirms `403` on all admin routes and zero leakage of S3 `artifact` / `credential_handle` / raw `payload` |
| **S2** | Wallet-signed `ApprovalRequest` (`signet.approval.request.v1`) + `GET /api/v1/tasks/{id}` | Verifiable against `did.jsonl`; invalidated on grant/policy change |
| **S3** | Approver enrollment (`ed25519` + `webauthn`) & engine-verified `DecisionEnvelope` / `RevocationEnvelope` | Fail-closed matrix (forged sig, `alg: none`, wrong `wallet_scid`, stale `challenge`, `jit_grant` blocked, revoked approver) |
| **S4** | Idempotent revocation (`revoked` / `already_revoked` / `404`), replay-vs-idempotency table & bounded durable `DecisionReceipt`s | Crash/restart recovery test + identical-retry returns original receipt + `outcome_unknown` & `artifact_exposure_until` checks |
| **S5** | Portability Cases 5A/5B (`tests/wallet.rs`), OS isolation runbook & zero-telemetry-leakage tests | Old `bridge_tokens` rejected after handoff; old queued envelopes blocked; zero raw tokens/proofs/artifacts in OTel |
