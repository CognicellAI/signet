# Proposal: OpenTelemetry-Compatible Signet Observability, 5-Ws Security Audit & Connection Stories

> **Status:** Implemented ([ADR-0008](../decisions/0008-wallet-security-observability.md), `feat/otel-observability`)  
> **Date:** December 2026  
> **Repository:** `signet` (`feat/otel-observability`)  
> **Related:** [`AGENTS.md`](../../AGENTS.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [Core Engine Architecture](../architecture/core-engine.md) · [Security Observability Standards Review](../research/security-observability-standards.md) · [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [A2A 1.0 Wire Contract](../contracts/a2a-v1.md)

---

## 1. Executive Summary & Design Principles

Signet is an owner-controlled, lightweight single-binary (`~9.0 MB`, `<10 MB` best-effort target) `did:webvh` Wallet Agent. When running in compliance-sensitive or multi-agent environments (such as FinBrief behind an outbound gateway and delegated signer), owners and security investigators need complete **connection stories** and **5-Ws forensic accountability** (Who, What, When, Where, Why) across onboarding, grants, invocations, perimeter rejections, and `did:webvh` portability—without turning `policy.sqlite` into a long-term audit database.

Signet acts as a **stateless, standard OpenTelemetry (OTel) signal producer** paired with bounded in-memory ring buffers for the live Wallet UI, leaving long-term retention, indexing, and WORM archiving to downstream OTel/SIEM backends:

1. **Standard OTLP/HTTP JSON (`v1/traces`, `v1/logs`, `v1/metrics`) without heavy SDK bloat:**
   Pulling `opentelemetry-otlp` + `tonic` + `prost` gRPC adds ~8–15 MB to a stripped Rust binary and works against `AGENTS.md`’s lightweight single-binary goal. Implementing the official OTLP/HTTP JSON wire protocol directly over Signet’s existing `reqwest` + `serde_json` + `tokio::sync::mpsc` preserves full compatibility with OTel Collector, Grafana Alloy/Tempo/Loki/Prometheus, Datadog, Honeycomb, Splunk, and OCSF mappers inside a `9.0 MB` binary.
2. **Typed zero-secret redaction by construction (5-Ws without payload leakage):**
   All spans, logs, and metrics use strictly allowlisted structs and attribute keys (`AGENTS.md`). Credentials, raw `proof_jws` strings, `owner.token`, issued `presigned_url`s (and `X-Amz-Signature` query params), raw upstream payloads, and free-form argument bodies (such as GitHub comment text) are excluded by type construction. Non-secret cryptographic identifiers and digests (`caller_kid`, `proof_jti`, `content_sha256`, `canonical_request_digest`, `artifact_sha256`, `grant_version`) are captured so investigators can prove chain of custody without exposing usable secrets.
3. **Non-blocking bounded backpressure with custody flood protection:**
   Request paths enqueue telemetry via `mpsc::Sender::try_send`. Slow or unreachable downstream collectors never add latency to `/a2a` or `/api/v1/*`. **Critical/Custody** events use a dedicated export queue (`1024`) and UI ring (`500`) isolated from **Perimeter/Noise** traffic (`128`-event ring and separate queue) so an unauthenticated `:8090` flood cannot evict `grant.*`, `task.*`, or `wallet.*` records (NIST SP 800-53 AU-5).
4. **Loopback-only local pull surfaces:**
   Operational metrics (`GET /api/v1/metrics`) and recent connection-story events (`GET /api/v1/events/recent`) live exclusively on the authenticated loopback Owner Control API (`:8091`), never on the unauthenticated public A2A listener (`:8090`).

---

## 2. Standard OpenTelemetry Configuration Surface

Signet reads standard OTel environment variables (with CLI overrides on `signet-core serve`):

| Variable / Flag | Default | Status | Purpose |
|---|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `--otlp-endpoint` | unset (push disabled) | Implemented | Base OTLP/HTTP endpoint (e.g. `http://127.0.0.1:4318`), sending to `/v1/traces`, `/v1/logs`, `/v1/metrics`. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | `<base>/v1/traces` | Implemented | Optional per-signal override for traces. |
| `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | `<base>/v1/logs` | Implemented | Optional per-signal override for logs. |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | `<base>/v1/metrics` | Implemented | Optional per-signal override for metrics. |
| `OTEL_EXPORTER_OTLP_HEADERS` | unset | Implemented | Comma-separated `key=value` headers (URL-decoded per OTel spec) attached to OTLP requests (e.g. collector bearer tokens). |
| `OTEL_SERVICE_NAME` | `"signet-wallet"` | Implemented | OTel Resource `service.name`. |
| `OTEL_RESOURCE_ATTRIBUTES` | unset | Implemented | Comma-separated `k=v` merged into OTel Resource attributes alongside `service.version`, `service.instance.id`, and `signet.wallet_scid`. |
| `SIGNET_LOG` / `--log-format` | `"text"` | Implemented | `"text"` or `"json"` (writes OTel-aligned structured JSON log lines to stdout for FluentBit/Vector/CloudWatch). |
| `SIGNET_AUDIT_CHECKPOINTS` / `--audit-checkpoints` | off | Implemented | Periodically signs CloudTrail-style `audit.checkpoint` JWS batches via `CustodyBackend::sign_jws` on the background exporter task. |

---

## 3. Signal Model, OTel SemConv & 5-Ws Taxonomy

### 3.1 Resource & W3C Trace Context (`POST /v1/traces`)
- **OTel Resource attributes:** `service.name`, `service.version`, `signet.wallet_scid`, plus `service.instance.id` (one UUID v4 generated per process boot, paired with monotonic `seq` on every log record as `(instance_id, seq)` per RFC 5848 `RSID`/`FMN`).
- **Inbound propagation:** Every request on `POST /a2a` and `/api/v1/*` parses an incoming `traceparent` header (`00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>`) when valid, or generates a fresh 128-bit `trace_id` and 64-bit `span_id`. Responses (including `401`/`403`/`429` perimeter rejections) echo `traceparent` so upstream callers (FinBrief, agent runtimes, gateways) correlate directly.
- **OTel SemConv alignment (per [standards review](../research/security-observability-standards.md)):**
  - **JSON-RPC spans (`signet.a2a.request`):** set `rpc.system.name = "jsonrpc"` (Stable), `jsonrpc.protocol.version = "2.0"`, `jsonrpc.request.id` (when non-null), `rpc.status_code` (string, e.g. `"-32602"`, replacing deprecated `rpc.jsonrpc.error_code`), and `rpc.method = "_OTHER"` + bounded `rpc.method_original` for unrecognized methods. Set `error.type` **only** when `outcome != "ok"`.
  - **HTTP ingress attributes:** record `http.request.method`, `http.response.status_code`, `server.address`, `server.port`, `network.peer.address`, and `client.address` at the HTTP layer (not on pure RPC semantics per SemConv #3488).
- **Root & child spans:**
  - `signet.a2a.request` → `signet.auth.verify`, `signet.policy.check`, `signet.provider.execute`
  - `signet.owner.connect.inspect` / `signet.owner.connect.confirm`
  - `signet.owner.grant.create` / `signet.owner.grant.revoke`
  - `signet.owner.task.approve` / `signet.owner.task.deny`
  - `signet.portability.migrate_service` / `signet.portability.migrate_domain` / `signet.portability.export` / `signet.portability.restore`

### 3.2 Structured Security & Connection-Story Logs (`POST /v1/logs`, JSON stdout, & Bounded Rings)
Every lifecycle and security event emits one typed `ConnectionEvent` mapped to an OTLP `LogRecord` (`timeUnixNano`, `severityNumber`, `severityText`, `eventName` [OTLP `logs.proto` field 12], `body`, `traceId`, `spanId`, `attributes`):

#### The 5 Ws + Chain of Custody (Implemented Allowlisted Fields)

| Dimension | Fields on `ConnectionEvent` / `AuditFields` |
|---|---|
| **WHO** | `wallet_did`, `wallet_scid`, `actor` (`"agent:<did>"` \| `"owner:loopback"` \| `"system:sweep"` \| `"perimeter"`), `agent_did`, `caller_kid`, `proof_typ`, `proof_purpose`, `proof_jti`, `app_origin`, `account_label` |
| **WHAT** | `category`, `event_type` (`eventName`), `op`, `provider`, `enforcement_boundary`, `credential_handle`, `target_ref` (allowlisted resource ID e.g. `s3://bucket/key`, `github:issue:owner/repo#1`, `stripe:charge:ch_...`—zero query strings or comment bodies), `content_sha256`, `canonical_request_digest`, `artifact_sha256`, `provider_status`, `grant_id`, `task_id`, `context_id`, `request_id`, `a2a_message_id`, `used_calls`, `limit_calls`, `step_up`, `budget_spent`, `budget_max`, `budget_unit`, `revoked_grants` |
| **WHEN** | `occurred_at`, `occurred_utc`, `occurred_unix_ns`, `duration_ms`, `proof_exp`, `grant_expires_at`, `artifact_expires_at` |
| **WHERE** | `surface` (`"a2a"` \| `"owner"` \| `"cli"`), `trace_id`, `span_id`, `network.peer.address`, `client.address`, `server.address`, `server.port`, `csrf_origin`, `old_did`, `new_did`, `old_version_id`, `new_version_id` |
| **WHY** | `outcome`, `decision`, `reason_code`, `grant_version`, `pinned_kid`, granular proof reasons (`audience_mismatch`, `purpose_rejected`, `digest_mismatch`, `malformed_digest`, `invalid_jti`, `proof_expired_or_skewed`), `RateLimited` codes (`denial_cooldown`, `pending_tasks_limit`), `error.type` (on failures only) |
| **SEQUENCE & ATTESTATION** | `(instance_id, seq)`, optional `--audit-checkpoints` (`audit.checkpoint` JWS in `checkpoint_jws` signed by `CustodyBackend::sign_jws`) |

#### Event Taxonomy & Priority Tiers

| Tier | Category | Event Types (`eventName`) | Status |
|---|---|---|---|
| **Critical / Custody** (`500`-event UI ring, dedicated queue) | `connect` | `connect.inspected`, `connect.confirmed`, `connect.rejected`, `agent.disconnected` | Implemented |
| **Critical / Custody** | `account` | `account.connected`, `account.disconnected`, `account.connect_failed` | Implemented |
| **Critical / Custody** | `agent` | `agent.did_refreshed`, `agent.deactivated`, `agent.cooldown_triggered` | Implemented |
| **Critical / Custody** | `grant` | `grant.created`, `grant.revoked`, `grant.create_rejected`, `grant.revoke_failed` | Implemented |
| **Critical / Custody** | `task` | `task.auth_required`, `task.approved`, `task.denied`, `task.canceled`, `task.completed`, `task.failed`, `task.idempotent_replay`, `task.expired_view`, `task.expired`, `task.approval_rejected` | Implemented |
| **Critical / Custody** | `a2a` (authenticated) | `a2a.policy_denied`, `a2a.conflict` | Implemented |
| **Critical / Custody** | `portability` | `wallet.migrated_service`, `wallet.migrated_domain`, `wallet.exported_backup`, `wallet.exported_handoff`, `wallet.restored_backup`, `wallet.restored_handoff` | Implemented |
| **Critical / Custody** | `audit` | `audit.checkpoint` (signed JWS batch digest when `--audit-checkpoints` is enabled) | Implemented |
| **Perimeter / Noise** (separate `128`-event ring & queue) | `a2a` / `owner` | `a2a.auth_rejected`, `a2a.rate_limited`, `a2a.host_rejected`, `a2a.timeout`, `a2a.protocol_rejected`, `owner.csrf_blocked`, `owner.auth_rejected` | Implemented |

### 3.3 Metrics (`POST /v1/metrics` OTLP + `GET /api/v1/metrics` OpenMetrics)
Lock-free atomic counters & latency histogram exported both via OTLP/HTTP JSON (`Sum` / `Histogram`) and OpenMetrics text (`text/plain; version=0.0.4` on `GET /api/v1/metrics`):
- `signet_a2a_requests_total{method,outcome,reason}`
- `signet_auth_failures_total{surface,reason}` (`surface`: `"a2a"`, `"a2a_guard"`, `"connect"`, `"owner"`)
- `signet_grant_decisions_total{op,decision}`
- `signet_task_transitions_total{state,op}`
- `signet_provider_executions_total{provider,op,outcome}`
- `signet_request_duration_ms` (bucketed histogram: `1, 5, 10, 25, 50, 100, 250, 1000, +Inf`) *(optional OTel SemConv `rpc.server.call.duration` in seconds deferred)*
- `signet_telemetry_dropped_total{tier="critical"|"perimeter"}` & `signet_telemetry_export_errors_total`

---

## 4. Short-Term Local Connection Story API & Wallet UI

- **`GET /api/v1/events/recent`** (authenticated Owner Control API `:8091`):
  Optional query parameters `?agent_did=...&category=...&limit=...` returning newest-first sanitized connection-story records from the bounded in-memory rings.
- **FinBrief Wallet UI (`examples/finbrief/web.py`):**
  Renders a **"Connection story"** timeline card with `data-event-type`, `data-trace-id`, and `data-span-id` attributes directly in Alice’s and Carol’s Signet Wallet UI, letting an owner trace onboarding, approval, S3 link issuance, revocation, and blocked attempts in real time.

---

## 5. Tamper-Evident Checkpoints (`--audit-checkpoints`) & Hardware Boundary

### 5.1 Signed Checkpoints (CloudTrail + RFC 5848 Pattern)
Rather than an unsigned in-memory `prev_event_sha256` hash chain (which cannot prove authenticity on a compromised host and breaks on bounded queue drops), `--audit-checkpoints` (or `SIGNET_AUDIT_CHECKPOINTS=1`) signs periodic batch digests:
- The background exporter hashes the canonical sequence batch `(seq_start..seq_end)` and calls `CustodyBackend::sign_jws("signet-audit-checkpoint+jwt", &claims)` asynchronously (never blocking `/a2a`).
- Claims include `iss` (`wallet_did`), `wallet_scid`, `instance_id`, `checkpoint_seq`, `seq_start`, `seq_end`, `event_count`, `batch_sha256`, `prev_checkpoint_sha256` (`null` on `checkpoint_seq == 1`), and `iat`.
- Any offline auditor holding the exported stream + `did.jsonl` can verify every historical checkpoint across `did:webvh` key rotations and domain migrations. Full RFC 9162 Merkle proofs and synchronous fail-closed disk WALs remain deferred.

### 5.2 Hardware / HSM / Ledger Boundary Note
- **HSM-backed `CustodyBackend` (PKCS#11 / OpenVTC VTA):** protects `did:webvh` signing keys, vault wrapping keys, and `audit.checkpoint` signing against offline disk theft, but does **not** prevent a compromised host OS from calling `inject_bearer` or bypassing host-side `PolicyStore`. Portability with non-exportable HSM keys relies on `did:webvh` pre-rotation (`nextKeyHashes`) rather than private-key export.
- **Ledger-style / TEE Hardware Signet:** `TargetEnforced` capabilities (`S3` SigV4, VPs, signed mandates), `did:webvh` identity, and owner `AUTH_REQUIRED` physical-tap approvals require zero outbound TLS from the device and map 1:1 to a stateless hardware signer emitting compact audit receipts to a host OTLP relay. Full `WalletExecuted` enforcement (Stripe/GitHub bearer injection) in hardware requires running `signet-core` (including `EgressClient` TLS) inside a networked hardware companion, Secure Enclave, or Confidential VM/TEE.

---

## 6. Verification & Acceptance Gates (Verified)

1. **OTLP/HTTP JSON Collector E2E (`tests/wallet.rs`):**
   - Verified `resourceSpans`, `resourceLogs` (`eventName`, `service.instance.id`), and `resourceMetrics` payloads across full connection stories, W3C `traceparent` propagation, perimeter rejections (`owner.csrf_blocked`, `owner.auth_rejected`, `a2a.host_rejected`, `a2a.rate_limited`), cooldowns, `--audit-checkpoints` verification across `did:webvh` key rotation and domain migration, and **zero secret/proof/URL leakage** (`cargo test --locked`: `11` integration tests + `3` telemetry unit tests passing).
2. **Backpressure, Flood Isolation & Collector Outage:**
   - Verified hung/unavailable OTLP collectors do not block `/a2a`, `signet_telemetry_export_errors_total` increments cleanly, and perimeter floods preserve critical custody capacity (`src/telemetry.rs` + `tests/wallet.rs`).
3. **OpenMetrics & Recent Events API:**
   - Verified `GET /api/v1/metrics`, `GET /api/v1/events/recent`, `traceparent` echo, and `401` enforcement (`examples/finbrief/tests/observability.py`).
4. **FinBrief Wallet UI & Binary Footprint:**
   - Verified `examples/finbrief/tests/observability.py` (with `examples/finbrief/tests/acceptance.cjs`), `cargo clippy --all-targets -- -D warnings`, and `cargo build --release --locked` (`9.0M` stripped binary, within `<10 MB` best-effort target).
