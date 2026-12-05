# Signet

[Core Engine](docs/architecture/core-engine.md) · [v3 A2A Proposal](docs/v3-a2a-wallet-agent-proposal.md) · [A2A 1.0 Wire Contract](docs/contracts/a2a-v1.md) · [Executive Summary](docs/executive-summary.md) · [ADRs](docs/decisions/README.md) · [Delegated Use Contract](delegated-use.md)

**An owner-controlled A2A 1.0 Wallet Agent: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy.**

An owner should be able to say, “This external agent—even one operated by someone else—may perform these exact operations, within these call, spend, and time limits, and ask my device before doing anything sensitive.” The agent can run anywhere. The wallet can run in the cloud, on a home server, on a phone, or backed by dedicated hardware. The owner can narrow limits, approve in one tap, revoke permission instantly, or move the wallet to another host or domain while retaining cryptographic continuity.

Signet v3 pairs **one lightweight deterministic Rust core (`signet-core`, zero LLM in the trust path, `<10 MB` best-effort binary target)** with **one strict A2A 1.0 JSON-RPC surface** (`/.well-known/agent-card.json` + `/a2a`), **one Signet-agnostic `request-proof+jwt` contract**, **one pluggable `CapabilityAdapter` seam**, and **stateless 5-Ws OpenTelemetry observability ([ADR-0008](docs/decisions/0008-wallet-security-observability.md))**:

- **`WalletExecuted` adapters** (e.g., `stripe.refund.create.v1`, `github.issue.comment.v1`): the wallet constructs the upstream HTTP request from scratch from validated typed inputs, injects the owner's credential only at dispatch through a hardened SSRF-safe `EgressClient`, tracks cumulative budgets atomically, and returns only allowlisted output fields.
- **`TargetEnforced` adapters** (e.g., `s3.presign.get.v1`): the wallet mints a short-lived cryptographic capability (such as a 60-second pure-Rust AWS SigV4 presigned URL) enforced mathematically by the downstream provider or verifier, redacting expired artifacts without silent re-minting.

## Quick start (local build & verify)

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
python3 scripts/verify-wire.py
```

Try the [FinBrief weekly close demo](examples/finbrief/README.md) for browser Connect, recurring approval, direct S3 retrieval, independent revocation across two customers, and OTLP collector verification (`examples/finbrief/tests/observability.py`).

## Architecture at a glance

- **Layer 1 (`PolicyStore`, `CustodyBackend`):** 5-table SQLite default (`settings`, `agents`, `grants`, `tasks`, `nonces`) + `age`-encrypted `LocalCustody` (with zeroization and pluggable hardware/VTA seam).
- **Layer 2 (`WalletService` / `TaskEngine`, `CapabilityRegistry`, `TelemetrySink`):** Transport-agnostic orchestration, unified A2A 1.0 `Task` state machine (`SUBMITTED` → `AUTH_REQUIRED` → `WORKING` → `COMPLETED` / `REJECTED`), reserve-before-dispatch `(iss, request_id)` business idempotency, hardened `EgressClient`, and non-blocking two-tier 5-Ws OTLP/HTTP JSON + OpenMetrics observability (W3C `traceparent`, optional `--audit-checkpoints`, zero secrets/URLs/raw payloads, and zero long-term audit storage in SQLite).
- **Layer 3 (`a2a.rs`, `owner.rs`):**
  - **Public Agent Surface (`:8090`):** `/.well-known/did.json`, `/.well-known/did.jsonl`, DID-signed `/.well-known/agent-card.json` (`minimal` or `full` skill visibility), and strict A2A 1.0 JSON-RPC `/a2a` (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`).
  - **Headless Owner Control API (`127.0.0.1:8091`):** Loopback Bearer + `Host`/CSRF-guarded `/api/v1/*`, SSE `/api/v1/events`, recent connection story `/api/v1/events/recent`, OpenMetrics `/api/v1/metrics`, and browser-mediated Connect inspection & confirmation (`/api/v1/connect/inspect`, `/api/v1/connect/confirm`).

## Roadmap (Proposed)

- **Try an imported read operation:** [Read one private GitHub issue’s state](examples/github-issue-state/README.md) uses an OpenAPI-derived GET, an origin-bound bearer token and an exact one-use grant.
- **Declarative 3rd-party capability proxying ([ADR-0009](docs/decisions/0009-declarative-capability-manifests.md) · [Proposal](docs/proposals/declarative-third-party-capability-proxying.md)):** Generic `HttpAuth` (`bearer`, `header_key`, `basic`, `oauth2`) + hash-pinned `CapabilityManifest`s compiled offline from OpenAPI 3.x and upstream MCP `tools/list` snapshots (`signet-import`), retiring compiled vendor adapters while keeping protocol crypto primitives in Rust.
- **Pluggable PEP/PDP authorization boundary ([ADR-0010](docs/decisions/0010-pluggable-pep-pdp-boundary.md) · [Proposal](docs/proposals/pluggable-pep-pdp-policy-engine.md)):** `PolicyDecisionPoint` trait separating stateful SQLite enforcement (PEP) from narrow-only rule overlays (`LocalGrantPdp`, built-in OpenID AuthZEN 1.0, and feature-gated embedded Rego/Cedar).
