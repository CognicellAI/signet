# Signet

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Status: Pre-1.0 (0.3.1)](https://img.shields.io/badge/status-pre--1.0%20(0.3.1)-orange.svg)](CHANGELOG.md)

[**signetlock.dev**](https://signetlock.dev/) · [Playground](https://signetlock.dev/playground/) · [Technical manual](https://cognicellai.github.io/signet/) · [Videos](https://cognicellai.github.io/signet/videos/)

[Run the manual locally](website/README.md) · [Where Signet fits](docs/comparing-approaches.md) · [Core Engine](docs/architecture/core-engine.md) · [v3 A2A Proposal](docs/v3-a2a-wallet-agent-proposal.md) · [A2A 1.0 Wire Contract](docs/contracts/a2a-v1.md) · [Executive Summary](docs/executive-summary.md) · [Stakeholders](docs/stakeholders.md) · [ADRs](docs/decisions/README.md) · [Delegated Use Contract](delegated-use.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

**An owner-controlled A2A 1.0 Wallet Agent: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy.**

An owner should be able to say, “This external agent—even one operated by someone else—may perform these exact operations, within these call, spend, and time limits, and ask my device before doing anything sensitive.” The agent can run anywhere. The wallet can run in the cloud, on a home server, on a phone, or backed by dedicated hardware. The owner can narrow limits, approve in one tap, revoke permission instantly, or move the wallet to another host or domain while retaining cryptographic continuity.

**Upgrading from 0.2 or an earlier schema?** Preserve the old wallet and passphrase. Start a fresh wallet, reconnect accounts, review packs and reissue grants. See the [0.3.0 changes](CHANGELOG.md#030---2026-12-14) and [Owner Companion](sdk/owner/README.md).

## Watch a wallet govern a call

https://github.com/user-attachments/assets/65eafed7-f9b2-4387-844c-28f5cdc3acee

*Anatomy of a bounded call* — one A2A 1.0 invocation followed at the protocol layer: `did:webvh` identities, RFC 9421 content-bound proofs over exact bytes, grant checks in the earlier Rego implementation (0.3 uses embedded Cedar), reserve-before-dispatch metering, projected responses, idempotent retries, the deterministic 403, and the 5-Ws audit trail. Every fragment verbatim from a recorded wallet trace. A 64-second overview for decision makers lives on the [videos page](https://cognicellai.github.io/signet/videos/).

Signet v3 pairs **one lightweight deterministic Rust core (`signet`, zero LLM in the trust path, best-effort minimal footprint)** with **one strict A2A 1.0 JSON-RPC surface** (`/.well-known/agent-card.json` + `/a2a`), **content-bound request proofs (`RFC 9421` + `RFC 9530` `Content-Digest` as the primary profile per [ADR-0015](docs/decisions/0015-rfc9421-http-message-signatures.md), plus `request-proof+jwt`)**, **one pluggable `CapabilityAdapter` seam**, and **stateless 5-Ws OpenTelemetry observability ([ADR-0008](docs/decisions/0008-wallet-security-observability.md))**:

- **`WalletExecuted` adapters** (e.g., `stripe.refund.create.v1`, `github.issue.comment.v1`): the wallet constructs the upstream HTTP request from scratch from validated typed inputs, injects the owner's credential only at dispatch through a hardened SSRF-safe `EgressClient`, tracks cumulative budgets atomically, and returns only allowlisted output fields.
- **`TargetEnforced` adapters** (e.g., `s3.presign.get.v1`): the wallet mints a short-lived cryptographic capability (such as a 60-second pure-Rust AWS SigV4 presigned URL) enforced mathematically by the downstream provider or verifier, redacting expired artifacts without silent re-minting.

New wallets start with no provider operations. Install a reviewed pack before connecting an account. See the [provider boundary and upgrade notes](docs/decisions/0023-provider-packs-only.md). The [manifest guide](packs/README.md) covers installation, provider authorization, GitHub REST operations, and OAuth-backed Linear MCP operations. Agents invoke the wallet directly over signed A2A. [Verified create, approval, read and app handoff](docs/operations/acceptance.md#declarative-manifests-on-main)

[Registry development imports](docs/operations/development-registry.md) require a fresh development wallet and an independent bundle digest.

## Where Signet fits

Several architectural patterns keep raw credentials out of AI agents. Signet focuses on **owner-controlled custody and deterministic cross-org delegation** over open standards:

| Pattern | Representative projects | Primary boundary | How Signet differs |
| --- | --- | --- | --- |
| Builder-owned tool hubs | Composio, Arcade, Nango | Agent vendor's cloud holds end-user OAuth tokens | Custody, policy, and revocation stay under the **account owner's** control; any external agent negotiates over A2A `v1.0.0` + `did:webvh` |
| Enterprise IAM & IdP federation | Okta XAA, Auth0 for AI Agents, Keycard, Descope | Shared corporate IdP governing workforce or first-party agents | Cross-org delegation with **no shared IdP**, plus typed spend/budget caps and business idempotency on coarse APIs |
| Local credential proxies | Infisical Agent Vault, OneCLI | Local `HTTPS_PROXY` hiding keys from your own sandboxed coding agent | Public-facing A2A `v1.0.0` + RFC 9421 + `did:webvh` for external third-party agents, constructing bounded upstream requests from typed schemas |
| Gateways & DID custody *(complementary)* | Agentgateway, Affinidi Agent Gateway, OpenVTC VTA | Egress governance or external DID key custody | Designed to **interoperate** with Signet (egress signing gateways on the caller side; VTA/HSM behind `CustodyBackend`) |

See [Comparing agent authorization approaches](docs/comparing-approaches.md) for tradeoffs and when a simpler local proxy or enterprise IdP is a better fit.

## Quick start

1. **See a real wallet enforce bounds locally:** Follow the [Quickstart](docs/manual/wallet-owners/quickstart.md) to install `signet` and run `one-file.py` — narrow an agent’s request from 3 links to 2, watch it get a 60-second signed link (with the AWS secret staying in the wallet), see `payroll.csv` denied out of bounds, and see the 3rd call stopped at quota.
2. **Connect a real account and agent:** Follow the [Setup guide](docs/manual/wallet-owners/setup.md) to create `~/.signet/wallet`, install and inspect a pack, seal a real credential, and connect a local or remote agent.

<details>
<summary>Develop and verify from source</summary>

```bash
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo build --release --locked --bin signet
uv run --script scripts/verify-wire.py
```

</details>

Try the [FinBrief weekly close demo](examples/finbrief/README.md) for browser Connect, recurring approval, direct S3 retrieval, independent revocation across two customers, and OTLP collector verification (`examples/finbrief/tests/observability.py`), or run the [Python SDK 5-minute quickstart](sdk/python/README.md) for a standalone local caller, Google ADK toolset, and native `a2a-sdk` 1.0 interop.

[Weekly report workflow diagram](docs/architecture/weekly-report-workflow.html)

## Architecture at a glance

[System context](docs/architecture/c4-context.md) · [Containers](docs/architecture/c4-containers.md) · [Manifest pack lifecycle](docs/architecture/c4-dynamic-manifest-pack.md) · [Approval and task handoff](docs/architecture/c4-dynamic-credential-use.md)

- **Layer 1 (`PolicyStore`, `CustodyBackend`):** SQLite policy state, pack receipts, manifest digest pins, and per-agent operation listings + `age`-encrypted `LocalCustody` (with zeroization and pluggable hardware/VTA seam).
- **Layer 2 (`WalletService` / `TaskEngine`, `CapabilityRegistry`, `TelemetrySink`):** Transport-agnostic orchestration, unified A2A 1.0 `Task` state machine (`SUBMITTED` → `AUTH_REQUIRED` → `WORKING` → `COMPLETED` / `REJECTED`), reserve-before-dispatch `(iss, request_id)` business idempotency, hardened `EgressClient`, and non-blocking two-tier 5-Ws OTLP/HTTP JSON + OpenMetrics observability (W3C `traceparent`, optional `--audit-checkpoints`, zero secrets/URLs/raw payloads, and zero long-term audit storage in SQLite).
- **Layer 3 (`a2a.rs`, `owner.rs`):**
  - **Public Agent Surface (`:8090`):** `/.well-known/did.json`, `/.well-known/did.jsonl`, DID-signed `/.well-known/agent-card.json` (`minimal` or `full` skill visibility), and strict A2A 1.0 JSON-RPC `/a2a` (`GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`) authenticated with RFC 9421 + RFC 9530 `Content-Digest` headers or `Authorization: Bearer <request-proof+jwt>`.
  - [Signed decisions over untrusted bridges](docs/contracts/signed-decisions.md) covers restricted loopback access, approver enrollment, receipt verification and migration.
  - **Headless Owner Control API (`owner.sock`, optional explicit loopback TCP):** Bearer + `Host`/CSRF-guarded `/api/v1/*` (packs, accounts, OAuth 2.1 PKCE, pairing, `/agents/{did}/operation-listings`, grants, approvals), SSE `/api/v1/events`, recent connection story `/api/v1/events/recent`, OpenMetrics `/api/v1/metrics`, and browser-mediated Connect inspection & confirmation (`/api/v1/connect/inspect`, `/api/v1/connect/confirm`).
- **Caller SDK & Runtime Adapters (`sdk/python/`, `adapters/`):** Standalone [`signet-client`](sdk/python/README.md) Python package (`CardVerifier` backed by `signet-core`, in-process `LocalKeySigner`, `HttpProofSigner`, and `A2aTransport` gateway seam) plus adapters for [Google ADK](adapters/google_adk/signet_adk/__init__.py) and [LangChain](adapters/langchain/signet_peer/__init__.py).

[Wallet authorization policies](docs/operations/wallet-policy.md) use one embedded Cedar decision for grants, restrictions and approvals. An optional AuthZEN veto runs only after local approval. See [ADR-0019](docs/decisions/0019-authoritative-pdp.md).

[Manifest packs](docs/operations/manifest-packs.md) support authenticated batch import, publisher-signed installation on stopped or running wallets, and bounded list output projection.

Architecture decisions and their tradeoffs are recorded as [ADRs](docs/decisions/README.md).

## Docker & Container Usage

A minimal distroless-style runtime container (`debian:bookworm-slim`, non-root user `65532:65532`) is defined in [`Dockerfile`](Dockerfile) and published to GitHub Container Registry on `main` and release tags:

```bash
docker pull ghcr.io/cognicellai/signet:0.3.1
# Or build locally:
# docker build -t signet .
docker run --rm ghcr.io/cognicellai/signet:0.3.1 --help
```

## Security & License

- **Security:** See [`SECURITY.md`](SECURITY.md) for private vulnerability reporting and Signet's threat model.
- **License:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option, by CognicellAI.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
