# Changelog

All notable changes to Signet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0 while in `0.x`).

## [Unreleased]

### Added

- Generic bridge token lifecycle CLI (`signet bridge create|list|describe|revoke`) over the existing `/api/v1/bridge-tokens` owner routes, with private `0600` noclobber `--out <FILE>` (or non-TTY piped `--token-stdout`) secret delivery, Owner Key consent via `--owner-sign-key` or verified clear-signing `--prepare` / `wallet sign-consent` / `--proof`, explicit handling of recovered replays without re-emitted secrets, metadata-only listing/inspection, and immediate local revocation without requiring the Owner Key.
- [ADR-0025](docs/decisions/0025-local-unix-socket-transports.md) formalizing Unix domain sockets as the permanent local management and isolated-bridge transport standard (`owner.sock` for local owner administration, deferred `--bridge-socket` outside the wallet directory for production-isolated connectors, and explicit `--owner` loopback TCP strictly as a non-default exception).
- Owner-authority protection (Proposal 34). `signet wallet create --owner-key <file>` enrolls an Owner Key (WebAuthn passkey or headless Ed25519 key) at creation, and `signet wallet reset-owner --owner-key <file> --yes` enrolls or recovers it offline on a stopped wallet. On a protected wallet, the local session token can read state, prepare and simulate drafts and trigger emergency `deny`/`revoke`, but every mutation that creates, expands, redirects or transfers authority requires a fresh Owner Key signature: authorization confirmation, grant creation through JIT and `request_grant` approvals, policy changes, pack installation, account and network changes, settings, agent pairing, discovery listings, approver enrollment and bridge token issuance. Ownership binds a monotonic generation that is cross-checked against a sealed copy inside the encrypted vault, offline recovery revokes active grants along with delegated approvers, bridge tokens and pending reviews, and Owner Key replacement requires offline recovery.

### Fixed

- Protected wallets block dispatch and restart after an interrupted account or network trust change. Offline owner reset preserves the last durable vault and invalidates outstanding authority.

- `signet invoke` reports wallet policy denials with exit code 5 and the request ID. Owners can use `signet activity list --request-id ID` to inspect the decision.
- The Owner Companion marks remaining calls and budget unavailable on revoked, expired and exhausted grants. Historical usage stays visible.

## [0.3.1] - 2026-12-21

### Upgrading

- Wallet schema 21 and archive format 4 are unchanged from 0.3.0. Keep the existing wallet directory and passphrase.
- Use the release chart for a digest-pinned image. When installing from the source chart, supply `--set-string image=ghcr.io/cognicellai/signet@sha256:<digest>` to avoid deploying an older wallet.

### Fixed

- `verify-pack` can verify private HTTPS accounts offline using a disposable wallet and a loopback mock. Live accounts still require owner approval.

### Added

- The container image includes `signet-import`. Run it with `--entrypoint signet-import` and check its version with `--version`.

## [0.3.0] - 2026-12-14

### Breaking changes
- This release uses policy schema 21 and archive format 4. Preserve older wallets, backups and passphrases separately. For incompatible stores, use a fresh wallet directory, reconnect accounts, review provider packs and issue new grants. There is no automatic migration.
- Embedded Cedar now evaluates grants and restrictions together. Rewrite previous Rego policies in Cedar and simulate them before authorizing access. AuthZEN can veto a local allow.
- Include `limit_calls`, `expires_at` and `budget_max` on grants. Signed grant requests require `requested_limit`, `requested_ttl_secs` and `requested_budget_max`. Use explicit JSON null for an absent limit or an inapplicable budget. Update clients and owner tools together.
- Rebuild affected provider packs and inspect their digests. Batch authorization checks each record, including the final row, before dispatch.

### Changed
- Owners can remove individual limits with separate acknowledgements. Standing access remains revocable and usage stays visible. Grant-only requests never dispatch an operation.
- Owners can author and simulate Cedar policies, inspect decision evidence and consent separately to unattended reuse.
- Declarative provider contracts support relative paths, bounded record batches, empty acknowledgements and projected JSON responses.
- The wallet rechecks authorization before dispatch and limits artifact lifetimes at signing. Owner approval digests use recursively sorted JSON keys.

### Added
- Owner Companion (`sdk/owner/`): loopback owner client, local web companion, and `signet-approve` CLI for approvals on any machine.
- Policy starter kit (`policies/library/`) with a read-only policy simulator and grant-target validation.
- External gateway Mode A (gateway-signed egress) acceptance documentation, field guides, and `scripts/gateway-check.py` conformance harness.
- Dual licensing (`MIT OR Apache-2.0`), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, Dependabot security alerts, and betterleaks secrets scanning (config + CI).
- GitHub Actions CI (`ci.yml`) and OCI container publishing workflow (`docker.yml` for `ghcr.io/cognicellai/signet`).

## [0.2.0] - 2026-12-07

### Added
- Deterministic `signet-core` Rust wallet agent with `did:webvh` identity, `age`-encrypted local custody, and SQLite policy state.
- Strict A2A `v1.0.0` JSON-RPC surface (`GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`) and browser-mediated Connect.
- RFC 9421 + RFC 9530 `Content-Digest` as the primary `/a2a` HTTP message signature profile alongside `request-proof+jwt` bearer proofs (`ADR-0015`).
- Pluggable `CapabilityAdapter` seam (`WalletExecuted` and `TargetEnforced` adapters, declarative REST/MCP manifests, `signet-import`, and signed manifest packs).
- Pluggable `PolicyDecisionPoint` (`RegorusPdp` embedded Rego and remote OpenID AuthZEN PDP).
- Stateless two-tier 5-Ws OTLP/HTTP JSON and OpenMetrics observability.
- Standalone Python client SDK (`sdk/python/`) and framework adapters (`adapters/google_adk/`, `adapters/langchain/`).
