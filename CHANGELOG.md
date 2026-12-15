# Changelog

All notable changes to Signet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0 while in `0.x`).

## [Unreleased]

## [0.3.0-rc.4] - 2026-12-14

### Breaking changes
- Wallet policy schema 20 requires a fresh wallet directory. Preserve existing stores and passphrases. No automatic migration is provided.
- Replace collection column sets and maxima with per-record Cedar policies. One required top-level array of closed records with explicit nonempty bounds is supported.

### Added
- Relative paths for terminal URL bindings and structured inputs, with strict ASCII segment validation.
- The local Cedar PDP checks every record with its zero-based index and total count. One disallowed item blocks the entire batch before dispatch.

## [0.3.0-rc.3] - 2026-12-14

### Added
- HTTP manifests can require an empty acknowledgement or projected JSON at explicit success statuses. Inspection and generated pack fixtures include these expectations. Existing JSON manifests continue to work.

## [0.3.0-rc.2] - 2026-12-14

### Breaking changes
- Schema 19 requires a fresh wallet directory for incompatible stores. Preserve older wallets separately. Signet refuses to reset them automatically.
- Cedar replaces Rego for local authorization. Grant and policy changes use the Owner API prepare and confirm flow. Update clients before testing.

### Changed
- A single local Cedar decision point evaluates grants, restrictions, approval requirements and execution bounds. An optional external check can veto local allows.
- Owners can review private provider network access for an exact origin and DNS binding.

### Fixed
- Grant reviews identify unattached restrictions, detect changed operation descriptions and reject inconsistent generated threshold units.
- Simulations preserve agent identity. Decision evidence distinguishes skipped rules and records both units. Pending approval actions reflect current quota and budget.

### Added
- Guided and native Cedar authoring, simulation and decision explanations in the Owner Companion, with the same review contract available to independent clients.
- TypeScript SDK, approval bridges, standalone MCP bridge and additional hosting and packaging options.

## [0.3.0-rc.1] - 2026-12-11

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
