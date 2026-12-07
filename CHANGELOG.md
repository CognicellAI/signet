# Changelog

All notable changes to Signet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0 while in `0.x`).

## [Unreleased]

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
- Pluggable `CapabilityAdapter` seam (`WalletExecuted` and `TargetEnforced` adapters, declarative REST/MCP manifests, `signet-import`, and signed connector packs).
- Pluggable `PolicyDecisionPoint` (`RegorusPdp` embedded Rego and remote OpenID AuthZEN PDP).
- Stateless two-tier 5-Ws OTLP/HTTP JSON and OpenMetrics observability.
- Standalone Python client SDK (`sdk/python/`) and framework adapters (`adapters/google_adk/`, `adapters/langchain/`).
