# ADR-0003 · Package the MVP wallet as one Rust service with SQLite and local custody

**Proposed · 2 December 2026** *(Owner UI and custody/adapter seams refined by [ADR-0005](0005-api-driven-headless-architecture.md))*

## Context

[Gate 2](../../README.md#implementation-and-decision-gates) calls for one portable wallet, two real provider operations and two agent hosts. This record proposes concrete library and deployment choices for the first single-owner wallet. The [delegated-use contract](../../delegated-use.md) governs interoperability.

## Proposed stack

| Layer | Choice | Responsibility |
|---|---|---|
| Runtime and interfaces | Rust, Cargo, Tokio, Axum, official Rust MCP SDK (`rmcp`) | One wallet binary. Serve the agent-facing MCP endpoint over Streamable HTTP behind TLS. Serve the owner UI on a separate local listener. [Rust MCP SDK](https://github.com/modelcontextprotocol/rust-sdk) |
| Owner UI | Server-rendered HTML using Askama, ordinary HTML forms, authenticated owner session and CSRF protection | Connect accounts, pair an agent, approve and revoke grants, review receipts and approve an exact pending action. Access the local owner listener directly or through an authenticated tunnel for a remote dev instance. |
| Policy and persistence | Typed Rust grant checks, Serde, SQLite through SQLx with versioned migrations | Store DID pins, grants, revocations, quotas, pending approvals, replay IDs and receipts. Serialize grant decisions and replay consumption in a transaction. |
| Local custody | Passphrase-encrypted vault file using the Rust `age` library, behind `CustodyBackend` | Store wallet-owned software keys and provider credentials. Unlock locally. SQLite holds credential references. External signers retain their own agent keys. [Passphrase support](https://docs.rs/age/latest/age/scrypt/index.html) |
| Identity and signed intents | `didwebvh-rs` for DID history validation and `jsonwebtoken` for Compact JWS verification | Signet controls fetching, pins, key selection, the allowed algorithm for the key, audience, typed arguments, expiry and replay. Exercise Ed25519 with a gateway-backed agent and P-256 with an independently enrolled standalone signer. [JOSE algorithm support](https://docs.rs/jsonwebtoken/latest/jsonwebtoken/enum.Algorithm.html) |
| Mode A | Compiled GitHub adapter, `reqwest` with rustls, GitHub REST API | Use a fine-grained PAT for a test repository. Construct the issue-comment request from approved arguments, inject credentials at dispatch and deliver the result. |
| Mode B | `aws-sdk-s3` with SigV4 presigning | Return a short-lived GET for an approved bucket and key. The agent host retrieves the object directly. [AWS SDK presigning](https://docs.aws.amazon.com/sdk-for-rust/latest/dg/presigned-urls.html) |
| Packaging and verification | Native binary plus a Linux OCI image built from the same Cargo lockfile, persistent wallet directory, Rust integration tests and shared JWS fixtures | Run one wallet instance. Exercise it from the standalone signer and the gateway MCP path. Keep intents, credentials and presigned URLs out of telemetry. |

## Alternatives and consequences

The v2 proposal also describes PostgreSQL for hosted teams, OpenVTC VTA for private custody, and WASM for community-authored adapters. Gate 2 uses SQLite, an encrypted local vault and two compiled-in operations so it can run on one host. Gate 3 exercises the VTA, WASM and hardware integrations. The wallet depends on local unlock after restart. The chosen software vault provides encrypted storage and makes keys available to the wallet process while unlocked.

## Evidence for acceptance

Build and run the binary and image against the same persisted data. Verify both JWS algorithms with independent fixtures, including a gateway-signed call over the [gateway integration](0002-first-gateway-mcp-integration.md). Demonstrate a constrained GitHub comment and an S3 presigned read. Restart the wallet, unlock it, and show that a revoked grant stays revoked and a still-valid consumed intent stays rejected. Pin dependency versions in the implementation after this compatibility check.

## Prototype implementation

The implementation verifies Compact JWS directly with RustCrypto P-256 and ed25519-dalek. This allows the wallet to verify the original signing input, require a specific DID authentication Multikey and reject unsupported protected headers. Independent Python cryptography verification and published vectors cover both algorithms. The encrypted key store supports software credentials in this slice. [Wire profile](../contracts/mvp-v1.md) · [Acceptance](../operations/mvp.md)
