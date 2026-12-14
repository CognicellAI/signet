# ADR-0009 · Declarative Capability Manifests and Generic HTTP Custody

**Superseded in part** by [ADR-0019](0019-authoritative-pdp.md) for authorization.

**Accepted · 5 December 2026** · Refines [ADR-0007](0007-a2a-wallet-agent-architecture.md).

## Context

`ADR-0007` established the `CapabilityAdapter` seam (`WalletExecuted` vs. `TargetEnforced`) and `PolicyStore` in SQLite. Before declarative manifests, adding a third-party `WalletExecuted` provider required writing compiled Rust (`src/providers/stripe.rs`, `src/providers/github.rs`) and adding provider-specific variants to `vault::Credential`.

Full research and architecture details live in [Declarative Third-Party Capability Proxying](../proposals/declarative-third-party-capability-proxying.md), OpenAPI vs. MCP Research, and [Core Engine Architecture](../architecture/core-engine.md).

## Decision

1. **Separate vendor integrations from `signet-core` via hash-pinned `CapabilityManifest`s:**
   - Keep **only protocol crypto primitives** (`TargetEnforced`: AWS SigV4 presigning, future SD-JWT/Verifiable Presentations, and signed payment mandates) compiled inside `signet-core`.
   - Execute third-party REST and remote MCP capabilities through generic runtime executors (`DeclarativeHttpAdapter` supporting a constrained 1-hop read-only `preflight` GET + field assertions, and `DeclarativeMcpAdapter` requiring `structuredContent` + strict `output_projection`), retiring hardcoded vendor Rust modules (`stripe.rs`, `github.rs`) long term.
   - Generate draft manifests **offline / at import time** from OpenAPI 3.0–3.2 specs or MCP `tools/list` snapshots (`signet-import`), require explicit owner/author policy overlays (`grant_target_schema`, `budget_field`, `step_up`, `output_projection`), and pin `manifest_sha256 = SHA-256(JCS(manifest))` in `policy.sqlite` (`manifests` and `grants.manifest_sha256`), failing closed on any drift.
2. **Generalize `CustodyBackend` HTTP credentials (`Credential::HttpAuth`):**
   - Add reusable auth profiles (`bearer`, `header_key` with protected-header denylist, `basic`, and `oauth2` with RFC 6749 §2.3.1 single `client_auth_method` and vault-contained singleflight refresh over `EgressClient::hardened()`).

## Consequences

The runtime executes owner-reviewed, hash-pinned manifests. OpenAPI parsing and MCP catalog import run in a separate tool. The default release of `signet-core` at implementation commit `8bd5ebf` measured 9,822,016 bytes on the development machine. Compiled GitHub and Stripe adapters continue to serve existing grants. Retiring them requires output-parity and grant-migration tests.

A proven pre-dispatch failure releases the reserved call and spend. An ambiguous post-dispatch result records `outcome_unknown` and retains both reservations. An identical retry recovers the original task. [Delegated-use contract](../../delegated-use.md)

### Manifest corrections

The builder owns provider-specific input names, response fields and their meaning. A field change requires a reviewed, versioned manifest. Existing grants retain their original digest. The executor supports optional MCP session negotiation and a manifest-declared allowlist for extra upstream fields. It rejects missing or invalid required fields, including when a plausible substitute appears elsewhere in a response. [Linear manifest example and regression contract](../../packs/README.md#patch-a-manifest-when-a-provider-changes)

For pass-through operations, authors preserve provider field names, types, and values in the approved subset. A shape observed in a response is labeled as such. The Linear example returns the provider’s `id` directly. [Provider contract guidance](../../packs/README.md#preserve-the-providers-contract)

## Acceptance evidence

On 5 December 2026, `cargo test --locked --all-features` passed all 22 tests at `8bd5ebf` (3 telemetry, 3 importer, 16 integration). All-target, all-feature Clippy passed with warnings denied. Independent wire verification passed the Ed25519, P-256, and delegated-signer request-proof fixtures. [Wire verifier](../../scripts/verify-wire.py)

| Slice | Evidence |
|---|---|
| HTTP execution and custody | Signed A2A invocations exercised grant bounds, budget, step-up approval, manifest drift, and encrypted transfer. Failure cases covered preflight, refresh, timeout, invalid responses, and one-use grant accounting. [Manifest integration tests](../../tests/support/manifests.rs) |
| OpenAPI import | The importer compiled a GitHub issue fixture, required a reviewed policy overlay, resolved local composition, and rejected unsupported operations. [Importer tests](../../src/bin/signet-import.rs) · [GitHub fixture](../../tests/fixtures/import/github-issue.json) |
| Outbound MCP | A stateless MCP fixture exercised catalog selection, structured output projection, tool errors, rejected resource links and catalog notifications, and the explicit JSON text fallback. [Importer tests](../../src/bin/signet-import.rs) · [Manifest integration tests](../../tests/support/manifests.rs) |
| Headless OAuth | A loopback issuer exercised owner-authenticated initiation, PKCE, issuer and state validation, callback redaction, and singleflight token refresh. [Manifest integration tests](../../tests/support/manifests.rs) |

**Live provider evidence.** A gateway-backed DID agent used Alice’s disposable wallet and separate one-use grants to read a GitHub issue and post a comment. GitHub confirmed the projected issue state and the comment’s author, body, and destination. Cleanup deleted the comment and verified a subsequent 404. This run used bearer authentication. [Recorded task IDs and provider checks](../../packs/README.md#acceptance-evidence)

**Final acceptance on main.** The OAuth-backed Linear create and approved read returned the same provider-native ID, title, and URL. FinBrief saved the original agent task’s final response. The all-feature suite passed 24 tests and Clippy passed with warnings denied. [Run evidence](../operations/acceptance.md#declarative-manifests-on-main) · [Caller and provider transport decision](0011-a2a-wallet-ingress-and-provider-transports.md)

**Follow-up.** Track limits on fresh attempts per authenticated agent and concurrent provider work per wallet credential. [GitHub issue #1](https://github.com/CognicellAI/signet/issues/1)

[ADR-0014](0014-manifest-pack-installation.md) extends installation to reviewed packs. Each member retains the execution contract and grant pin defined here.
