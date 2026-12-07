# Contributing to Signet

Thank you for your interest in contributing to Signet! Signet is maintained by [CognicellAI](https://github.com/CognicellAI) and licensed under `MIT OR Apache-2.0`.

## Design Invariants

Before making architectural or security-relevant changes, read `AGENTS.md` and `delegated-use.md`. Every change must preserve Signet's four core invariants:

1. **Deterministic owner authority** — zero LLM in the trust path; every security-relevant argument is covered by content-bound proofs.
2. **Pluggability behind strict seams** — preserve `InboundTransport`, `PolicyStore`, `PolicyDecisionPoint`, `CustodyBackend`, and `CapabilityAdapter` boundaries.
3. **Lightweight single-binary operation** — avoid unnecessary default dependencies, external daemons, or network round trips.
4. **True `did:webvh` portability** — `SCID` (`portable: true`, `nextKeyHashes`) is the persistent root of trust.

## Local Development Setup

### Prerequisites

- **Rust** (stable toolchain matching `Dockerfile` / `Cargo.toml`, edition 2024)
- **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/) (for wire fixture verification, `sdk/python/`, and `examples/finbrief/`)
- **Node.js 22+** (only if editing `website/` or `docs/manual/`)

### Verification Suite

Run the full check suite before opening a pull request:

```bash
cargo fmt --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features
uv run --script scripts/verify-wire.py
```

If you modify `sdk/python/` or `adapters/`:

```bash
cargo build --locked --bin signet-core --example sdk_fixture
python3 -m pytest sdk/python/tests adapters/google_adk/tests adapters/langchain/tests
```

If you modify `docs/manual/` or `website/`:

```bash
cd website && npm ci && npm run build
```

## Architecture Decision Records & Conformance

- **Significant design changes:** Record tradeoffs and verification criteria in a new ADR under `docs/decisions/` (see `docs/decisions/README.md`).
- **Protocol/security changes:** Review `delegated-use.md` and add or update conformance tests in `tests/wallet.rs`.
- **Connector manifests:** Follow the review checklist in `docs/manual/pack-maintainers/review.md`.

## Pull Request Process

1. Fork the repository and branch from `main`.
2. Keep changes focused and well-tested; never commit secrets, private keys, or machine-specific paths.
3. Ensure all CI checks pass and update relevant docs or ADRs.
4. By submitting a pull request, you agree that your contributions will be licensed under `MIT OR Apache-2.0`.

## Secrets Scanning

CI runs [betterleaks](https://github.com/betterleaks/betterleaks) over the full git history on every pull request. Run it locally before pushing:

```bash
brew install betterleaks
betterleaks git . --config .betterleaks.toml --redact --no-banner   # full history
betterleaks dir . --config .betterleaks.toml --redact --no-banner   # working tree
```

`.betterleaks.toml` carries a narrow allowlist for committed deterministic wire-test
vectors (`tests/fixtures/*.json`, disposable signing keys used as public verification
material) and Rust type references in prose. If CI flags a finding in your change,
triage it before adding any allowlist entry — never commit real credentials.
Security-sensitive findings should go through [`SECURITY.md`](SECURITY.md).
