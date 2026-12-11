# ADR-0018 · Size-optimize the release profile

**Status** · Proposed · 11 December 2026

## Context

The playground proposal sets a 10 MB limit for the normal Signet release binary, consistent with the lightweight single-binary goal. With Rust 1.98.0 on the test ARM64 Mac, the existing stripped LTO release was 12,121,888 bytes. A separate build of the same source with Rust's `opt-level = "z"` was 6,434,320 bytes; a Linux ARM64 build using the pinned Rust container was 7,984,872 bytes. These are measurements of this checkout, not a guarantee for every target.

## Decision under evaluation

Set `opt-level = "z"` in the existing release profile, retaining LTO, one codegen unit, symbol stripping and abort-on-panic. This adds no dependency, feature, service or trust-path code. CI builds the normal Linux release binary and checks that it is below 10,000,000 bytes.

## Consequences and verification

The compiler may trade throughput or latency for smaller code, and measurements on other architectures and workloads may differ. A small, non-controlled two-run wallet-initialization sample did not show a regression, but it is not a throughput benchmark. Monitor representative policy and cryptographic workloads before treating the performance tradeoff as settled.

The optimized Mac build passed the full locked all-features release test suite, with the credentialed Slack test ignored. A network-disabled Linux ARM64 FinBrief run passed the native behavior and RFC 9421 signature verifier, including approval, scope denial, replay, tamper and expired-artifact redaction. The optimized Mac binary also passed that native FinBrief verifier. CI's size check supplies the corresponding measurement for its own Linux architecture; deployed performance remains unverified.

A subsequent check of the current working tree passed `cargo fmt --check`, all-features all-targets Clippy with warnings denied, and `cargo test --locked --all-features` (the live Slack test remained ignored). The locked macOS ARM64 release build measured 6,434,320 bytes with SHA-256 `0aa9ff1ba94f449f6eecc61a1e0d7536e8b8748a78a53544fd0647d6bd75b55a`. This local result is not evidence of a published binary or a CI run.

## Security note

`opt-level = "z"` is a codegen-style change only: memory-safety guarantees, bounds checks, fail-closed `panic = "abort"` behavior, and all validation paths are unaffected, and no dependency changed. Constant-time constructions (`subtle`, masked arithmetic in the signature crates, `zeroize`) do not depend on the optimization level and are retained.

One genuine consideration: `aws-lc-rs`'s C code now compiles at `-Oz` (the `cc` crate forwards Cargo's `OPT_LEVEL`), which is outside AWS-LC's customary `-O2`/`-O3` test matrix. Its performance-critical primitives are hand-written assembly that the optimizer does not transform, so this is a low concern today — but if a FIPS or similar crypto-module validation posture is ever pursued, build that configuration with `opt-level = 3` (or the validated AWS-LC build settings) so the release matches the module's tested environment.
