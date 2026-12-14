# ADR-0019 follow-up · 14 December 2026

[Proposal gates](../../../docs/proposals/authoritative-pdp.md#required-verification-gates) · [Original targets](../README.md#recheck-at-cutover) · [Initial cutover](README.md)

## Correctness

| Concern | Implementation and evidence |
|---|---|
| Portability | [Restore validation](../../../src/policy/pdp_store.rs) uses the native adapter for archived, revoked or expired grants originally issued without a manifest. Active grants and all pinned grants still require the installed digest. [The handoff regression](../../../tests/support/manifests.rs) reproduced `manifest_drift` before the fix. It now exports a revoked GitHub grant after a manifest replacement, restores both revisions and checks the original permit digest and the new installation. |
| Simulation | [Simulation](../../../src/pdp/simulation.rs) honors independent operation, scope, SCID, budget unit and manifest pin for each grant. A malformed supplied version, usage version or revocation flag rejects the input. [Decision tests](../../../src/pdp/tests.rs) cover explicit and implicit selection, stale pins and malformed values. The string revocation case failed before the fix. |
| Remote veto | [Restore](../../../src/transfer.rs) verifies the credential binding and [checks the evaluation route](../../../src/pdp.rs) before creating the destination directory. Loopback tests cover discovery, direct endpoints, bearer injection, POST-only responses, wrong methods, failures and lost connectivity. OPTIONS proves reachability only. Authorization still requires the post-Allow POST. |
| Provider boundary | [Stripe](../../../src/providers/stripe.rs) supplies the threshold in budget units. [The generic compiler](../../../src/pdp/rules.rs) turns it into a revision-bound step-up. Tests cover equality and one unit over the threshold. Adapters also supply example arguments. |

## Comparable performance measurements

Run `sh experiments/authoritative-pdp/compare.sh` from the checkout on an idle macOS host. The [raw output](paired.txt) records platform, binary sizes, SHA-256 digests and all five rounds. Only the optional example uses the `pdp-bench` feature. The default wallet build excludes the driver and fixture.

The original standalone Phase 0 executable provides a same-host reference. For the paired comparison, each mode starts a fresh process of the **same release executable**. This holds linked libraries, allocator, code generation and process entry point constant. The order of prototype and production alternates by round. Startup exits before building a fixture. Peak RSS is the process high-water mark from macOS `/usr/bin/time -l`, including startup. Subtracting two independent peaks would not measure evaluator allocation.

The [driver](../production.rs) reuses the Phase 0 loop for both paths. Each prepares a USD 150 Supplier X purchase with four calls used, USD 400 spent, a USD 1,000 ceiling and a 20-call limit. Both assert Allow with a 65,536-byte response bound. Each run warms up 500 times and times 10,000 decisions. The [production fixture](../../../src/pdp/fixture.rs) calls the real CedarPdp with normalized facts, a generated permit, a pinned approval rule and a wallet-wide bound. It includes pin checks and decision provenance. The prototype converts its own fixture JSON to Cedar input. Neither timer includes proof verification, database access, provider dispatch or a remote veto. These are repeated decisions with warm policy caches.

### Results

Medians across five runs. RSS is in bytes. Both paired rows use the same driver binary.

| Mode | p50 µs | p99 µs | Peak RSS |
|---|---:|---:|---:|
| Original Phase 0 comparison targets | 67.417 | 331.667 | 5,603,328 |
| Phase 0 standalone rerun | 64.833 | 111.292 | 5,177,344 |
| Paired driver at startup | — | — | 6,389,760 |
| Paired prototype | 68.250 | 126.584 | 10,289,152 |
| Paired production CedarPdp | 66.500 | 115.667 | 10,747,904 |

**The memory gate remains open.** The default Signet release is 7,730,992 bytes, below the 10,000,000-byte limit. All five production runs were below both latency targets. The highest p50 was 67.334 µs, only 0.083 µs below the target. The highest p99 was 211.875 µs.

The paired production median peak was 458,752 bytes (448 KiB, 4.46%) above the paired prototype median. Even the startup-only control exceeded 5,603,328 bytes before building either fixture. On this Mac the wallet-linked driver loads Security, SystemConfiguration and CoreFoundation in addition to the libraries linked by the isolated prototype. The control establishes a difference in process footprint. It cannot attribute individual bytes to a framework or policy engine. No baseline was subtracted and no target changed.

## Verification

The all-features Rust suite passed 68 active tests. The manual library benchmark and live Slack test were excluded. The standalone and paired prototype each passed all six vectors. After tightening simulation input validation, all 15 active library tests and 10 focused wallet integration tests passed again. Formatting, Clippy with warnings denied, and the manual site build passed. Remote checks used loopback fixtures.

```sh
cargo test --locked --all-features --no-fail-fast -- --test-threads=5
cargo test --locked --all-features --lib
cargo test --locked --all-features --test wallet -- simulation simulate policy_cli policy_samples authzen replacement_manifest portability_service --test-threads=3
cargo test --locked --all-features --example pdp-purchase
(cd experiments/authoritative-pdp && cargo test --locked --release --bin cedar)
cargo fmt --check
cargo clippy --locked --all-features --all-targets -- -D warnings
(cd website && npm run build)
sh experiments/authoritative-pdp/compare.sh
```
