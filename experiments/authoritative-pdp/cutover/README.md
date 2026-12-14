# ADR-0019 cutover evidence · 14 December 2026

[Decision](../../../docs/decisions/0019-authoritative-pdp.md) · [Proposal gates](../../../docs/proposals/authoritative-pdp.md#required-verification-gates) · [Phase 0 comparison](../README.md)

The [follow-up report](follow-up.md) covers the subsequent fixes and same-executable measurements. The original memory target remains open.

## Functional checks

The all-features Rust suite passed across two runs. The first run passed 52 tests outside the library. Two library fixtures changed attachments after generating their permits. After regenerating those fixtures and adding a rejection check for a removed attachment, all 13 active library tests passed. The manual latency test ran separately. Live Slack was skipped.

| Gate | Evidence |
|---|---|
| Decision conformance | [Cedar vectors](../../../src/pdp/tests.rs) exercise Supplier X, overlapping grants, budget and approval boundaries, typed facts and Slack broadcasts. [Wallet tests](../../../tests/wallet.rs) cover S3 presigning and artifact expiry. |
| Isolation and errors | [Policy tests](../../../tests/support/policies.rs) cover tampering, unsupported responses, remote failures, simulation and read-only access. Cedar vectors exercise isolated bounds, invalid revisions and arithmetic limits. |
| Concurrent reservations and retries | Wallet and policy tests exercise competing spend, cumulative approval, stale snapshots during a veto wait, and replay of business request IDs. |
| Consent | Policy tests cover simultaneous confirmations, changed bindings and exclusive deadlines. The wallet re-evaluates before reservation. |
| Adapters | [Pack review](pack-review.md) covers eight operation digests and 20 mock cases. [Manifest tests](../../../tests/support/manifests.rs) check argument binding, projection and preflight. No live provider verification was performed. |
| Portability | The wallet transfer test exercises both host move and portable rename. The incompatible-store test verifies that refusal preserves existing rows. |
| Operational cost | The local PDP uses in-memory facts and snapshots. Only an explicitly configured veto contacts a policy service after local Allow. Simulation skips the veto. Measurements follow. |

The owner suite passed 15 tests, including browser and terminal flows. The Python client passed five. Independent proof checks passed for three JWT and three HTTP signature fixtures. The website built and 11 playground verifier tests passed. Existing signed playground recordings are historical.

## Release measurements

The default macOS release binary measured 7,714,432 bytes against the 10,000,000-byte budget. Its SHA-256 was `a1d3355c993faaf220bfcd239f4241d9401c58ede058ee95560856ade274b1db`.

Each value is the median of five process runs, with 10,000 timed decisions per run.

| Workload | p50 µs | p99 µs | Peak RSS bytes |
|---|---:|---:|---:|
| [Standalone Regorus reference](standalone.txt) | 13.541 | 15.709 | 2,850,816 |
| [Standalone Cedar](standalone.txt) | 65.958 | 84.208 | 5,046,272 |
| [Integrated Cedar during wallet tests](integrated-loaded.txt) | 74.083 | 414.625 | 11,501,568 |
| [Integrated Cedar after wallet tests](integrated.txt) | 69.542 | 225.459 | 11,747,328 |

The standalone Cedar runs stayed within the Phase 0 isolated comparison targets of 67.417 µs p50, 331.667 µs p99 and 5,603,328 bytes RSS. The integrated harness exceeded the standalone p50 and RSS figures. Its p99 varied with load. Phase 0 set no separate integrated latency or memory limit. RSS includes the entire library test process. The integrated timer measures the local decision on a prepared purchase after 500 warmups and excludes proof verification, SQLite, remote veto and provider dispatch.

## Reproduction

Run from the repository root on macOS. For the final loop use the executable path printed by the release library test.

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features --no-fail-fast -- --test-threads=5
cargo test --locked --all-features --lib
cargo build --locked --release --bin signet
wc -c target/release/signet
shasum -a 256 target/release/signet
(cd experiments/authoritative-pdp && cargo test --locked --release --bin cedar && sh measure.sh)
cargo test --locked --release --lib pdp::tests
for run in 1 2 3 4 5; do
  /usr/bin/time -l "$bin" --ignored --exact pdp::tests::integrated_latency --nocapture
done
```
