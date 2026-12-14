# Authoritative PDP feasibility experiment

Phase 0 of the [proposal](../../docs/proposals/authoritative-pdp.md), 14 December 2026. This is a standalone crate. Its pinned dependencies, fixtures and executables are outside the wallet build. It accepts only test inputs. The hard-coded policy set, assertions and single supported obligation per adapter are prototype controls.

## Reproduce

From this directory on macOS with Rust 1.98.0, run

```sh
cargo fmt --check
cargo clippy --release --locked --all-targets -- -D warnings
cargo test --release --locked --bin cedar -- --nocapture
sh measure.sh
```

The script uses macOS /usr/bin/time -l for peak resident bytes. On other platforms run the two release binaries directly and measure peak RSS with the platform's tools. The same release profile is used for both executables. No provider credentials or service calls are needed.

## Functional evidence

Six tests in [cedar.rs](src/bin/cedar.rs) passed across the five functional experiments. The sixth experiment is the footprint comparison below.

| Test | Observed |
|---|---|
| grants_and_boundaries | Wrong subject, grant, key, manifest, supplier or currency, revocation, exclusive expiry, exhausted quota, negative cost and overflow denied. With 40,000 cents spent, 60,000 needs review and 60,001 denies even though both match the step-up rule. |
| confirmation_only_satisfies_bound_revisions | Approval for review@2 left review@3 pending. Confirming review@3 allowed the request with its response cap. Adding another matching revision required fresh confirmation. Empty consent returned both IDs. |
| hard_forbid_wins | A hard forbid blocked an otherwise allowed purchase below the approval threshold and blocked larger purchases before and after confirmation. |
| erroneous_forbid_cannot_be_skipped | An overflowing restriction on a valid grant denied even when skipping that restriction would have allowed the purchase or requested approval. |
| obligation_intersection_and_fail_closed | Each of the two obligation types independently took the minimum of overlapping caps. No match left the grant unrestricted by that pass. Overflow and unsupported matched bounds denied. A matching obligation permit could not restore a revoked grant. |
| generated_schemas | Generated and strictly validated action schemas for three Slack, four Linear and one S3 operation. Checked typed field access, including optional fields, and rejected an unknown field read. |

### How two passes work

Cedar's concrete denial reasons alone omit matching permits. The prototype pins cedar-policy 4.15.0 and uses its experimental partial-eval feature on fully known input. Pass 1 checks definitely_satisfied for the only grant permit, rejects unresolved results and concretizes the same response to check diagnostics and determining forbids. Only matched grants can pause. Only a concrete Allow reaches the isolated obligation set. Pass 2 uses the IDs of matching obligation permits to collect bounds. The second pass has no authority to approve execution.

The [schema probe](src/bin/cedar/schema.rs) reads pack JSON and the S3 adapter's literal schema. It covers the current flat field types. An existence test alone passed for an unknown attribute during development. The negative test now reads the value directly. Require explicit field checks in production if unknown existence tests must also be rejected. Schema validation does not establish provider execution parity.

## Operational measurements


Measured on Apple M4 Pro, ARM64 macOS 26.5.2, Rust 1.98.0. Each of five alternating runs per executable uses 500 warmups followed by 10,000 evaluations of a USD 150 purchase. The table reports medians of per-process measurements. Peak RSS includes startup, policy compilation and schema setup. Timings include request conversion and evaluation with policies compiled before timing.

The baseline uses the built-in Regorus 0.15.0 overlay and Signet's VM limits. The Cedar executable checks grant eligibility, step-up and response bounds. These are different workloads. The results describe the two executables, not the relative speed of the languages. Neither includes SQLite, Tokio orchestration, proof verification or remote calls. Linking shared dependencies into the wallet changes the size delta.

| Standalone release | Bytes | Peak RSS bytes | p50 µs | p99 µs |
|---|---:|---:|---:|---:|
| baseline | 1,036,224 | 2,850,816 | 13.542 | 35.042 |
| cedar | 2,249,568 | 5,029,888 | 66.292 | 142.375 |

[Raw measurements](measurements.txt). Repeat on the same hardware before comparing a change. These measurements are provisional baselines for review. The integrated release still needs its own footprint and acceptance tests.

## Recheck at cutover

Run the same purchase fixture against the integrated local evaluator. Keep the raw five-run distribution alongside the medians. The observed Cedar run maxima were 67.417 µs p50, 331.667 µs p99 and 5,603,328 bytes peak RSS for the standalone process. Use those as initial same-host comparison targets for the isolated workload. Compare the full release with the repository size budget separately. Repeat any apparent regression under controlled load before drawing a conclusion.

The existing wallet also passed all five tests in `cargo test --locked --all-features --test pack_conformance` from the repository root. This is pre-cutover fixture evidence. No live provider calls or production migration were performed.
