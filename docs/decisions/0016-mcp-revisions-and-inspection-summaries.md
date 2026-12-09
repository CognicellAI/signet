# ADR-0016 · MCP protocol revisions and plain-language inspection summaries

**Status** · Accepted · 9 December 2026

## Context

The declarative engine pinned MCP manifests to `2025-11-25` and `2026-07-28` and failed closed against every other revision. A live interop probe against a widely-linked production catalog server negotiating `2025-06-18` failed at `initialize` — evidence that real servers speak revisions outside the pin set. Separately, the owner comprehension check recorded in the [onboarding trial](../operations/onboarding-trial.md) passed on caller-chosen inputs and credentials but missed the disclosed-output fields entirely: the `label ← /pointer` notation did not communicate which Slack fields leave the response.

## Decision

1. **Version support policy.** The engine implements every *live* MCP revision that real servers speak — each behind a conformance fixture in the pack harness — and fails closed on anything else. Versions are wire dialects, not labels: negotiation echo means an unimplemented revision can never half-work. Accepted now: `2025-03-26`, `2025-06-18`, `2025-11-25` (Streamable HTTP; session negotiation on the first three, stateless `2026-07-28` without handshake). The deprecated `2024-11-05` legacy HTTP+SSE transport is not implemented; manifests pinning it fail closed.
2. **Plain-language inspection summaries.** `Inspection` now carries a deterministic `summary` — the same card rendered as plain sentences ("The agent freely chooses: text (1 to 3000 characters)…", "The provider response is filtered to only: channel, ts — every other response field is discarded"). `signet-core manifest inspect --plain` prints it; the owner API serves it on the inspection card. The renderer adds no judgment: it is a pure function of the pinned digest.

## Consequences

New MCP revisions become small, evidence-backed additions (validator rule + harness fixture + matrix row) instead of adoption blockers. Owners who cannot read JSON schemas still get a complete authority statement at approval time. The renderer must stay a pure function of the manifest: any interpretive text would drift from the digest it summarizes.

## Verification

- Harness: parameterized end-to-end negotiation cases for `2025-03-26` and `2025-06-18` pass through generated fixtures ([pack conformance tests](../../tests/pack_conformance.rs)); unknown revisions fail closed at parse.
- Inspection: golden assertions on caller-chosen inputs, destinations, and disclosed outputs; `--plain` output covered by the same digest computation.
- [Live Slack evidence](../operations/acceptance.md#slack-pack-live-verification--8-december-2026) continues to run on `2025-11-25`.

[Manifest decision](0009-declarative-capability-manifests.md) · [Pack installation](0014-manifest-pack-installation.md) · [Onboarding trial](../operations/onboarding-trial.md)
