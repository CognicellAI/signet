## Summary

<!-- Describe what this PR changes and why. -->

## Related Issues / ADRs / Conformance

- Issue / ADR:
- Affected `delegated-use.md` conformance cases (if any):

## Checklist

- [ ] Preserves Signet's four invariants in `AGENTS.md` (zero LLM in trust path, pluggable seams, lightweight single binary, `did:webvh` portability)
- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --locked --all-features --all-targets -- -D warnings` passes
- [ ] `cargo test --locked --all-features` passes
- [ ] `uv run --script scripts/verify-wire.py` passes
- [ ] Relevant docs / ADRs updated (and no secrets, credentials, or machine-local paths added)
