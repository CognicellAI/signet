# Implement the authoritative PDP

Execute [the proposal](../proposals/authoritative-pdp.md) as written. Ask for explicit approval before any departure. Preserve unrelated work.

1. Run the isolated six-case Cedar feasibility prototype before any production changes. Record reproducible results against Regorus including size, memory, p50 and p99. Prove that over-budget purchases triggering approval still deny.
2. Record a successor ADR using the evidence. Obtain ADR approval before the implementation cutover.
3. Deliver the breaking cutover together. Preserve the pure local two-pass Cedar decision, post-Allow AuthZEN veto, cryptographic execution, trusted adapter facts, atomic reservations and approvals, owner administration and portable policy state. Reject incompatible stores without resetting them.
4. Verify every acceptance gate in the proposal and record commands, results and outstanding constraints. Do not claim completion from prototype results.
