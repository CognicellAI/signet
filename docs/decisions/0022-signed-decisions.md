# ADR-0022 · Relay consent through untrusted bridges

**Proposed · implementation under test**

## Decision

Keep the loopback listener and separate the bridge dispatch table from administrative handlers. Only the wallet signs a review and verifies the enrolled key’s instruction. Limit remote consent to existing grants with explicit safe display fields. Preserve the local owner path for every other operation.

Bind approvals to a live challenge and revocations to a wallet installation epoch. A DID alone survives a host move. The installation epoch changes on restore or identity history change so previously queued instructions cannot mutate a new instance. Enrolled keys and already accepted decisions follow the wallet.

## Consequences

Store one day of recovery evidence in SQLite alongside the authorization transaction. This adds local writes and a retention obligation. It allows a disconnected approver to recover a signed observation without repeating an effect. Telemetry remains disposable. Signing follows the terminal transition so custody and provider delays do not extend a database writer lock. A crash can leave a reserved decision awaiting signature on startup or authenticated retry.

Use the [deployment and wire contract](../contracts/signed-decisions.md) and [conformance tests](../../tests/support/bridge.rs) to check transport isolation, review binding, recovery, exposure and portability.
