# ADR-0014 · Install connector packs as atomic, additive registry updates

**Status** · Proposed for acceptance. Implementation and regression tests are on the connector packs branch.

## Decision

Keep catalog import, curation and signing in `signet-import`. A pack distributes reviewed operations as declarative manifests with individual digests. Owners select the expected publisher DID or explicitly accept local unsigned material.

A stopped wallet and the authenticated loopback owner API share pack verification and one SQLite transaction for installation. The installer preflights the whole pack before writing its content-addressed files. Committed SQLite rows determine which files are active. The running wallet serializes installations and publishes the new registry snapshot after commit. In-flight invocations finish against the snapshot they used to authorize the call. Live additions cannot replace native adapters.

The pack receipt records the publisher, version, index digest and member operation names. Installation creates no grants or caller listings. A later pack version can add a revised operation under a new name. Existing grants continue to reference the version and digest that the owner authorized. SQLite backup and handoff carry the receipt and manifests along with the wallet’s existing authorization state.

[Pack proposal](../proposals/scalable-connector-packs.md) · [Connector manifest decision](0009-declarative-capability-manifests.md) · [Operating guide](../operations/connector-packs.md) · [Wallet acceptance tests](../../tests/support/packs.rs)
