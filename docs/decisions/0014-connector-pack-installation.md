# ADR-0014 · Install connector packs as atomic, additive registry updates

**Status** · Accepted · 6 December 2026 · [PR #11](https://github.com/CognicellAI/signet/pull/11).

## Context

A maintainer needs to deliver several reviewed operations together. Each wallet owner needs independent control of provider credentials, discovery listings and grants, including while a task is in flight.

## Decision

Keep catalog import, curation and signing in `signet-import`. A pack distributes reviewed operations as declarative manifests with individual digests. Owners select the expected publisher DID or explicitly accept local unsigned material.

A stopped wallet and the authenticated loopback owner API share pack verification and one SQLite transaction for installation. The installer preflights the whole pack before writing its content-addressed files. Committed SQLite rows determine which files are active. The running wallet serializes installations and publishes the new registry snapshot after commit. In-flight invocations finish against the snapshot they used to authorize the call. Live additions cannot replace native adapters.

The pack receipt records the publisher, version, index digest and member operation names. Installation creates no grants or caller listings. A later pack version can add a revised operation under a new name. Existing grants continue to reference the version and digest that the owner authorized. SQLite backup and handoff carry the receipt and manifests along with the wallet’s existing authorization state.

## Alternatives and consequences

Installing members individually could leave a partially installed pack visible. The wallet activates the full set in one commit and publishes the in-memory snapshot afterward. A failed attempt can leave an unreferenced digest file. Only committed manifest rows activate operations on restart. Reinstalling an identical version is idempotent. A publisher change, a downgrade, or reusing the same pack version for different contents fails.

Authorizing a whole pack would let a publisher change an agent’s authority by adding operations. Each grant therefore pins an individual operation digest. Omitting an operation from a later pack preserves the installed operation and existing grants. The owner can revoke a grant separately.

Maintainers test packs and commit the reviewed files under `connectors/<provider>/`. Publication writes a local directory. A hosted registry and its trust or distribution model are deferred to a separate proposal.

## Verification

The importer and wallet suites cover incomplete inventories, signature and digest validation, concurrent installation during a signed call, restore, and explicit listing. Live Google ADK exercised a newly installed signed operation. FinBrief exercised a previously installed Linear read adopted into a pack. [Live model evidence](../operations/acceptance.md#live-model-checks) · [Architecture view](../architecture/c4-dynamic-connector-pack.md)

[Pack proposal](../proposals/scalable-connector-packs.md) · [Connector manifest decision](0009-declarative-capability-manifests.md) · [Operating guide](../operations/connector-packs.md) · [Wallet acceptance tests](../../tests/support/packs.rs)
