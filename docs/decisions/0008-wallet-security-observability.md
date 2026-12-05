# ADR-0008 · Export wallet security decisions through OpenTelemetry

**Accepted · 5 December 2026**

## Context

Owners need to reconstruct which agent asked for an operation, which grant the wallet evaluated, what it allowed or denied, and which effect the wallet observed. Wallets can run with intermittent connectivity and move between hosts. [Observability proposal](../proposals/opentelemetry-observability.md) · [Standards research](../research/security-observability-standards.md)

## Decision

Emit typed security decisions by default. Use bounded in-memory rings for the authenticated owner timeline and independent exporter queues for custody and perimeter traffic. When the owner configures an endpoint, send OTLP/HTTP JSON using the existing HTTP client. The owner chooses the backend and its retention policy.

Record identifiers, grant revisions, typed bounds, decisions, and digests. Provider credentials, authorization proofs, issued bearer links, and free-form provider payloads stay outside the event schema. Each record carries an instance ID and sequence number. Owners who need independently verifiable batches can enable wallet-signed checkpoints.

## Alternatives and consequences

A durable wallet-local journal would provide crash recovery at the cost of local retention and an additional storage lifecycle during backup and migration. Synchronous remote logging would couple issuance and revocation to collector availability. Bounded asynchronous export preserves wallet availability and permits record loss during outages. Drop and export-error counters expose delivery problems. Checkpoints verify the contents of retained batches. A process exit can leave an unsealed tail.

## Verification

The collector integration checks decision fields, perimeter responses, release of bounded authority, cooldowns, expiry, checkpoint signatures and batch hashes. The portability test verifies a pre-move checkpoint using the DID history after a key rotation and domain rename. The FinBrief browser test matches Alice’s wallet timeline to collector logs and spans. [Wallet tests](../../tests/wallet.rs) · [Exporter tests](../../src/telemetry.rs) · [FinBrief acceptance](../../examples/finbrief/tests/observability.py)
