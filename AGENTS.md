# Signet contributor guidance

Signet is an open-source wallet for delegated credential use. An owner grants a specific agent permission to use a credential for a defined operation, target and time. The agent host signs the request, the wallet checks it against the current grant, and the wallet or provider enforces the approved limits.

## North star

Optimize for **pluggability, a lightweight footprint, and portability**. Use these questions when choosing a design or reviewing a change.

- **Pluggability.** Can another implementer replace this provider, custodian, store, or agent host and pass the same contract tests? Use the existing `PolicyStore`, `CustodyBackend`, and `ExecutionMode` boundaries where they fit. Keep provider SDK types and host-specific identifiers inside their adapters. KennelAMS is one agent host, MCP is one transport, and OpenVTC VTA is one custody option.
- **Lightweight operation.** Can an owner still run the wallet as one Rust binary with SQLite and local custody? Keep optional integrations independently selectable. When a change adds a default dependency, daemon, or network round trip, name the requirement it serves. If the choice hinges on footprint, measure the relevant cost on the single-host build, such as binary size, idle memory, or call latency.
- **Portability.** Can an owner move to another host and retain control? For each new persisted field or credential type, define what exports, what must rotate or reconnect, and how it is restored. Test a move with both an active grant and a revoked grant. Verify that the destination enforces both decisions and that the source can no longer issue authority.

## Preserve owner authority

Keep one authorization contract across integrations. In Mode A, the wallet controls the final provider request and injects the broad credential only at dispatch. In Mode B, release a capability only when the provider or verifier can enforce the limits shown to the owner. For either mode, test that changing a security-relevant argument changes the authorization decision when it takes the call outside the grant. Keep credentials, signed intents, and provider payloads out of routine telemetry.

## Working in this repository

- Start scope and architecture work with the [v2 proposal and delivery gates](README.md#implementation-and-decision-gates). The first implementation slice pairs GitHub Mode A with S3 Mode B and exercises a standalone signer and a KennelAMS agent. Earlier designs live in `archive/v1/`.
- For enrollment, signatures, replay, approval, revocation, or interoperability changes, read the [delegated-use contract](delegated-use.md) and update the affected conformance cases.
- For consequential implementation choices, consult the [ADR index](docs/decisions/README.md). Record the tradeoff and how to verify it. Treat **Proposed** as open, **Accepted** as agreed, and linked implementation or test evidence as the basis for claiming a capability works.
