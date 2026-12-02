# Implement the Signet MVP

Build and verify Gates 1 and 2 of the [v2 proposal](../../README.md#implementation-and-decision-gates). Follow [AGENTS.md](../../AGENTS.md), the [wire contract](../../delegated-use.md), and the [decision log](../decisions/README.md). Preserve pluggability, lightweight operation, and owner portability as design constraints.

Ship one Rust wallet with local custody, SQLite and a separate authenticated owner interface. Enroll a did:webvh agent using a fresh challenge. Bind each short-lived signed intent to its agent, wallet, grant, operation and exact arguments. Verify Ed25519 and P-256. Serialize replay checks, quotas, decisions, approval and revocation. Keep secrets, envelopes and provider data out of logs.

Deliver one constrained GitHub issue-comment operation and one S3 object GET capability. Exercise the wallet via an independent signer and the governed KennelAMS MCP path with AGS-managed identity. Build through normal entry points, preserve existing uncommitted work, and use disposable test resources. Keep OpenVTC custody and hardware work in Gate 3.

Record actual commands, revisions and results. Verify in-scope success, wrong agent or resource, changed arguments, duplicate requests, expiry, revocation during pending approval, and restart continuity. Demonstrate a bounded S3 GET. The owner deferred the live GitHub comment test on 2 December 2026; verify request construction offline and record that external test as deferred. Distinguish local fixtures, deployed integration and future gates.
