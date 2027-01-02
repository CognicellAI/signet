# ADR-0024 · Review one authorization change at a time

**Accepted for development**

A support operator may need another two hours of access. The previous spend, expiration and review must remain available to investigators. Reapplying a desired configuration on restart would risk granting a fresh balance without a deliberate owner decision.

## Decision

The CLI and companion submit the existing wallet change document. A clone has an absolute cutoff. A template records a wallet DID, manifest digest, restrictions, pins and a duration. Planning resolves that duration once and saves the normalized change with the wallet DID and review digest. Optional expected verdicts must match on that snapshot before saving. Applying rechecks the review, presents the change and uses the usual confirmation, including independent proof when enrolled. The file alone confers no authority.

Renewal issues a new ID. It retains restrictions, including key pins and the approval lifetime, but starts new counters. Revocation and expiry remain local to the original grant. Owners must check for other grants and external copies of templates. An observation of remaining quota cannot predict provider state or authorize a call.

The standalone bridge checks discovery after a client asks for tools. It sends a tool-list change notification on a changed catalog. Background discovery may use the agent signer and network, and never invokes a provider. No host-specific adapter or owner-token access is required. A disconnected client can ignore notifications or require reconnection.

## Verification

Run the owner CLI integration tests and the owner companion live suite with the standalone bridge. Check rejected scenarios, alias ambiguity, duplicate plan application, assurance of the intended wallet, changed operation digests, fresh issuance and offline discovery recovery. The [operator tutorials](../manual/operators/cli.md) use the same public interfaces. Existing Cloud clients require no new API or event schema.

## Comparing a policy revision

An owner can disclose one baseline and receive an untrusted suggestion for that same policy. The extra handoff cost keeps private cases, live attachment selection and signing inside the trusted client. A shared comparison is a limited observation and cannot be applied. The CLI constructs the change from the candidate and selected live pin revisions. It checks the baseline against the prepared snapshot, compares review digests after simulation, then reuses the protected review for adoption. A fresh comparison is required on each adoption attempt. No network transport, grant issuance or new proof type is added.

Run `cargo test --lib workflow::comparison` and the wallet tests for reviewed publication and atomic rebindings. Verify an extra action fails decoding, a stale grant cannot be moved and unrelated pins survive. Exercise cancellation and signed read-back with the [CLI workflow](../manual/reference/cli.md#share-and-compare-one-restriction).
