# ADR-0024 · Review one authorization change at a time

**Accepted for development**

A support operator may need another two hours of access. The previous spend, expiration and review must remain available to investigators. Reapplying a desired configuration on restart would risk granting a fresh balance without a deliberate owner decision.

## Decision

The CLI and companion submit the existing wallet change document. A clone has an absolute cutoff. A template records a wallet DID, manifest digest, restrictions, pins and a duration. Planning resolves that duration once and saves the normalized change with the wallet DID and review digest. Optional expected verdicts must match on that snapshot before saving. Applying rechecks the review, presents the change and uses the usual confirmation, including independent proof when enrolled. The file alone confers no authority.

Renewal issues a new ID. It retains restrictions, including key pins and the approval lifetime, but starts new counters. Revocation and expiry remain local to the original grant. Owners must check for other grants and external copies of templates. An observation of remaining quota cannot predict provider state or authorize a call.

The standalone bridge checks discovery after a client asks for tools. It sends a tool-list change notification on a changed catalog. Background discovery may use the agent signer and network, and never invokes a provider. No host-specific adapter or owner-token access is required. A disconnected client can ignore notifications or require reconnection.

## Verification

Run the owner CLI integration tests and the owner companion live suite with the standalone bridge. Check rejected scenarios, alias ambiguity, duplicate plan application, assurance of the intended wallet, changed operation digests, fresh issuance and offline discovery recovery. The [operator tutorials](../manual/operators/cli.md) use the same public interfaces. Existing Cloud clients require no new API or event schema.
