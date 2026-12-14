# ADR-0020 · Owner-controlled provider network trust

**Accepted · 14 December 2026**

Refines [ADR-0009](0009-declarative-capability-manifests.md) and preserves [ADR-0019](0019-authoritative-pdp.md). See the [proposal and owner contract](../proposals/provider-network-trust.md).

## Decision

Keep public-only egress by default. Allow the owner to approve a private or loopback HTTPS destination per origin-bound HTTP account. Separate origin syntax from connection permission. Require exact IP pins, verified TLS, no proxy or redirects, explicit review and revocation. Only the wallet may construct this transport. No manifest, agent argument or Cedar rule can establish network trust.

Preserve encrypted configuration across transfer and clear local approval before destination activation. A DNS change outside the approved set blocks execution. Public infrastructure clients cannot inherit provider exceptions.

## Consequences and verification

Owners of private services must manage stable addresses and TLS certificates. This avoids a wallet-wide bypass and confines private CA trust to a single origin. Verify the network tests, owner review flow and transfer cases described in the proposal.
