# ADR-0004 · Transfer a stopped software wallet in an encrypted bundle

**Accepted · 2 December 2026** *(Implemented: encrypted backup, planned handoff, service-host move, and portable domain rename are verified by `tests/wallet.rs::portability_service_move_and_portable_domain_rename` and the pack backup-restore tests.)*

A backup can predate a revocation or a consumed authorization. Reopening it as an active second wallet would give an agent a way to use stale grants. The MVP distinguishes disaster recovery from a planned move at the CLI and in the encrypted format.

On recovery, invalidate active grants and preserve receipts. For a planned same-DID move, stop issuance, take the instance lock, snapshot SQLite and local custody, and fence the source before making the handoff available. Resume active grants only at the owner’s explicit request. Keep revocations, remaining allowances and replay state. Newly generated owner sessions and a fresh agent history check are required at the destination.

This is an owner-operated handoff. Anyone who controls a copied software key and an older filesystem image can start a separate implementation. Changing hardware custodians or moving the DID to a different hostname requires cryptographic key and history changes under Gate 4. The native-to-OCI test verifies the boundary available today. [Format](../contracts/mvp-v1.md)
