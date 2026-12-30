# Proposal 34 — One owner, clear signing and offline recovery

**Closed · MVP implemented in [PR #78](https://github.com/CognicellAI/signet/pull/78) · 30 December 2026**

[North Star](../narrative/north-star.md) · [Proposal 33](unified-signet-cli-and-owner-experience.md) · [Delegated use](../../delegated-use.md)

## Decision

A process holding only `owner.token` must never be able to create, expand, redirect or transfer authority, or approve a protected action. An assistant can prepare a change. The owner reviews and signs it once. Routine calls within the grant continue unattended. Emergency stops remain available without the signer.

This protects against a stolen administrative session. The wallet process, storage, trusted review client and independent signer must remain trustworthy. A session exposes sensitive metadata and can disrupt service. Isolate the wallet from untrusted callers and keep the passphrase, signer and writable wallet files outside their reach. A compromised host or dishonest review display is outside this guarantee.

## Acceptance comes first

Use disposable wallets. For every rejected change verify the authoritative state, counters and provider effects. Exercise both direct service calls and the relevant public interfaces.

| Scenario | Required evidence |
|---|---|
| Session only, including zero delegated approvers | Read, prepare, simulate, deny and revoke succeed. Every owner-only change and every approval fails. Include pairing, account replacement, removal of a restriction, and changes initiated through a bridge. |
| Missing or inconsistent ownership data, unavailable store, unknown task or failed classification | Fail closed. No implicit unprotected mode or skipped approval. |
| Delegated approver | Only a permitted step-up on an existing grant succeeds. Reject overrides, JIT, grant requests, reserved owner identity or permissions, and delegated confirmation of new authority. |
| Owner confirmation | Test both key types. Reject wrong wallet, generation, purpose, altered inputs or acknowledgements, stale state, expired challenges, wrong origin and missing user verification. Exact completed retry returns the same receipt. Conflicting reuse fails. |
| Enrollment and recovery | Invalid enrollment leaves no usable wallet. Test protected development packs, interrupted writes, mismatched stores, old signatures, pending tasks, outstanding artifacts, backup restore and both supported wallet moves. |
| Protected operator journey | Repeat Proposal 33 through CLI and GUI. An assistant prepares the change but cannot approve it. Verify the sandbox provider independently, including automatic execution, step-up, denial, accounting and revocation before exhaustion. |

The unprotected Proposal 33 run establishes a baseline only. See the [protected acceptance record](single-owner-protection-acceptance.md) for results, reproduction steps and remaining gaps.

## One decision boundary

Enforce the following rules in the authoritative service and store. Classify the effect on authority, regardless of HTTP route or client. Pass verified, change-specific consent into the mutation. Reject unclassified changes. Keep provider, host and caller integrations outside this decision.

| Decision | Who can authorize it |
|---|---|
| Inspect permitted state, prepare or simulate without execution | Local session |
| Deny a pending task, revoke a grant or bridge token, disconnect a caller | Local session for immediate containment. Preserve existing scoped signed stop actions. |
| Approve one pending invocation under an existing standing grant | Owner or enrolled task approver with approve permission. Bind the exact task, recheck current grant and policies, allow no overrides. |
| Create or change authority | Owner only. Includes JIT, grant requests, grants and policy edits, approver enrollment or removal, account and OAuth changes, network trust, packs, settings, pairing confirmation, discovery listings and bridge issuance. |
| Replace the Owner Key | Offline recovery only |

A deletion can expand authority. Removing a restrictive policy requires the owner. Revocation blocks new execution but cannot recall an already issued external capability.

## Reuse the existing review and signing flow

1. **Prepare.** Extend [Proposal 33 authoring](../../src/policy/authoring.rs) to describe the semantic change and its material effects. Bind exact inputs, including credential replacements, without exposing secrets in reviews, receipts or logs.
2. **Review.** The trusted CLI or companion renders wallet-produced facts. Show who gains what, the affected resource, limits, expiry, overlaps, approval rules and changes from prior authority. An opaque digest alone is insufficient.
3. **Confirm.** Reuse [signed decisions](../../src/decisions.rs) and [authorization confirmation](../../src/policy/authorization_proof.rs). Bind purpose, wallet, ownership generation, exact change, prior state, acknowledgements, challenge, expiry and unique decision ID. Keep task decisions separate from authority changes. Do not introduce HTTP request signing or a second administrative nonce store.
4. **Commit.** Recheck current authority at the write boundary. Commit consent and the receipt claims with the policy change. Sign from those durable claims so an exact retry can recover the receipt without repeating the action. For changes spanning storage systems, fail closed until durable reconciliation.

### Interrupted account changes

For protected account connections, disconnections and network trust changes, validate the request and stage the policy changes inside a SQLite transaction. Include grant revocation and pending review cancellation in the disconnect transaction. Before writing the encrypted vault, persist a private `account-change.pending` marker containing no account data. Remove it and sync the directory only after the vault write and database commit succeed.

A surviving marker blocks new wallet writes, dispatch checks, startup and export. Recovery uses the existing offline owner reset. Preserve the last durable vault contents, invalidate derived authority, then remove the marker. The owner must inspect accounts and network trust before granting access again. Recovery does not infer the intended outcome or automatically repeat a change.

## One key and one recovery path

**Create protected by default.** Enroll one independent Owner Key before issuing a session or exposing normal routes. Validate enrollment and prove key control. Show the wallet and key fingerprint. Support a passkey with user presence and verification at a pinned HTTPS or fixed localhost origin, or an external Ed25519 signer for headless use. Keep the key separate from the wallet DID, caller keys and delegated task approvers.

Reserve `--unprotected` for explicitly selected disposable wallets with a persistent warning. Keep `--development` independent for unsigned pack admission. Existing wallets require an explicit offline decision before use. Never silently reset data or infer unprotected status from missing records.

**Persist one source of truth.** The encrypted vault owns protection mode, owner credential and generation. SQLite stores only the binding needed to detect divergence alongside operational state. Verify consistency before serving and after restore. A mismatch or interrupted transition requires explicit offline reconciliation. Restoring both files from one older snapshot cannot be detected by this comparison alone.

**Recover offline.** Use one stopped-wallet command, `signet wallet reset-owner`, under the single-writer lock with the existing vault passphrase. Use the same ceremony for initial protection of existing wallets. Explain the consequences before committing. Preserve wallet identity, credentials and historical evidence. Enroll the replacement, advance generation and invalidate old sessions, grants, delegated approvers, bridge tokens, pending tasks, reviews, challenges and in-flight connection flows. Retain paired identities without operational authority. Report invalidations and residual artifact exposure, including expiry. Keep recovery possible after interruption without enabling an unsigned fallback.

## Deferred

Automatic account reconciliation, transaction journals, online key rotation, selective recovery, additional recovery secrets, generalized roles, multiple owners, enterprise governance, external rollback witnesses, dedicated mobile or hardware displays and managed signing services require separate demonstrated needs. Keep local operation independent of Cloud.
