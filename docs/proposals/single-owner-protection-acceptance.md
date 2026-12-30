# Proposal 34 acceptance record

30 December 2026 UTC · macOS · branch `feat/proposal-34-owner-protection` · [PR #78](https://github.com/CognicellAI/signet/pull/78)

The [owner protection proposal](single-owner-protection.md) asks whether a session holder can authorize a change without the independent signer. The P0 cases below passed on disposable wallets. The caller, delegate and owner used different keys. Test code controlled the fixtures and signers. These checks establish what each interface accepts, without testing host isolation.

## Results

| Decision | Observed result | Executable evidence |
|---|---|---|
| Can a session increase authority before any delegate is enrolled? | Pairing, settings, listings, account changes, network trust, approver enrollment, pack installation, bridge issuance and approvals returned 401. The session matrix left the ownership digest, empty account inventory and zero usage unchanged. The protected SDK test also paired a valid caller with owner consent. | [Owner API tests](../../tests/wallet.rs), [protected SDK journey](../../sdk/owner/tests/test_live.py) |
| Can a session remove a restriction or issue a grant? | The session prepared a deletion and supplied the exact policy ID. Confirmation returned 401 and the policy stayed enabled. Unsigned grant creation, unsigned credential replacement and delegated grant confirmation failed. The bridge could not access authoring routes. | [Policy confirmation](../../tests/wallet.rs), [bridge tests](../../tests/support/bridge.rs) |
| Can a session approve an invocation? | Both unsigned JIT and standing approvals failed. A real signed caller request stayed pending after both HTTP and direct service attempts, with zero calls used. A delegate could approve that step-up once. Overrides and delegated grant issuance failed. | [Protected step-up and grant request](../../tests/support/bridge.rs) |
| What happens on bad input or missing state? | Unknown task returned 400. With the ownership table unavailable, both approval paths and bridge issuance returned 503. Both tasks stayed pending. A vault and database mismatch failed in the running service and on reopen. | [Session and binding tests](../../tests/wallet.rs) |
| Can a proof be reused? | Wrong key, wallet, generation, purpose, challenge, expiry, acknowledgements and altered inputs failed. Retrying an approved step-up returned the original receipt with one use. Retrying a grant request issued one grant. Synthetic passkey assertions rejected wrong origins and missing presence or verification. | [Owner protection](../../tests/wallet.rs), [signed decisions](../../tests/support/bridge.rs) |
| What survives recovery? | Invalid enrollment left no usable vault. Reset advanced generation, rejected the previous session and key, revoked one grant, one delegate and one bridge token, canceled two pending tasks and retained a completed task. The report included its seeded artifact expiry. Backup restore and handoff retained protection and rejected old challenges. | [CLI enrollment](../../tests/owner_cli.rs), [offline recovery and transfer](../../tests/wallet.rs) |

## Defects fixed

* **Lost approval response.** The owner endpoint rejected a repeated signed approval with HTTP 400 because the task had already left the queue. The [runtime](../../src/runtime.rs) now uses a [receipt-only path](../../src/decisions.rs) that verifies the signed purpose, target and proof. It cannot dispatch. A completed JIT request can now have a grant ID, so the stored task's current grant ID alone cannot identify the original decision.
* **Proof entry cleared the review.** The [companion](../../sdk/owner/src/signet_owner/studio.js) now treats the signature field as consent input. Pasting a proof preserves the reviewed change. Editing the proposed authority still invalidates the review.

## Interruption regressions

The [wallet integration suite](../../tests/wallet.rs) exercises `interrupted_connect_requires_reset`, `interrupted_network_change_requires_reset` and `interrupted_disconnect_requires_reset`. Each test forces a deferred SQLite constraint to fail at commit after a real encrypted vault write. The network case revokes trust without contacting a provider.

All three returned HTTP 503 with recovery instructions. The pending marker remained, no success receipt committed, dispatch verification failed, and neither startup nor export succeeded. Invalid recovery input left the marker in place. A valid offline reset revoked the outstanding grant and cleared the marker. The protected wallet reopened with the last durable account state. These are commit-failure tests, not power-loss simulations.

## Operator evidence

The Chrome test provisioned a fixture account and caller before enabling protection. It used the companion to issue a two-call grant, approve one invocation, and revoke the grant. The CLI signed the challenges outside the page. A subsequent invocation failed and the wallet reported one use and a revoked grant.

In the earlier protected Stripe sandbox run, the dashboard independently showed two refunds, $20 automatic and $30 after owner approval, on a $100 charge. Signet denied $51 under the policy ceiling and $25.01 with $25 remaining. A $1 attempt after revocation returned `grant_revoked`. Final usage was two of three calls and $50 of $75. The CLI handled approval and revocation in that run. No additional Stripe transactions were made during these regression tests.

## Reproduce

Use a machine with loopback sockets, Chrome, Python 3.11 or later, the owner SDK web dependencies, pytest, pytest-asyncio and Playwright. Run from the Signet root.

```sh
cargo test --locked --test wallet --test owner_cli
cargo clippy --locked --test wallet --test owner_cli -- -D warnings
cargo fmt --all -- --check
cargo build --locked --bin signet
PYTHONPATH=sdk/owner/src SIGNET_BIN="$PWD/target/debug/signet" python3 -m pytest -q \
  sdk/owner/tests/test_live.py::test_protected_owner_journey \
  sdk/owner/tests/test_live.py::test_protected_browser_grant_step_up_and_revoke \
  sdk/owner/tests/test_web.py sdk/owner/tests/test_client.py sdk/owner/tests/test_review.py
```

The initial run passed 73 wallet tests and five CLI tests. The ignored test regenerates public demo recordings. Formatting and targeted Clippy passed. All 21 selected Python checks passed, including both protected journeys. Starlette emitted one deprecation warning about its test client using httpx.

## Limits of this run

The browser fixture and Stripe dashboard provide separate evidence. A protected Stripe run performed entirely through the companion remains unverified. The passkey checks use simulated assertions. They do not establish physical authenticator behavior. The unavailable-store and recovery tests seed SQLite state and do not simulate every interruption during vault replacement. Release CI and merge readiness are separate checks.
