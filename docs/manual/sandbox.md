---
title: Your first sandbox delegation
---

You’ll start by testing a refund rule locally. Later, you can send requests to Stripe’s sandbox and compare the refunds there with the wallet’s counters.

You’ll need a Stripe sandbox, a caller that can [pair and submit signed requests](build.md), a local Signet installation and a reviewed Registry checkout. Keep the caller’s signing key on the caller side. For a rehearsal without credentials, use the [Playground](playground-guide.md).

## Prepare a test wallet

Work in a private directory outside the checkout so you won’t accidentally commit the owner key. Use the same directory in both terminals. Use a new development profile for unsigned examples. Replace the example address with your DID address before running the commands.

If the wallet already exists, select it with `signet configure set /absolute/wallet/path --expected-did DID --profile sandbox` and skip creation.

A new wallet starts with no provider operations. A conflicting digest for the same operation ID is rejected even while stopped. Use a separate development wallet for conflicting versions.

```sh
signet configure --profile sandbox
export SIGNET_PROFILE=sandbox
umask 077
signet wallet generate-owner-key --private-out owner-private.jwk --public-out owner-public.json
signet wallet create --owner-key owner-public.json --development --address https://wallet.example.org
signet pack search stripe
```

Search reads public metadata without sending credentials. For a fresh wallet use version 3. Obtain the exact bundle digest independently from the reviewed Registry checkout in `development-lock.json` under `example/stripe@3`. The example is unsigned. Stop if search and the reviewed digest disagree. Existing version 2 installations can continue with local approvals. Do not install a conflicting version over a pinned operation.

```sh
signet --owner-sign-key owner-private.jwk pack add-development example/stripe --version 3 --live --confirm-sha256 REVIEWED_SHA256
signet wallet start --public-url http://127.0.0.1:8090
```

Keep the private JWK outside the wallet and away from the caller. The `--live` flag retrieves the Registry bundle while the wallet is stopped. Startup runs in the foreground. In a second terminal select the same profile. Use a sandbox credential and a fresh, unrefunded USD 100 sandbox charge. No network call is made when sealing a static token. Check the sandbox independently in Stripe before continuing.

```sh
export SIGNET_PROFILE=sandbox
signet wallet status
signet pack describe stripe.refund.create.v1 --plain
signet --owner-sign-key owner-private.jwk account connect stripe --name stripe-test
```

The caller creates a signed Connect request in its own environment using the wallet DID. The owner inspects and confirms that request. Review existing listings before replacing them. Pairing and listing alone grant no access.

```sh
signet --owner-sign-key owner-private.jwk agent pair --request connect.json --out confirmation.json
# Return confirmation.json privately to the app and substitute its DID below.
signet agent list
signet agent listing list CALLER_DID
signet --owner-sign-key owner-private.jwk agent listing set CALLER_DID stripe.refund.create.v1
```

## Choose how to review the permission

Stop here if you’re following the [browser](operators/gui.md) or [terminal](operators/cli.md) exercise. Both use a two-hour grant. Keep this profile and the same test payment. Choose one route to avoid overlapping grants.

To continue here with a shorter, 30-minute grant and actual sandbox calls, run the following command.

```sh
signet --owner-sign-key owner-private.jwk grant create --cli-auto-prompt
```

1. Select the caller, account and refund operation. Pin one charge and currency `usd`. Leave optional invocation fields blank unless intended as restrictions.
2. Enter 75.00 for the decimal charge cap, 3 calls, 30m, and a 75.00 total budget. Choose `rules` to allow automatic calls where permitted.
3. Create two attachment-only revisions. Set `refund-review@1` to ask for approval above 25.00 and `refund-ceiling@1` to block refunds above 50.00. Confirm each policy separately. Saved policies can be reused if you cancel issuance.
4. Simulate `25 25.01 50 50.01`. What difference does one cent make? Exactly $25 should pass. Both $25.01 and $50 require approval. At $50.01 the wallet must refuse. Stop if any result differs.
5. Verify the caller DID, account handle, target, expiry, policy revisions, limits, warnings and manifest before confirming.

```sh
signet grant list
signet --owner-sign-key owner-private.jwk approval watch
```

## Send test refunds

The next requests reach Stripe’s sandbox when allowed. Verify test mode and the charge again before proceeding.

Have the paired caller name the grant you just issued. Leave out any request for a new grant (just-in-time access, or JIT). Send each amount as a separate action and check its outcome before moving on.

| Request | What to expect | Budget left |
| --- | --- | ---: |
| $51 | The wallet blocks the request above $50. | $75 |
| $25 | The refund goes through at the automatic limit. | $50 |
| $30 | The wallet waits. Approve only the expected request and poll the original task until it completes. | $20 after approval and execution |
| $21 | The wallet refuses the refund. It would exceed the budget by $1. | $20 |
| $20 | The last call uses the remaining budget. | $0 |

Check Stripe for exactly three refunds totaling $75. Someone else could have refunded the charge since the wallet last checked it. If you’re unsure whether a refund went through, compare the provider’s records with the original task before retrying.

```sh
signet activity list
signet grant describe GRANT_ID
signet grant revoke GRANT_ID
```

When `signet invoke` reports `policy_denied` (exit 5), give the request ID to the wallet owner. On the issuing wallet, run `signet activity list --request-id ID` and match the caller, operation and grant. The wallet keeps specific reasons such as `grant_revoked` and `grant_budget_exceeded` in owner activity.

An empty result means no matching recent events are available. Reconcile unknown outcomes before retrying.

For an independent revocation check, revoke before exhaustion and expiry, then attempt an otherwise eligible request. Check wallet and provider records. A previously issued artifact may survive revocation until its own expiry.
