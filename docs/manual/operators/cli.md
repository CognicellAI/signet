---
title: Grant and renew access from the CLI
---

For the next two hours, you want a support agent to refund one test payment. You’ll allow up to three calls and $75 in total. You want to review anything over $25 and block anything over $50.

You can test all three outcomes locally. This exercise stops before the wallet sends a refund to the provider.

## 1. Select a wallet

Use a development wallet with a paired caller, the reviewed Stripe example installed, and a sandbox credential. For a new setup, start with [the first sandbox delegation](../sandbox.md). Stop at the listing step. Check the account in the provider console and choose a fresh, unrefunded $100 USD test charge. A handle is only a label.

In each terminal select your profile. Substitute your profile name throughout.

```sh
export SIGNET_PROFILE=sandbox
signet configure get
```

For an agent using a local DID mirror, save the existing trusted directory once. Skip the first command for public DID resolution. Start the wallet only if stopped.

```sh
signet configure history "$HOME/.signet/codex-stripe/history"
signet wallet start
```

A one-time `wallet start --history-dir PATH` overrides the saved path. Use `signet configure clear-history` to remove it. If a saved directory disappears, startup stops. Check the directory before restoring it.

## 2. Check what's already authorized

In your second terminal run the following.

```sh
export SIGNET_PROFILE=sandbox
signet wallet status
signet account list
signet agent list
signet pack describe stripe.refund.create.v1 --plain
signet grant list
signet policy list
```

Confirm the DID and account. A unique account label also works for `signet agent describe LABEL` and `grant create --agent LABEL`. Compare the full DID before issuance. Inspect any existing grant with `signet grant authority GRANT_ID`. If it already covers the request, avoid adding overlapping access.

## 3. Set limits and rules

```sh
signet --owner-sign-key owner-private.jwk grant create --cli-auto-prompt
```

| Prompt | Enter |
|---|---|
| Caller, account, operation | Select the paired agent, sandbox handle and refund operation |
| Charge and currency | Your test charge and `usd` |
| Reason and other optional restrictions | Leave blank |
| Maximum amount in decimal currency | `75.00` |
| Maximum calls and duration | `3` and `2h` |
| Total budget | `75.00` |
| Approval | `rules` |

Why enter $75 twice? Before sending a refund, the wallet checks how much has already been refunded on this charge. That check includes earlier refunds made outside this grant. The grant budget tracks only what the agent spends under this permission.

For example, if someone already refunded $10 directly through the provider, the charge has $65 left under the ceiling. A new grant could still show $75 unused.

If both policies already exist, inspect their sources with `signet policy describe stripe-review` and `signet policy describe stripe-ceiling`. Attach revision 1 of each and skip both new thresholds. Otherwise enter `25.00` for **Ask above** with ID `stripe-review` and revision `1`, then `50.00` for **Deny above** with ID `stripe-ceiling` and revision `1`. Each new policy is saved separately. It applies only where attached.

## 4. Simulate, then decide

Enter `25.00 30.00 51.00` at the simulation prompt. The first amount lands exactly on the threshold, so expect an automatic allow. The second needs your approval (a step-up). The third exceeds the maximum, so expect a denial. Stop if any result differs.

Simulation neither issues a refund nor checks live provider balances. Before you confirm, verify the exact charge, both policy pins, 7500 cents, three calls and the cutoff. Decline to leave the grant unissued, or confirm and record its new ID.

```sh
signet grant authority GRANT_ID
signet --owner-sign-key owner-private.jwk approval watch
```

Only an actual caller request can create a pending approval. Stop watching with Ctrl+C. When the grant expires or runs out, review a fresh two-hour successor if the agent still needs access.

```sh
signet --owner-sign-key owner-private.jwk grant renew GRANT_ID --ttl 2h
```

This preserves the old usage record and creates a separate full allowance after confirmation. Give the caller the new ID. For a different payment use a [draft](configuration.md) and change the target before review. Revoke each unneeded grant using `signet grant revoke GRANT_ID`. Inspect again and confirm the revoked state.
