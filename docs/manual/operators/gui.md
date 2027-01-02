---
title: Review a permission in the browser
---

You can use the Owner Companion to see which refunds would go through before you give anyone access. You can also inspect or renew an existing permission.

For a new exercise, follow [the shared sandbox setup](../sandbox.md) through the operation listing. Stop before issuing a grant. If you already issued one, open its card and skip creation.

## 1. Open the local companion

From the Signet checkout, in a Python 3.11 or later virtual environment, install the companion once. Start it alongside the running wallet.

```sh
python -m pip install './sdk/owner[web]'
python -m signet_owner.web --profile sandbox
```

Keep the single-use login link private. When a review asks for signed authorization, supply the proof from your enrolled approver. Keep the private key out of the form. If you use a local JWK, save the draft and [review and sign it in the CLI](configuration.md). Compare the wallet DID with the intended profile. Under **Give access**, find **Issued grants**. Look for the charge, credential handle, remaining calls, budget unit, expiry and pinned revisions. Unused allowance on an expired or revoked grant cannot be spent.

## 2. Define the two rules if missing

In **Policy Studio**, select the refund operation. Clear **Give access for future requests** while publishing a policy alone. Choose **Publish a restriction**. Leave wallet-wide use off.

1. Set ID `stripe-review`, revision `1`. Choose **Ask for approval** and **When amount exceeds**. Enter `25.00` in USD.
2. Choose **Generate Cedar**. Check that the threshold is 2500 cents and the approval guard references this exact revision. Review and confirm the policy.
3. Start a fresh draft for `stripe-ceiling`, revision `1`. Choose **Block**, the same condition and `50.00`. Check the 5000-cent ceiling, then review and confirm.

Publishing an attachment-only rule saves it for later. Which grant should it protect? You’ll choose that next. If the ID already exists, inspect its source before using it.

## 3. Check a candidate

Under **Give access**, choose the installed operation, connected agent and compatible account. Pin the test charge and `usd`. Set the preflight ceiling to 7500 in the raw cents field, the decimal total budget to 75.00, maximum calls to 3 and an exclusive cutoff two hours ahead. Verify the time zone.

Clear **Ask every time** and select both pinned revisions. Leave **Change** at **No policy change**.

The test inputs use cents. To check what happens right at the $25 threshold, enter 2500.

Under **Example grant**, choose **Proposed grant**. Fill in the charge and currency and add cases for 2500, 3000 and 5100 cents. Choose **Run suite**. Expect automatic access, owner approval and denial respectively. If any result differs, resolve it before proceeding.

Choose **Save draft for CLI** to hand off a private JSON change, or **Review change** to continue here. Compare the exact scope, UTC cutoff, warnings and attached policies. Confirm once. Verify the new ID under **Issued grants**.

## 4. Manage the lifecycle

- **Try a request or change pins** opens a simulation for an existing grant. Supply missing inputs.
- **Clone permission** opens an editable draft. A clone can overlap an existing permission. Cancel the exercise after checking the warning.
- **Review renewal** on an expired or exhausted grant starts a separate draft. Set the duration in minutes, choose **Set new expiry**, inspect the copied fields and review before confirming.
- **Revoke grant** requires typing the ID. Check for **Revoked** afterward. Remaining calls and budget show **Unavailable**. The usage counters preserve what was spent before revocation. Revocation cannot reverse a completed write or recall a signed URL already issued.

If the wallet reports a stale review, reload the grant and repeat the simulation.
