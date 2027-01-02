---
title: The lifecycle of delegated authority
description: Follow one permission from pairing through approval, spending and revocation.
---

import WalletFigure from "@site/src/components/WalletFigure";

A customer is returning three items from the same order. You’d like Clara, your shop’s AI support assistant, to handle the small refunds herself. For anything over $25, you’d like to see the details first.

When you give Clara that responsibility and set limits on it, you’re **delegating authority**. A Signet Wallet keeps the secret key to your payment account and checks each request Clara makes against the permission you gave her.

Let’s follow the three returns through one morning. We’ll use a test account and assume the payment service accepts each refund the wallet sends.

<WalletFigure scene="delegation" title="Follow the refund budget through the morning" />

Try both choices at 9:25. What happens to the last return if you decline the $42 refund? In the walkthrough below, we’ll follow the morning when you approve it.

## 9:00 am — Give Clara a limited assignment

First you **pair** Clara with your wallet so it can recognize her. Pairing answers “Who’s asking?” You still have to decide what you’ll let her do.

You issue a **grant** for the $100 payment behind order 1042. Each refund uses one call. Clara has until 11:00 am to use up to three calls and spend up to $75 USD in total. This is her only grant.

Why set two different dollar limits on top of that budget? You’re comfortable letting Clara refund up to $25 herself. For anything over $25 through $50, you want to decide case by case. Above $50, you want the wallet to refuse outright.

Clara could also have asked you for a grant. You can narrow the limits before agreeing. Either way, no money moves when you issue the grant. Watch what happens when the first item comes back.

## 9:10 am — A $20 refund goes through

Clara sends a signed request identifying the payment, amount and currency. The signature covers the exact message. The wallet verifies it, checks the active grant and evaluates your rules. This refund falls within the amount you let Clara handle alone.

Before sending the refund, Signet sets aside one call and $20. Reserving the allowance first prevents two simultaneous requests from both spending the same remaining budget. The wallet sends the refund using your account credential and returns the permitted result to Clara.

Clara has two calls and $55 left.

## 9:25 am — A $42 refund waits for you

Another item comes back. Clara asks to refund $42 against the same payment. It fits the remaining budget and falls below the $50 maximum, but it crosses your $25 approval threshold.

Signet holds the request and gives Clara a task she can track. Nothing has gone to the payment service yet. Check who asked, which account and payment Clara selected, and whether the amount and currency match your records.

If you reject the request or let the approval window expire, this refund stops here. The grant can still cover other requests.

You approve the $42. Signet checks that the grant still covers the refund, then sends it to the payment service, which accepts it. Your approval covers only this request. Changing the amount would require a fresh decision, and future requests above $25 still need your review.

That leaves one call and $13.

## 9:40 am — A smaller refund is denied

The last item costs $14. Would you expect the wallet to send the refund, ask you first or turn it down?

It’s easy to remember the $25 rule and expect the refund to go through. Take a look at the last column.

| Request | Decision | Calls left | Budget left |
| --- | --- | ---: | ---: |
| Grant issued | No payment sent | 3 | $75 |
| $20 | Allowed | 2 | $55 |
| $42 | Waiting for you | 2 | $55 |
| Same $42 request | Approved and sent | 1 | $13 |
| $14 | Denied | 1 | $13 |

The wallet refuses. Clara has a call left, but the three refunds would add up to $76. She’s a dollar short.

If you declined the $42 request in the illustration, you saw a different ending. Clara still had $55 available, so she could refund the $14 herself.

Why can’t you just approve the extra dollar? Your approval at 9:25 covered a refund within the grant. To let Clara spend more than $75, you’d have to reconsider the grant itself.

## 9:45 am — End the assignment

You revoke the grant with more than an hour left. A minute ago, a $10 refund would have fit the remaining allowance. Now the wallet refuses even that request under this grant.

Check for other grants that might independently cover the same action. Clara may still be paired and able to retrieve the result of a completed task. The two earlier refunds remain in place.

## Try changing one condition

A $51 request would have failed even at 9:00 am, when Clara still had $75 to spend. The $50 maximum applies to each refund. A $1 refund on a different payment would also fail because the grant covers only the payment for order 1042.

Try the [browser Playground](../playground-guide.md) with sample data, or continue to [The Signet trust model](trust-model.md) to see what happens if Clara is compromised.
