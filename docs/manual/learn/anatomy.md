---
title: Anatomy of a Signet Wallet
description: Meet the parts of a Signet Wallet through a shop owner's first delegated refund.
---

import WalletFigure from "@site/src/components/WalletFigure";

Imagine you run a small shop. A customer has returned a $42 item, and you’d like Clara, your AI support assistant, to arrange the refund.

Clara needs a way to reach your payment account. You could give her the account’s secret key, but that key might let her refund any order in the shop. How do you give her access to just this one?

That’s what a Signet Wallet is for. It’s software you run that keeps the key and uses it on your behalf. Clara asks your wallet for the refund. You decide which requests it can handle on its own and when it needs to ask you first.

So what’s in this wallet? The money stays with your payment service. Inside the wallet are the keys to your accounts and a record of who may use them, for what purpose and within what limits.

## A map of your wallet

<WalletFigure scene="anatomy" title="Explore the parts of a Signet Wallet" />

Start with Clara in the illustration. She’s the one asking for the refund, so Signet calls her the **caller**. A business application, a scheduled job or another wallet can be a caller too.

Try selecting **Vault**. Clara can ask the wallet to use the payment key, but she can’t take it out of the vault.

As the owner, you have separate controls for connecting accounts and giving or withdrawing permission. Clara can ask for a refund without having access to those controls.

## How the wallet recognizes Clara

Two assistants could both go by the name Clara. When you **pair** Clara with your wallet, you establish which digital identity belongs to the assistant you use.

Who can give Clara permission? When you set up a protected wallet, you register a public **Owner Key**. You keep the matching private key separately. When you grant Clara access, the wallet checks your signature before it accepts the change.

Clara and the wallet each have a private key for signing messages and a public key for checking signatures. When Clara asks for a refund, the wallet uses her public key to check who signed the request.

You can let Clara look up the actions she can request and the details she needs to supply. Even if she knows exactly how to ask for a refund, she still needs your permission to issue one.

## How the wallet connects to your shop

Suppose you use Stripe to take payments. How does a newly created wallet know how to issue a Stripe refund?

It learns from a **provider pack** you review and install. Stripe is the provider. The pack describes the individual actions, or **operations**, that Signet can perform with that service. A new wallet starts with no provider operations.

For a refund, the pack tells Signet which details to accept, where to send them, which limits it can enforce and what Clara may see in the reply.

There’s still a question the pack can’t answer. Which shop account should the wallet use?

You answer that by connecting an account. The secret key that lets Signet use it is called a **credential**. With local storage, Signet keeps the key in an encrypted vault.

The same pack can work with a test account and a live account. We’ll use a test account here so you can follow along without moving real money. Verify the account with your payment provider before giving Clara access.

## What Clara may do

At this point the wallet recognizes Clara and knows how to refund a payment. What would happen if she asked for the $42 now?

The wallet would still need your permission. You give it by issuing a **grant**, a record of exactly what you’re allowing Clara to do. Here’s one way to set it up, using the rules from the [operator tutorial](../operators/gui.md). You select the specific payment behind order 1042.

| Your decision | Example |
| --- | --- |
| Who can ask? | Clara |
| Which account and action? | Create a refund in the shop’s test account |
| Which payment? | The $100 payment for order 1042 |
| How long? | Two hours |
| How many refunds? | Up to three |
| How much altogether? | Up to $75 USD |

You attach two rules to the grant. Signet asks you about refunds over $25 and blocks any refund over $50, even if you’d approve it. These rules are called **policies**. They can narrow a grant, but they give Clara no access on their own.

What if another item from the same order has already come back? Select **Usage**. If Clara has already refunded $20 under this grant, she has at most two more refunds and $55 left. The payment service may set additional limits.

## What Clara gets back

Now we can answer the question we started with. Clara’s $42 refund falls between $25 and $50, so the wallet waits for you. If you approve and the request still meets your rules, the wallet builds the payment request and adds the key when it sends it to the approved service.

Clara never sees the key. She gets only the parts of the reply the operation allows, such as a refund ID.

Signet tracks each request as a **task**. You can see whether it’s waiting for your approval, finished or failed. Recent wallet activity can help explain the decision. To confirm that money moved, check the payment service’s records.

## What makes this wallet yours?

You can run Signet without a Signet Cloud account. The wallet has its own verifiable identity, called a `did:webvh` identifier. Callers can check the history of that identifier to verify that they’re still talking to your wallet after you move it to another machine or change its domain. A planned move preserves the record of revoked grants and allowances already spent. Keep only one copy active at a time.

Follow [the lifecycle of delegated authority](delegation.md) to see what happens when Clara asks for that $42 refund.
