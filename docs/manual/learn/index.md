---
title: What is Signet?
---
When you give an application a key to your account, it can use whatever permissions come with that key. What if the application only needs to read one support ticket this afternoon?

Signet is open-source software you can run to handle that request. You connect your account to a wallet and give the application permission to read the ticket once. The wallet checks the request, uses the account key and returns the permitted information. If the application asks to read a second ticket, that permission won’t cover it.

An AI assistant can ask in exactly the same way. You can decide which actions need your approval even if someone else runs the assistant.

## Meet Clara

Clara helps with returns at a small shop. Follow one order through these chapters.

1. [Anatomy of a Signet Wallet](anatomy.md) explains how the wallet recognizes Clara and keeps the payment key out of her hands.
2. [The lifecycle of delegated authority](delegation.md) follows three returns. Why does a $42 refund go through while a $14 refund fails?
3. [The Signet trust model](trust-model.md) asks what happens when a customer convinces Clara to request a refund for an item they never returned.

## Who runs the wallet?

You can look after the machine yourself or ask an operator to run it for you. Either way, you decide what access to give.

Do you need a Signet Cloud account? No. If your organization does use Cloud, joining the organization or connecting the wallet gives you no automatic access to the accounts inside. The wallet still checks each request locally.

See [who makes each decision](../start.md) for a reporting app example, or [try Signet](../getting-started.md). Keep the [glossary](glossary.md) handy as you go.
