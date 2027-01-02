---
title: Choose your first experience
---

If this is your first visit, [open the browser Playground](playground-guide.md). It uses sample data. You won’t need to download anything or connect a payment account.

## Try a decision

Follow the customer support scenario. The first refund is $18. The next is $40, and the Playground asks you to review anything above $30. These are the simulator’s own settings, so expect different numbers from Clara’s shop in [Learn](learn/delegation.md).

Approve the second request. Before you choose **Retry**, check how much the agent has spent. The total should stay at $58 because the agent asked for the same receipt again.

Now reset the scenario. This time, revoke access while the second request is waiting. Open **Approvals**. You should see that the pending request was rejected.

## Prefer to run the software yourself?

Choose just one route. The download demo cleans up when it finishes, so you can skip it if you’re ready to create a wallet you’ll keep.

| What you want to try | What you’ll need | Where to start |
| --- | --- | --- |
| Watch Signet block access to the wrong file | A Signet checkout with the S3 fixture, the binary and Python 3. The demo creates a temporary wallet. | [Local download demo](wallet-owners/quickstart.md) |
| Keep a wallet and use your own provider | An installed binary, a reviewed pack, an account and a caller to pair | [Set up your wallet](wallet-owners/setup.md), then [issue a grant](wallet-owners/first-grant.md) |
| Test refund rules with a development wallet | A Stripe sandbox, a signed caller request and reviewed example files | [Sandbox delegation](sandbox.md) |

Want to practice giving and withdrawing access without a provider account? The [local grant exercise](source-walkthroughs.md#approve-and-revoke-a-test-grant) plays both parts in one terminal.

Already have a running wallet? [Open the owner controls](wallet-owners/owner-companion.md) to review what’s connected before adding another account.
