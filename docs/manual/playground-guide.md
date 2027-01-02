---
title: Try the playground
---

Open the [Signet Playground](https://signetlock.dev/playground/) to try an agent request and decide what the wallet should allow. The Playground runs in your browser with sample data. You can start without an account or a wallet.

## Follow a refund

1. Choose **Customer Support Agent** and select **Run scenario**. Follow the $18 refund through the lock to Stripe. The wallet owner above the lock sets the rules.
2. The $40 refund exceeds the $30 review threshold. Check the request in **Approvals** and choose **Approve**. Signet checks the grant again before sending the refund to Stripe.
3. Before you select **Next step** and **Retry**, add up the two refunds. You should see $58 spent. Does retrying change that figure? The agent used the same request ID, so the wallet returns the saved receipt and the total stays at $58.
4. Select **Reset** and try a different amount. Change the threshold in **Policies**, select **Apply amounts**, and return to **Playground**. Choose an amount above your new threshold that still fits the grant. While the request waits for approval, revoke the grant. Open **Approvals** to see the rejected request. Revocation is permanent. Use the incident switch for a temporary pause, or **Reset** to start the scenario with fresh grants.

## Try another scenario

- **Coding Agent Firewall** limits comments to one GitHub issue and messages to one Slack channel. Try changing the destination.
- **Autonomous Security Team** follows an incident through Linear, Gitea, Slack, and Twilio. Switch the agent on a step to see which permissions belong to each role.
- **Executive Assistant** checks Calendar, Salesforce, and Slack before drafting a Gmail message. Edit the draft and approve the email. A second email needs its own review.

## Read the result

In **Decision**, check how many calls the agent has left. Open **Cedar** and look for `@effect("step_up")` to see when the owner needs to step in. Change the refund threshold and run another request. The rule shows the new threshold in cents.

To follow a request through the wallet, find its ID in **A2A request**. Compare the task ID in **Response** before and after approval. In **Events**, expand a row to see who made the decision and when.

The agent now has a receipt. How much of the payment service’s reply did it actually see?

Open **Provider** to compare the original reply with what the agent received. For a Stripe refund, look for the customer’s email address. Signet removes it before returning the receipt.

**Reset** clears the selected scenario. Reloading clears them all. To run Signet locally, follow the [wallet owner quickstart](wallet-owners/quickstart.md).
