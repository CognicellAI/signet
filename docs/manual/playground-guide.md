---
title: Try the playground
---

Open the [Signet Playground](../playground/) to try an agent request and decide what the wallet should allow. Everything runs in your browser with sample data. Use fictional inputs. No sign-in, wallet, or provider account is required.

## Follow a refund

1. Choose **Customer Support Agent** and select **Run scenario**. Follow the $18 refund through the lock to Stripe. The wallet owner above the lock sets the rules.
2. The $40 refund exceeds the $30 review threshold. Check the request in **Approvals** and choose **Approve**. The simulated provider receives the request only after the lock checks the grant again.
3. Select **Next step** and **Retry**. The agent gets the cached receipt. The budget still shows $58 used because the retry reused the request ID.
4. Select **Reset** and try a different amount. Change the threshold in **Policies**, select **Apply amounts**, and return to **Playground**. Try revoking the grant while a request is pending, then approving it.

## Try another scenario

- **Coding Agent Firewall** limits comments to one GitHub issue and messages to one Slack channel. Try changing the destination.
- **Autonomous Security Team** follows an incident through Linear, Gitea, Slack, and Twilio. Switch the agent on a step to see which permissions belong to each role.
- **Executive Assistant** checks Calendar, Salesforce, and Slack before drafting a Gmail message. Edit the draft and approve a send. A second email needs its own review.

## Read the result

**Decision** explains the outcome and usage. **Cedar** shows example policies for the selected operation. Look for `@effect("step_up")` to see when the owner must review a request. Change the refund threshold and run a new request to see the amount in cents in the policy. Earlier results keep their original settings. **A2A request** shows a fictional wallet DID, the agent’s key ID and a JSON-RPC message. **Response** shows the wallet’s reply to the agent or the owner. Compare the task ID before and after approval, then follow it in **Events**. The signature and digest are placeholders. **Provider** shows what the simulated service received and what the agent could see. **Events** follows the request through the lock. Open **Audit log** to compare attempts.

Each scenario keeps its own state in memory. **Reset** clears the selected scenario. Reloading clears them all.

The browser simulates decisions and provider responses. It runs no native Signet or Cedar engine and produces no signed evidence. The integrations illustrate workflows and do not imply an installed pack for every operation. To run Signet locally, follow the [wallet owner quickstart](wallet-owners/quickstart.md).
