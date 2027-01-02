---
title: Give an agent limited access
---
Your support team wants an assistant to look up one issue in the team’s tracker. The assistant runs in another service. How much access does it need?

For a single lookup, you can grant one read of that issue. The team keeps the tracker credential in its own wallet.

## Before the request

Open the [Owner Companion](owner-companion.md) for your wallet. In an organization, an operator may install the manifest and arrange access to those controls. Confirm which tracker account the wallet will use and which agent is asking to connect. Pairing identifies the agent. You still decide what it may do.

## Make the decision

1. **Choose what the agent can discover.** List the issue-read operation for the paired agent if it needs to find it. A listing lets the agent learn what inputs a read requires.
2. **Review the requested scope.** Ask the caller to submit the read with a request for one use. Open **Approvals** and match the pending task to the request. Check the agent identity, provider account, operation and issue ID. Reading an issue and posting a comment have different effects.
3. **Set the limits.** For a single lookup, approve one read of that issue with a short expiry. If the requested scope is too broad, narrow it where supported or deny the request. For recurring work, choose a standing grant with the intended targets, duration and allowance.
4. **Check the outcome.** Find the request in the wallet’s task history. A completed read means the wallet returned the allowed fields. The requesting app is responsible for delivering the answer to its user.

## Withdraw access

If the assistant has already used its only read, another read would fail even with the grant still in place. How could you tell whether revocation worked?

On the wallet host, run `signet grant list`. Check the caller and target with `signet grant authority GRANT_ID` before running `signet grant revoke GRANT_ID`. Replace `GRANT_ID` with the same ID both times. To check revocation, use a fresh request against a grant that still had a use remaining. Retrieving the result of an earlier task can still succeed. Check for other grants that independently authorize the same action.

See [accounts and access](accounts-and-access.md) for the difference between revoking a grant, disconnecting an agent and removing an account. To rehearse those decisions with sample data, try the [optional grant exercise](../source-walkthroughs.md#approve-and-revoke-a-test-grant).
