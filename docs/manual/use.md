---
title: Use your wallet
---
Your assistant can see “Create refund” in its list of operations. Can it refund a payment yet?

Check its grants. The listing tells the assistant how to ask. A grant tells the wallet which requests you’ve agreed to.

## Give someone access

1. [Open the owner controls](wallet-owners/owner-companion.md) on the wallet host. Check that you’re looking at the intended wallet.
2. [Choose the account and caller](wallet-owners/accounts-and-access.md). Verify the provider account and the caller’s identity before choosing what the caller can discover.
3. [Give limited access](wallet-owners/first-grant.md). Start with a single target and a short expiry. [Add a restriction](wallet-owners/policies.md) if you need to block some requests or review them first.

## Review a pending request

Open **Approvals** in the [Owner Companion](wallet-owners/owner-companion.md). Is the caller asking to use an existing grant, or asking you to give it permission for later?

For an existing grant, compare the requested action with what you expected. For a new grant, also check how many future actions the caller could take without asking you again.

Deny the request if you can’t verify the account or target. If you use an [experimental approval bridge](wallet-owners/approval-bridges.md), check which details it shares with the channel and who can respond.

## Practice with a refund

Complete [sandbox setup](sandbox.md) through the operation listing. Begin with the browser or CLI to create the two-hour permission. The file and assistant exercises use the policies from the CLI tutorial. The file exercise also needs an existing grant.

| If you want to… | Follow |
| --- | --- |
| See which amounts need approval | [Review in the browser](operators/gui.md) |
| Work entirely in a terminal | [Grant and renew from the CLI](operators/cli.md) |
| Have a colleague review a saved change | [Test a configuration file](operators/configuration.md) |
| Let an assistant draft a proposal while you keep the controls | [Review an assistant’s draft](operators/assistant.md) |

## Check usage or withdraw access

On the issuing wallet, run `signet grant describe GRANT_ID` with the ID from `signet grant list`. Compare remaining calls, budget and expiry. For a particular decision, use `signet activity list --request-id ID`. If a payment outcome is uncertain, check the provider before trying again.

[Revoke the grant](wallet-owners/first-grant.md#withdraw-access) while it still has a use left. Test with a fresh request and look for other grants covering the same action. To end the broader relationship, [review account and caller access](wallet-owners/accounts-and-access.md).
