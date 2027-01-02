---
title: The Signet trust model
description: What a wallet can enforce, what you still rely on and how to test the boundary yourself.
---

import WalletFigure from "@site/src/components/WalletFigure";

A customer tells Clara, your shop’s AI assistant, that they returned an item yesterday. Clara believes them and requests a $20 refund. Now imagine the customer made up the whole story. Clara would send exactly the same request.

Could your Signet Wallet tell the difference?

The wallet can check which payment Clara wants to refund and whether you’ve allowed her to spend $20. It can even verify that Clara signed the exact request it received. None of that tells you whether the item arrived back at your shop.

To decide how much freedom to give Clara, it helps to look at what the wallet can check for you and where you’ll need another source of evidence.

## What if Clara follows the wrong instructions?

Say you let Clara refund one specific payment up to three times in two hours, with $75 to spend in total. You require approval above $25 and block refunds over $50.

<WalletFigure scene="trust-model" title="Try a refund against the shop rules" />

Leave the amount at $20 and change only the customer’s story. Does the decision change? Now select **Ask me about every refund**. The story is still outside the wallet’s view, but you’ve given yourself a chance to check it.

For the examples below, reset the controls. Treat each row as the first request, with the full $75 available.

| Clara asks for | What the wallet does | What protects you |
| --- | --- | --- |
| $1 against a different payment | Denies the request | You selected a specific payment. |
| $42 against the selected payment | Waits for you | You required review above $25. |
| $20 against the selected payment for a made-up complaint | Can send the refund | The request fits every rule. Only someone checking the return can spot the problem here. |

If you’d want to check the returns register even for $20, require your approval for every refund. Look up the return yourself before agreeing. Asking Clara to explain what happened may just get you the same convincing story she heard.

## What does a signature prove?

Suppose Clara really did ask for $20, but someone changed the amount on its way to the wallet. Would that get through?

Clara’s digital signature covers the exact message she sent. Changing $20 to $200 would invalidate it.

Now suppose someone has Clara’s signing key. They can sign a fresh request that passes this check. That’s why the wallet goes on to ask what Clara is allowed to do, even when the signature is valid.

## How the wallet checks permission

Signet uses a local rules engine called Cedar to check Clara’s current permission (her **grant**) and any restrictions you’ve added. No AI model decides whether to make an exception. If Signet can’t establish permission, it stops. An optional external policy service can block an action the wallet would allow, but it can’t override a refusal.

### Two requests arrive at once

With $30 left, Clara submits two $20 refunds. The wallet sets aside the money and a call before sending the first refund, leaving only $10 for the second. This works as long as you keep one wallet active. Two independently running copies would each see their own balance.

### The payment service’s reply goes missing

Imagine Clara asks for a refund and the connection drops. The payment service may have processed it already. Sending a second request could refund the customer twice.

Signet gives Clara a way to follow up. It keeps track of the caller and the ID of each request. If Clara signs the same request again with the same ID, she can recover the existing task. A new ID could start another refund. Check the original task and the payment service’s records before starting over.

## Where does control end?

You can withdraw a grant at any time. What that means in practice depends on how far the work has already gone. Compare a refund with a file download.

### A refund already sent

For a refund, Signet constructs the payment request, adds the credential for the approved destination and returns selected result fields to Clara. Revocation prevents new uses of that grant. It cannot pull back a request already sent, undo a completed refund or erase information Clara already received.

### A download link Clara hasn’t used yet

For a document download, Signet can instead issue a signed link to one file. The storage service checks the link and its expiry. Anyone who obtains a usable link may be able to download the file until it expires. A limit of one link issued does not necessarily mean one download.

Revoking the grant stops new links under that grant. Protect an issued link like a secret and choose a short lifetime. Once someone downloads a copy, expiry cannot erase it.

## What still needs your protection?

Protect access to the machine running Signet and to your owner session. A session token lets someone inspect activity, deny requests and revoke access. A protected wallet also checks your signature before it grants more access. Keep your signing key separate. Someone who controls the running host could still interfere with the wallet or use credentials on that machine.

Check whether Clara already has her own API key. She could use it to reach the payment service directly, bypassing every rule in the wallet. Remove credentials she no longer needs.

Before connecting a live account, review the provider pack. It describes where Signet sends requests, which limits apply and what information comes back. Give the wallet only the provider permissions the operation needs.

If you move the wallet, a planned handoff retires the old copy and preserves grants and usage. Restoring from a backup revokes the restored grants. Both procedures invalidate pending approvals. Keep the old copy offline and review access before resuming work.

You can run a wallet without Signet Cloud. Joining a Cloud organization or enrolling a connector gives neither the organization nor the connector permission to use your accounts.

## Check the boundary yourself

Use the [browser tutorial](../operators/gui.md) to simulate three amounts against the same test payment and an unused grant. At $25, expect automatic permission. At $30, expect a pause for approval. At $51, expect denial. Simulation lets you inspect the local decision without issuing a refund.

Then try [revoking a grant with a use remaining](../wallet-owners/first-grant.md#withdraw-access). Check a fresh request that would otherwise succeed. If it still succeeds, look for another active grant or a route that bypasses the wallet before trusting the setup with a live account.

For a closer look, read [Anatomy of a Signet Wallet](anatomy.md) or follow [one grant from creation to revocation](delegation.md).
