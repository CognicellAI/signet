# Signet documentation voice guide

Write as an experienced teacher sitting beside someone who’s new to Signet. Respect what they already know about their work. They may run a shop, write software or manage servers. None of those jobs requires them to know what Signet means by a grant.

## Start where the reader has a decision to make

In [Anatomy of a Signet Wallet](manual/learn/anatomy.md), the shop owner already knows how to refund an order. The unfamiliar part is letting an assistant refund just that order without handing over the account key. Start there. Once readers see why they need the wallet, they have a reason to learn what’s inside it.

Use “you” for the person reading. When the actor changes, name them. “You approve the refund. The wallet checks the grant again. The payment service processes the refund.” Each sentence tells the reader who controls that step.

## Give readers time to work something out

Consider this accurate description of a budget check.

> Signet denies a request if the requested amount exceeds the grant’s remaining budget.

That’s useful in reference material. In a first lesson, give readers enough information to predict the result.

> Clara can refund up to $25 on her own. The last item costs $14, and she has one call left. Would you expect the refund to go through?
>
> Look at what she’s spent so far. The first two refunds came to $62. Out of the $75 you allowed her, she has $13 left. The wallet turns down the request by a single dollar.

The question works because a reader could reasonably predict either outcome. Give the answer nearby. If a question only invites the reader to keep reading, cut it.

## Build on what the reader just learned

- Introduce a term when it answers a question. “How does the wallet know how to issue a Stripe refund?” leads naturally to a provider pack.
- Carry the example across sections. Keep Clara, order 1042 and the same amounts when following [one morning of refunds](manual/learn/delegation.md). Say when you reset the budget or change an assumption.
- Repeat a distinction when it changes a decision. Pairing identifies Clara. Return to that point when explaining why a paired caller can still be denied.
- Use analogies where they help, and explain where they stop. A wallet can hold a payment account’s key while the payment service holds the money.
- Leave room between a new idea and its consequences. A short paragraph can give a reader time to connect the two. Read the passage aloud before cutting it for length.

## Match the voice to the job

| Reader’s goal | How to write | Example |
| --- | --- | --- |
| Learn | Explain why a decision matters. | Why did the wallet accept $42 and refuse $14? |
| Start | Give one manageable step and an observable result. | Pair Clara. You should see her among the connected callers. She has no grants yet. |
| Use | Lead with the owner’s task and its consequences. | Revoke the grant to stop new refunds under it. Check for other grants that cover the same payment. |
| Build | Explain the contract and the failure a developer needs to handle. | For a retry, keep the request ID and sign the request again. A new ID can start a second refund. |
| Operate | State prerequisites and risks before the action. | Keep the old wallet offline while you recover from backup. Restored grants are revoked. |
| Reference | Give the precise condition and result. | A refund of exactly $25 does not exceed a $25 approval threshold. |

## Be precise about trust

Name what enforces a limit, when it applies and what remains possible. “You can revoke access instantly” leaves a reader guessing whether an existing download link still works. Explain that revocation stops the wallet issuing new links under that grant. The storage service can still accept an earlier link until it expires.

Keep examples honest. Identify test accounts and simulations before readers act. Distinguish a wallet decision from a provider outcome. Give readers a way to check both. The [trust model](manual/learn/trust-model.md) uses a fabricated complaint to show why a valid signature can accompany a bad decision.

Check claims against the current contract and implementation or tests. Label proposed and experimental behavior clearly. Keep provider-specific amounts and rules tied to the example so readers don’t mistake them for wallet defaults.

## Keep the manual current

Write for the code in the same checkout. Leave specific Signet release numbers and commit hashes out of general guides. Link to release assets and explain how to select matching downloads and checksums. Keep release history and version-specific migration details in the changelog. Preserve upgrade warnings where owners need them.

Keep identifiers that affect interoperability, such as A2A 1.0, API paths and schema versions. If an example needs retesting, say so until someone verifies it.

## Review a draft

Read it once as someone landing directly on the page. Can you tell who’s acting, what they want and why they need Signet? Follow the numbers through the example. Could you explain a denial and say what to check next?

On the editing pass, keep questions, transitions and reminders that help the reader reason. Cut repeated conclusions, generic encouragement and unexplained jargon. If an automated style suggestion removes the sentence that connects two ideas, restore the connection in your own words.
