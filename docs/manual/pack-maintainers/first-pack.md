---
title: Build and distribute a connector pack
---
A pack maintainer translates a provider’s published interface into operations that wallet owners can authorize. Start with the provider contract, a publisher identity and a wallet suitable for testing. Maintainers can work independently of the Signet engine and the people who operate the destination wallets.

1. **Inventory the provider.** Import its OpenAPI document or query its MCP tool catalog. For authenticated discovery, record the account or scope used to capture the inventory.
2. **Select and review operations.** Choose the operations you can support. For each, specify the provider call, validated inputs, enforceable target limits and output fields. Keep unsupported entries as drafts with a reason.
3. **Build and sign the pack.** Give it a stable pack ID and a version. The index records the reviewed manifest digests. Sign it with the publisher identity and tell owners how to verify the expected publisher DID.
4. **Verify it as a recipient.** Install the release in a test wallet. Check the receipt against the expected publisher, version and digest. Exercise an allowed and a denied invocation with suitable test credentials. Installation alone creates no grants or agent listings.
5. **Distribute the reviewed release.** Share the signed directory, compatibility information and tests through your distribution channel. Git is one option. The receiving wallet’s owner or operator chooses whether to install it.

See [operation review](review.md) for manifest requirements and [release maintenance](releases.md) for updates. The [optional pack walkthrough](../source-walkthroughs.md#build-a-pack-from-a-sample-specification) builds a signed GitHub issue-read pack from a sample specification.
