---
title: Ship updates and handle provider changes
---
Keep the pack index, reviewed manifests and tests together in version control. When you publish, the command writes `pack.json` and the reviewed manifests to the directory you choose. Distribute that directory with its version and the expected publisher identity.

The owner uses the publisher signature to verify the index and the digests of the files it lists.

For a first release, [review one operation](review.md) and [practice signing and installation](../source-walkthroughs.md#build-a-pack-from-a-sample-specification). For an update, keep the original `reviewed.json` and [rerun the pack checks](first-pack.md#test-what-leaves-the-wallet) with your own pack and fixtures.

## Re-import before an update

For an OpenAPI provider, set `provider_spec` to the updated specification file or URL. Use the previously reviewed inventory as the baseline.

```sh
signet-import inventory openapi "$provider_spec" --out next.json
signet-import diff reviewed.json next.json --out compared.json
```

A missing operation could mean the provider removed it. It could also mean you imported with different permissions. Check what the importer could see before concluding that the operation is gone.

Compare complete inventories captured with the same source and authorization context. Review added, changed and removed entries. An unchanged reviewed contract can carry its decision forward. A changed source contract or reviewed manifest requires fresh review. Sign the next version and install it in a test wallet before sharing it.

## Check the upgrade from the owner’s side

- Verify a copy of the published pack with the expected publisher DID. Test that a changed manifest fails verification.
- Confirm the installed operation is discoverable to a paired agent with a listing or qualifying grant. Check that a caller with neither cannot discover it. Run one authorized request and one denied request.
- Grants pin operations individually. A new pack version can add operations. Omitting an old member leaves its installed operation and grants in place. Retire access explicitly.
- Running wallets can install new operations through the authenticated owner API. Replacing an existing implementation may require a stopped wallet and clearing outstanding grants or pending tasks for that operation.

Record the operation version, provider contract revision and test evidence in the change. Owners use those details when deciding whether to install the update.
