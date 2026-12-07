---
title: Ship updates and handle provider changes
---
Keep the reviewed manifests, pack index and tests together in version control. A pack release consists of `pack.json` and its reviewed manifests. The publisher signature lets the owner verify the index and the digests of its members. The publish command writes the directory you choose. Distribute that directory with its version and expected publisher identity.

## Re-import before an update

For an OpenAPI provider, set `provider_spec` to the updated specification file or URL. Use the previously reviewed inventory as the baseline.

```sh
signet-import inventory openapi "$provider_spec" --out next.json
signet-import diff reviewed.json next.json --out compared.json
```

Compare complete inventories captured with the same source and authorization context. Review added, changed and removed entries. An unchanged reviewed contract can carry its decision forward. A changed source contract or reviewed manifest requires fresh review. Sign the next version and install it in a test wallet before sharing it.

## Check the upgrade from the owner’s side

- Verify a copy of the published pack with the expected publisher DID. Test that a changed manifest fails verification.
- Confirm the installed operation is discoverable only to an agent the owner has listed it for. Run one authorized request and one denied request.
- Grants pin operations individually. A new pack version can add operations. Omitting an old member leaves its installed operation and grants in place. Retire access explicitly.
- Running wallets can install new operations through the authenticated owner API. Replacing an existing implementation may require a stopped wallet and clearing outstanding grants or pending tasks for that operation.

Record the operation version, provider contract revision and test evidence in the change. Owners use those details when deciding whether to install the update.
