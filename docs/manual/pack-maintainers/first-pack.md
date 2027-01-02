---
title: Build and distribute a manifest pack
---
Suppose a provider offers a hundred operations and your users need just one, reading an issue. Which inputs should the caller choose? Which ones should the wallet owner be able to restrict? What should come back from the provider?

As the pack maintainer, you answer those questions in a manifest for each operation you select from the provider’s API or MCP catalog. You can publish the pack independently of the wallet engine. Owners can then install it without editing JSON or writing Rust.

For your first run, [build and install a signed sample pack](../source-walkthroughs.md#build-a-pack-from-a-sample-specification). You need Rust, Cargo and a checkout. The sample uses local files and throwaway identities. You can leave your GitHub account disconnected.

![Manifest pack authoring, installation, and first use: signet-import reads a catalog, the maintainer curates and signs a pack, the owner installs it with zero grants, and the paired agent discovers and invokes it.](../../architecture/c4-dynamic-manifest-pack.png)

## End-to-end maintainer workflow

1. **Inventory the provider (`signet-import inventory`).**
   Import an OpenAPI 3.0–3.2 document (local file or HTTPS URL) or an authenticated, paginated MCP Streamable HTTP catalog (`tools/list`). Unsupported operations stay in the inventory as drafts with an explicit `unsupported_reason`, and interrupted pagination marks the inventory `complete: false` so partial scans cannot trigger false removals.
2. **Curate and test each manifest (`signet-import review`).**
   Complete each selected manifest with `required_scope_fields`, `budget_field`, `budget_unit`, `target_ref_template`, and PII-safe `output_projection`. Test an allowed call, a denied target, extra private upstream fields, and missing required fields. See [Review a provider's operations](review.md).
3. **Publish a versioned, signed pack (`signet-import publish`).**
   Generate `pack.json` and member `<op>.json` files, signed with your publisher `did:webvh` wallet (or unsigned for local testing). Publish the expected publisher DID alongside the pack.
4. **Verify installation as an owner (`signet pack add`).**
   Install the pack in a test wallet (`--publisher <did>` or `--allow-unsigned`), confirm the receipt and zero-grant default, connect a test credential, list `discovery-safe` operations, and run one allowed and one denied invocation.
5. **Re-import and diff on provider updates (`signet-import diff`).**
   Compare new complete inventories against your reviewed baseline to detect added, changed, and removed provider operations while preserving existing owner grant pins. See [Ship updates and handle provider changes](releases.md).

## Test what leaves the wallet

Suppose GitHub returns an issue’s state, title and author. The reporting app only needs to know whether the issue is open. What should happen to the other fields?

From the checkout root, run the tests for the repository’s example pack. This pack includes a comment operation as well as the read you saw in the signed sample. Keep the sample and the fixture directories separate.

```sh
cargo build --locked --features import --bin signet-import --bin signet
export PATH="$PWD/target/debug:$PATH"
signet-import verify-pack --pack tests/fixtures/packs/github --fixtures tests/fixtures/packs/github.json
```

Look for `"status": "pass"` and find `github.issue.read.v1`. One case checks that only the reviewed field comes back. Another checks that a different issue is denied before dispatch. These tests use local provider replies.

If a case fails, read its `failures` list. Compare the fixture’s request and expected reply with the [reviewed manifest](review.md). Check the issue number and output projection before changing the pack. Keep private fields out of the result even when the upstream API returns more data.
