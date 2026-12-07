---
title: Build and distribute a connector pack
---
A pack maintainer translates a provider's published API or MCP catalog into reviewed, bounded operations that wallet owners can install without editing JSON or writing Rust. Maintainers work independently of Signet's core engine and the people operating destination wallets.

![Connector pack authoring, installation, and first use: signet-import reads a catalog, the maintainer curates and signs a pack, the owner installs it with zero grants, and the paired agent discovers and invokes it.](../../architecture/c4-dynamic-connector-pack.png)

## End-to-end maintainer workflow

1. **Inventory the provider (`signet-import inventory`).**
   Import an OpenAPI 3.0–3.2 document (local file or HTTPS URL) or an authenticated, paginated MCP Streamable HTTP catalog (`tools/list`). Unsupported operations stay in the inventory as drafts with an explicit `unsupported_reason`, and interrupted pagination marks the inventory `complete: false` so partial scans cannot trigger false removals.
2. **Curate and test each manifest (`signet-import review`).**
   Complete each selected manifest with `grant_target_schema`, `target_matchers`, `budget_field`, `target_ref_template`, and PII-safe `output_projection`. Test an allowed call, a denied target, extra private upstream fields, and missing required fields. See [Review a provider's operations](review.md).
3. **Publish a versioned, signed pack (`signet-import publish`).**
   Generate `pack.json` and member `<op>.json` files, signed with your publisher `did:webvh` wallet (or unsigned for local testing). Publish the expected publisher DID alongside the pack.
4. **Verify installation as an owner (`signet-core pack add`).**
   Install the pack in a test wallet (`--publisher <did>` or `--allow-unsigned`), confirm the receipt and zero-grant default, connect a test credential, list `discovery-safe` operations, and run one allowed and one denied invocation.
5. **Re-import and diff on provider updates (`signet-import diff`).**
   Compare new complete inventories against your reviewed baseline to detect added, changed, and removed provider operations while preserving existing owner grant pins. See [Ship updates and handle provider changes](releases.md).

Try the [optional pack walkthrough](../source-walkthroughs.md#build-a-pack-from-a-sample-specification) to build and install a signed GitHub issue-read pack locally.
