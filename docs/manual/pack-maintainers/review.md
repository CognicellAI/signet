---
title: Review a provider’s operations
---
An OpenAPI document or MCP tool catalog tells you what a provider exposes. The pack records which of those operations you can support, what a wallet owner can constrain and what data an agent can receive.

## Capture the source

Use `inventory openapi` with a local spec or HTTPS document URL. For an MCP server, identify the credential’s account and scope with a stable label. With the importer available on the command path, the provider URL in `provider_mcp_url` and the catalog credential in `PROVIDER_ACCESS_TOKEN`, run the following command.

```sh
signet-import inventory mcp "$provider_mcp_url" \
  --auth-context team-a-read --bearer-env PROVIDER_ACCESS_TOKEN --out inventory.json
```

The importer follows catalog pages visible to that credential. Check that the inventory is complete. An interrupted scan can leave missing operations. Keep credentials out of Git.

## Decide what to ship

| Review question | What belongs in the manifest |
| --- | --- |
| What will actually happen? | The exact provider origin and method/path or MCP tool. Describe effects in terms an owner can approve. |
| What can the owner limit? | Typed inputs and enforceable target fields, such as repository and issue. Identify mutations and any required approval. |
| What will the agent receive? | Explicit output fields, their types and bounds. For a list, define a maximum item count and fields allowed on each item. |
| Can the operation be advertised safely? | A bounded input schema suitable for discovery. Keep free-form provider output and credentials out of descriptions. |

Keep provider field names for values passed through. If the provider returns the issue key in `id`, test `id`. A missing required field must surface as a mismatch. For MCP tools without a published output schema, batch review and publication leave the tool unsupported. Record why an operation is excluded so the next maintainer can revisit it.

Test a matching request and a denied target. Exercise wrong types, missing required fields and a provider response with an extra private field. Confirm the approved output excludes it. For a mutation, cover the case where the provider accepted the request but the reply cannot be verified.
