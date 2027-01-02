---
title: Review a provider’s operations
---
A provider’s OpenAPI document or MCP catalog tells you which operations exist. Start with the one you want to make available. A caller reading one issue may need only its state, even if the provider returns the whole record.

Use the manifest to spell out every accepted input, which values the owner can restrict and exactly which fields the caller may receive.

If you haven’t built `signet-import`, [build it and run the sample checks](first-pack.md#test-what-leaves-the-wallet) first. Keep the same terminal open.

## 1. Capture a complete inventory

Use `inventory openapi` with a local file or static HTTPS URL, or `inventory mcp` with an authenticated MCP server (`--auth-context` names the account/scope so future diffs compare equivalent scans):

```sh
signet-import inventory openapi tests/fixtures/import/github-issue.json --out inventory.json
```

Use the OpenAPI command above for the GitHub example in this chapter. If your provider uses MCP, choose this alternative in a separate working directory. Set `provider_mcp_url` and supply `PROVIDER_ACCESS_TOKEN` through your secret manager. Use the source ID and manifest for that provider in step 3.

```sh
signet-import inventory mcp "$provider_mcp_url" \
  --auth-context team-a-read \
  --bearer-env PROVIDER_ACCESS_TOKEN \
  --out inventory.json
```

If an MCP pagination cursor fails mid-scan, `signet-import` writes `"complete": false` and exits non-zero so partial scans are never mistaken for removed tools. Keep tokens in environment variables, never in Git or inventory files.

## 2. Author the reviewed manifest

Inspect each generated draft in `inventory.json` and replace every `"TODO"` field. Follow the issue identifier from the input to the provider request, then check which fields survive in the reply. This is a complete, minimal HTTP GET manifest (`tests/fixtures/packs/github/github.issue.read.v1.json`):

```json
{
  "version": 1,
  "operation": "github.issue.read.v1",
  "provider": "github",
  "transport": "http",
  "auth_scheme": "bearer",
  "origin": "https://api.github.com",
  "method": "GET",
  "path_template": "/repos/{owner}/{repo}/issues/{issue}",
  "redirects": false,
  "supports_idempotency_key": false,
  "idempotency_header": null,
  "budget_field": null,
  "param_bindings": {
    "owner": { "in": "path" },
    "repo": { "in": "path" },
    "issue": { "in": "path" }
  },
  "input_schema": {
    "type": "object",
    "additionalProperties": false,
    "required": ["owner", "repo", "issue"],
    "properties": {
      "owner": { "type": "string", "minLength": 1, "maxLength": 100, "asciiClass": "slug" },
      "repo": { "type": "string", "minLength": 1, "maxLength": 100, "asciiClass": "slug" },
      "issue": { "type": "integer", "minimum": 1, "maximum": 100000000 }
    }
  },
  "required_scope_fields": ["owner", "repo", "issue"],
  "budget_unit": null,
  "target_ref_template": "github:issue:{owner}/{repo}#{issue}",
  "output_schema": {
    "type": "object",
    "additionalProperties": false,
    "required": ["state"],
    "properties": {
      "state": { "type": "string", "enum": ["open", "closed"] }
    }
  },
  "output_projection": {
    "state": "/state"
  },
  "success_status": 200
}
```

### Checklist for every operation you ship

| Review question | Manifest rule |
| --- | --- |
| **Inputs & types** | Keep `"additionalProperties": false` on all objects and use `"type": "integer"` for integer IDs/amounts (supporting A2A v1.x ProtoJSON normalization). Keep path arguments constrained with `"asciiClass": "slug"`. |
| **Target constraints** | Name required scalar pins in `required_scope_fields`. Authorization rules belong to the wallet. |
| **Output projection & PII** | Project only needed fields (`"/field"` JSON pointers). For list/search endpoints, use bounded array projection (`{"pointer": "/results", "max_items": 20, "items": {"id": "/id", "title": "/title"}}`) paired with `maxItems: 20` and a closed `items` object in `output_schema`. |
| **Disclosure at admission** | Review every literal, including nested enums and descriptions, against the public provider contract. Reject secrets and owner data. Require a reviewed digest and computed `discovery_safe: true`. A lint pass alone cannot establish that a value is public. |
| **MCP tools** | Set `"transport": "mcp_http"`, `"initialize_session": true` when session negotiation is required, `"parse_text_json": true` only if the tool returns JSON inside a single text block, and `"discard_unlisted_upstream_fields": true` only when you intentionally allow extra upstream fields before strict `upstream_output_schema` validation. |

## 3. Record your review decision

Bind the reviewed manifest file back to the source operation in your inventory (or `--exclude` operations you choose not to ship):

```sh
signet-import review inventory.json \
  --source-id issues/get \
  --manifest tests/fixtures/packs/github/github.issue.read.v1.json \
  --out reviewed.json
```

`review` verifies that `transport`, `method`, `origin`, `tool`, and `path_template` route shape match the imported contract before recording the manifest's `manifest_sha256` and `discovery_safe` flag. See [Manifest and pack reference](../reference/manifest-and-pack.md) for the complete schema.
