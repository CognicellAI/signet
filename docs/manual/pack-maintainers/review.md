---
title: Review a provider’s operations
---
An OpenAPI document or MCP tool catalog tells you what a provider exposes. A reviewed Signet manifest turns one operation into a strict, closed contract specifying what inputs are allowed, what bounds an owner can constrain, and which fields an agent can receive.

## 1. Capture a complete inventory

Use `inventory openapi` with a local file or static HTTPS URL, or `inventory mcp` with an authenticated MCP server (`--auth-context` names the account/scope so future diffs compare equivalent scans):

```sh
signet-import inventory openapi ./openapi.json --out inventory.json

signet-import inventory mcp "$provider_mcp_url" \
  --auth-context team-a-read \
  --bearer-env PROVIDER_ACCESS_TOKEN \
  --out inventory.json
```

If an MCP pagination cursor fails mid-scan, `signet-import` writes `"complete": false` and exits non-zero so partial scans are never mistaken for removed tools. Keep tokens in environment variables, never in Git or inventory files.

## 2. Author the reviewed manifest

Inspect each generated draft in `inventory.json` and replace every `"TODO"` field. Here is a complete, minimal HTTP GET manifest (`tests/fixtures/packs/github/github.issue.read.v1.json`):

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
  "grant_target_schema": {
    "type": "object",
    "additionalProperties": false,
    "required": ["owner", "repo", "issue"],
    "properties": {
      "owner": { "type": "string", "minLength": 1, "maxLength": 100 },
      "repo": { "type": "string", "minLength": 1, "maxLength": 100 },
      "issue": { "type": "integer", "minimum": 1, "maximum": 100000000 }
    }
  },
  "target_matchers": [
    { "arg": "owner", "target": "owner", "op": "exact" },
    { "arg": "repo", "target": "repo", "op": "exact" },
    { "arg": "issue", "target": "issue", "op": "exact" }
  ],
  "step_up_rules": [],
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
| **Target constraints** | Put every security-relevant resource scope in `grant_target_schema` + `target_matchers` (`exact`, `prefix`, `lte`, `in_grant_array`), and leave contextual rules (time windows, incident freezes) to wallet Rego/AuthZEN policies rather than packs. |
| **Output projection & PII** | Project only needed fields (`"/field"` JSON pointers). For list/search endpoints, use bounded array projection (`{"pointer": "/results", "max_items": 20, "items": {"id": "/id", "title": "/title"}}`) paired with `maxItems: 20` and a closed `items` object in `output_schema`. |
| **Discovery eligibility (`discovery_safe`)** | `GetExtendedAgentCard` rejects `input_schema`s containing literal `enum`s (to avoid leaking private enum constants) and requires descriptions `<= 256` chars with no control characters. Operations with `input_schema` enums remain usable by explicit invocation (`discovery_safe: false`). |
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
