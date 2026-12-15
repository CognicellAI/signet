---
title: Manifest and pack schema
---
## Declarative manifest fields

Every manifest is a strict JSON object (`deny_unknown_fields`, max **128 KiB**) hashed via RFC 8785 JCS (`manifest_sha256`):

| Field | Purpose |
| --- | --- |
| `version` | Positive integer manifest format version (`1`). |
| `operation` | Versioned operation ID (e.g. `github.issue.read.v1`; `s3.presign.get.v1` is reserved). |
| `description` | Optional summary (`<= 256` chars, no control chars if `discovery_safe`). |
| `provider` | Provider handle matching `Credential::HttpAuth.provider` (e.g. `github`, `linear`, `stripe`). |
| `transport` | `"http"` (REST) or `"mcp_http"` (outbound MCP Streamable HTTP). |
| `auth_scheme` | `"bearer"`, `"header_key"`, `"basic"`, or `"oauth2"`. |
| `origin` | Pinned HTTPS origin (`https://api.github.com`). |
| `method` / `path_template` | HTTP method and path with `{arg}` placeholders (for `mcp_http`, `method` is `"POST"` and `tool` names the remote MCP tool). |
| `redirects` | Must be `false` (no auth-header redirect leaks). |
| `supports_idempotency_key` / `idempotency_header` | If `true`, derives `SHA-256(wallet_scid \|\| iss \|\| request_id)` into `idempotency_header`. |
| `budget_field` | Optional integer input field name metered against `grant.budget_max`. |
| `param_bindings` | Maps each input arg to `{"in": "path" \| "query" \| "header" \| "json_body" \| "form" \| "preflight"}` (with `"pointer"` for `json_body`). |
| `input_schema` / `output_schema` | Closed JSON Schema subset (`additionalProperties: false`, `object`/`array`/`string`/`integer`/`boolean`, `asciiClass: "slug"` or `"relativePath"`, bounds, `enum`). |
| `required_scope_fields` | Required scalar inputs that must be pinned when issuing a grant. Other scalar inputs can be pinned optionally. |
| `budget_unit` | Explicit unit paired with `budget_field`. Leave both null on call-only operations. |
| `target_ref_template` | Template rendered into `audit.target_ref` (e.g. `github:issue:{owner}/{repo}#{issue}`). |
| `output_projection` | Maps each `output_schema` field to either a JSON pointer (`"/state"`) or a bounded list projection (below). |
| `preflight` / `success_status` | Optional 1-hop same-origin GET + field assertions before mutation; expected HTTP status (`200`, `201`, etc.). |
| `protocol_version` / `initialize_session` / `parse_text_json` / `upstream_output_schema` / `discard_unlisted_upstream_fields` | Optional MCP Streamable HTTP flags (`protocol_version`: `"2025-11-25"`). |

### Bounded list `output_projection`

```json
{
  "issues": {
    "pointer": "/results",
    "max_items": 20,
    "items": { "id": "/id", "title": "/title" }
  }
}
```

- `pointer`: JSON pointer to the upstream array (`""` selects a root array).
- `max_items`: `1..=1024`, must equal `maxItems` in `output_schema.properties.<field>`.
- `items`: exact 1:1 map covering every key in `output_schema.properties.<field>.items.properties`.

## Relative paths and record batches

Use `{"type":"string","asciiClass":"relativePath"}` for slash-separated ASCII slugs. Each segment accepts letters, digits, dots, underscores and hyphens up to 256 bytes. Empty segments, `.`, `..`, escapes and absolute paths fail validation. The total limit is 4096 bytes. A URL binding must be the single final placeholder, as in `/collections/{collection}/{path}`. Use the same schema on nested record fields.

An operation can accept one required top-level record array with explicit `minItems` and `maxItems` between 1 and 1024. Use a closed item schema with required scalar fields and bind the array to a JSON body pointer or an MCP argument. Inspect the generated Cedar schema for the item, index and count. Signet checks all rows before dispatching a single request.

## `pack.json` index schema

A pack directory contains `pack.json` and `<op>.json` files (`<= 32` operations, `<= 1 MiB` total bundle size, `<= 128` installed manifests per wallet):

```json
{
  "pack_id": "github",
  "version": 1,
  "publisher_did": "did:webvh:Qm...:publisher.example",
  "operations": [
    {
      "op": "github.issue.read.v1",
      "manifest_sha256": "<64-hex sha256>",
      "file": "github.issue.read.v1.json",
      "discovery_safe": true
    }
  ],
  "signatures": [
    { "protected": "<b64url JOSE header>", "signature": "<b64url JWS over JCS payload>" }
  ]
}
```

For unsigned local development packs, omit `publisher_did` (`null`) and `signatures`, and pass `--allow-unsigned` / `"allow_unsigned": true` on install.
