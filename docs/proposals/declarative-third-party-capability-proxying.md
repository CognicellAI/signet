# Proposal: Declarative Third-Party Capability Proxying (`WalletExecuted` via OpenAPI & MCP Snapshots)

> **Status:** Proposed Architecture & Slicing Plan  
> **Date:** December 2026  
> **Repository:** `signet` (`feat/otel-observability` / next feature branch)  
> **Related:** [`AGENTS.md`](../../AGENTS.md) · [Core Engine Architecture](../architecture/core-engine.md) · [ADR-0009 (Accepted)](../decisions/0009-declarative-capability-manifests.md) · [ADR-0010 (Proposed)](../decisions/0010-pluggable-pep-pdp-boundary.md) · [OpenAPI vs. MCP Research](../research/openapi-vs-mcp-capability-generation.md) · [OpenTelemetry Observability Proposal](opentelemetry-observability.md) · [Signet v3 Proposal](../v3-a2a-wallet-agent-proposal.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [`github-egress-v1.json`](../contracts/github-egress-v1.json) · [`stripe-egress-v1.json`](../contracts/stripe-egress-v1.json)

---

## 1. Executive Summary

Signet’s FinBrief milestones proved **`TargetEnforced`** delegation (`s3.presign.get.v1`), where Signet mints a 60-second SigV4 URL locally and never proxies the upstream HTTP request. However, ~95% of real-world third-party services (GitHub, Stripe, Slack, Linear, Resend, Notion, Jira, ERP/SaaS APIs) do not support per-call user-signed capability artifacts. For these providers, Signet itself must act as the deterministic **`WalletExecuted` HTTP proxy**: verifying the A2A 1.0 `SignetProof`, enforcing owner bounds, constructing the upstream request from scratch, injecting sealed credentials only at dispatch, and returning strictly allowlisted output fields.

Today, adding a `WalletExecuted` capability requires writing and compiling Rust code inside `src/providers/` (`stripe.rs`, `github.rs`), and `vault::Credential` hardcodes per-provider enum variants (`Stripe`, `Github`, `S3`).

This proposal introduces a **two-tier `CapabilityAdapter` model** derived from the best parts of the Composio/MCP-proxy connector concept—without vendor-cloud custody and without runtime OpenAPI/MCP rug-pull risk:

1. **Tier 1 — Compiled Rust Crypto Primitives (retained long term):** Keep compiled Rust for `TargetEnforced` cryptographic protocol primitives (`s3.presign.get.v1` SigV4, future SD-JWT/Verifiable Presentations, and signed payment mandates)—not vendor-specific SaaS business logic.
2. **Tier 2 — Offline/Import-Time OpenAPI & MCP Compilers → Hash-Pinned `CapabilityManifest` Runtime:**
   - An **offline/dev importer** (`signet-import openapi` and `signet-import mcp`) ingests OpenAPI 3.0/3.1/3.2 specs or snapshots an upstream MCP server’s `tools/list`, normalizes and strips untrusted prose, and scaffolds a draft **Capability Manifest**.
   - An author or owner explicitly supplies Signet’s policy overlay (`grant_target_schema`, `budget_field`, `step_up`, and `output_projection`), and `signet manifest add` pins the canonical **`manifest_sha256`** in `policy.sqlite`.
   - At runtime, **`signet-core`** stays lightweight (`<10 MB` best-effort target, zero OpenAPI/YAML parsers, zero LLMs), executing single-call and constrained 1-hop `preflight` REST manifests (retiring compiled `github.rs` and `stripe.rs` vendor modules long term) via one generic **`DeclarativeHttpAdapter`** (or pinned remote MCP tool via **`DeclarativeMcpAdapter`**) backed by generic **`Credential::HttpAuth`** profiles (`bearer`, `header_key`, `basic`, `oauth2` with singleflight refresh) in `CustodyBackend`. *(Optional sandboxed WASM plugins remain a clean escape hatch if exotic provider logic ever exceeds 1-hop `preflight`.)*

---

## 2. Requirements & Selected Shape

### 2.1 Requirements

| ID | Requirement | Status |
|---|---|---|
| **R0** | Let Signet owners safely proxy bounded calls to many 3rd-party providers without giving credentials to outside agents or recompiling `signet-core` for every endpoint | Core goal |
| **R1** | Enforce deterministic bounds (`grant_target`, strict `input_schema`, `budget_max`/`budget_spent`, quota, idempotency) and return only allowlisted output fields—never raw responses or secrets | Must-have |
| **R2** | Support real 3rd-party auth schemes (Bearer, custom API-key headers, Basic, and rotating OAuth 2.0 refresh tokens) sealed in `CustodyBackend` and portable via `did:webvh` export/restore | Must-have |
| **R3** | Keep `signet-core` a lightweight single Rust binary (`<10 MB` best-effort target) with zero LLMs, zero external daemons, and zero runtime OpenAPI parser bloat | Must-have |
| **R4** | Derive capability definitions from existing OpenAPI specs and upstream MCP `tools/list` catalogs instead of hand-coding Rust for every SaaS endpoint | Must-have |
| **R5** | Support multi-step pre-flight validation before mutation where needed (like `stripe.refund.create.v1` checking charge currency/amount before `POST /v1/refunds`) | Must-have *(via Tier 1)* |
| **R6** | Allow personal local MCP-only agents (Claude Desktop, Cursor, OpenCode) to invoke Signet without displacing A2A 1.0 as the primary cross-org wire | Nice-to-have |

### 2.2 Selected Architecture Decisions (Resolving Shape C Open Questions)

Based on primary-source cross-referencing in [OpenAPI vs. MCP capability generation](../research/openapi-vs-mcp-capability-generation.md):

| Question | Decision | Rationale |
|---|---|---|
| **Runtime dynamic generation vs. import-time pinning** | **Import-time compilation + `manifest_sha256` pinning in `policy.sqlite` (`manifests` + `grants.manifest_sha256`).** | Live runtime syncing of OpenAPI or MCP `tools/list` violates `AGENTS.md`: silent `servers`, `$ref`, `description`, or `list_changed` mutations cause tool poisoning, SSRF, and post-consent rug pulls. |
| **OpenAPI vs. MCP as upstream source** | **OpenAPI 3.0–3.2 primary for REST APIs; MCP `tools/list` only when a target is MCP-only.** | OpenAPI gives direct HTTP request assembly (`servers`, paths, query/body bindings, auth schemes); MCP hides upstream HTTP and treats `ToolAnnotations` as untrusted hints. |
| **Multi-step workflows** | **Constrained 1-hop read-only `preflight` GET + field assertions inside `DeclarativeHttpAdapter` (matching [`stripe-egress-v1.json`](../contracts/stripe-egress-v1.json)); optional WASM plugins later; do not embed Arazzo 1.0.** | Eliminates compiled per-vendor Rust modules (`stripe.rs`, `github.rs`) long term while avoiding Arazzo’s runtime `$response.body` expression/JSONPath/XPath engine inside `signet-core`. |
| **Runtime schema validation** | **Constrained `ManifestSchemaV1` in Slice 1 (0 new crates); optionally `boon` (`0.6.1`) later if full Draft 2020-12 is needed.** | Avoids `openapiv3`/`oas3`/`yaml_serde` in `signet-core` and avoids `jsonschema`'s `fancy-regex` + default `resolve-http` SSRF surface. |
| **OAuth2 connect UX (`C1`)** | **CLI/API pasted refresh token first (Slice 1); Owner UI PKCE `S256` + RFC 9728/8707/9207 later (Slice 4).** | Works immediately on headless Raspberry Pis, SSH hosts, and hardware companions without browser callback plumbing. |
| **Outbound MCP output handling (`C5.1`)** | **Require `structuredContent` + pinned `output_schema` + `output_projection`; discard `content[]` and `isError` prose.** | Prevents prompt injection, PII/HTML leaks, and `resource_link` SSRF; optional `parse_text_json: true` allowed only for single pure-JSON `TextContent` blocks. |

---

## 3. Component Design

### 3.1 Generic `CustodyBackend` HTTP Auth & OAuth2 (`src/vault.rs`, `src/custody.rs`)

Keep `Credential::{Stripe, Github, S3}` intact for backwards compatibility, and introduce `Credential::HttpAuth` inside the `age`-encrypted `Vault`:

```rust
pub enum HttpAuthScheme {
    Bearer { token: Zeroizing<String> },
    HeaderKey { header_name: String, prefix: Option<String>, key: Zeroizing<String> },
    Basic { username: String, password: Zeroizing<String> },
    OAuth2 {
        token_url: String,
        client_id: String,
        client_secret: Option<Zeroizing<String>>,
        client_auth_method: ClientAuthMethod, // ClientSecretBasic | ClientSecretPost | None (RFC 6749 §2.3.1)
        access_token: Option<Zeroizing<String>>,
        access_token_expires_at: Option<i64>,
        refresh_token: Zeroizing<String>,
        scopes: Vec<String>,
        resource: Option<String>, // RFC 8707
    },
}
```

Security and portability invariants:
- **Protected-header denylist:** `header_key` rejects `Host`, `Content-Length`, `Content-Type`, `Transfer-Encoding`, `Cookie`, `Origin`, `Authorization` (unless explicit `bearer`/`basic`), `Forwarded`, and `X-Forwarded-*`. Query-string / cookie API keys are disallowed in v1 to prevent URL log/referrer leakage.
- **Single-method OAuth2 client authentication (RFC 6749 §2.3.1):** Send client credentials via `client_secret_basic` **or** `client_secret_post` **or** `none`—never both simultaneously.
- **Vault-contained singleflight token refresh:** `CustodyBackend::inject_http_auth(handle, expected_provider, expected_scheme, &mut req)` uses a per-handle singleflight refresh lock so concurrent calls don’t race and double-burn rotating refresh tokens, refreshes expired OAuth2 access tokens (`now + 30 >= exp`) inside custody via `EgressClient::hardened()` against the pinned HTTPS `token_url` (no redirects, no private IPs), persists the rotated `access_token` + `refresh_token` atomically in `wallet.age` *before* dispatch, and injects `Authorization: Bearer` as a sensitive `HeaderValue`. Neither adapters nor agents ever read `refresh_token` or `access_token`.
- **Portability:** `HttpAuth` credentials export and restore inside `wallet.age` (`transfer::export` / `transfer::restore`) identically to existing `Credential` variants.

### 3.2 Hash-Pinned Declarative `CapabilityManifest` v1 (`src/providers/declarative.rs`)

Building on [`docs/contracts/github-egress-v1.json`](../contracts/github-egress-v1.json), each declarative HTTP capability is a single canonical JSON file loaded from an owner-only (`0700`/`0600`) manifests directory:

```json
{
  "version": 1,
  "operation": "github.issue.comment.v1",
  "provider": "github",
  "transport": "http",
  "auth_scheme": "bearer",
  "origin": "https://api.github.com",
  "method": "POST",
  "path_template": "/repos/{owner}/{repo}/issues/{issue}/comments",
  "redirects": false,
  "supports_idempotency_key": false,
  "idempotency_header": null,
  "budget_field": null,
  "param_bindings": {
    "owner": { "in": "path" },
    "repo": { "in": "path" },
    "issue": { "in": "path" },
    "body": { "in": "json_body", "pointer": "/body" }
  },
  "input_schema": {
    "type": "object",
    "additionalProperties": false,
    "required": ["owner", "repo", "issue", "body"],
    "properties": {
      "owner": { "type": "string", "minLength": 1, "maxLength": 100, "asciiClass": "slug" },
      "repo": { "type": "string", "minLength": 1, "maxLength": 100, "asciiClass": "slug" },
      "issue": { "type": "integer", "minimum": 1, "maximum": 100000000 },
      "body": { "type": "string", "minLength": 1, "maxLength": 3000 }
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
    "required": ["comment_id", "url"],
    "properties": {
      "comment_id": { "type": "integer" },
      "url": { "type": "string", "maxLength": 512 }
    }
  },
  "output_projection": {
    "comment_id": "/id",
    "url": "/html_url"
  }
}
```

Key deterministic guardrails in `DeclarativeHttpAdapter`:
- **SQLite hash pinning (`policy.sqlite`):** On `signet manifest add` (or startup registration), compute `manifest_sha256 = SHA-256(JCS(manifest))`. Store `(operation, version, manifest_sha256)` in a `manifests` table and record `manifest_sha256` on every `grants` row. Before every evaluation/dispatch, verify the active manifest digest matches both `manifests` and `grant.manifest_sha256`; any mismatch fails closed (`manifest_drift`).
- **Strict request assembly & 1-hop `preflight`:** Static HTTPS `origin` only (or import-time enum of static HTTPS origins); optional single read-only `preflight` `GET` with deterministic equality/inequality field assertions against `args` / `grant_target` (handling `stripe.refund.create.v1` charge verification without Rust code); reject empty, `.`, `..`, `/`, `\`, `?`, `#` in path parameter values before `origin.join()` (mirroring `src/providers/github.rs` and Agentgateway’s CVE-2026-29791 fix); allowlist declared non-sensitive request headers; cap upstream response bodies (e.g., 256 KiB) and project strictly through `output_projection` + `output_schema`.
- **Deterministic policy matchers:** `target_matchers` supports `exact`, `prefix`, `lte` (numeric upper bound, e.g. `max_amount_cents`), `in_grant_array` (allowlisted emails/domains/channels), and `step_up_above` (numeric threshold triggering `PolicyDecision.dynamic_step_up`).
- **Non-secret audit integration:** `target_ref_template` emits `target_ref` (e.g. `github:issue:acme/app#42`, excluding free-form `body`) to OTLP/audit logs alongside `provider`, `enforcement_boundary: "wallet_executed"`, `credential_handle`, `manifest_sha256`, `provider_status`, and `artifact_sha256` (of the projected output only).

### 3.3 Offline Importer (`signet-import openapi` & `signet-import mcp`)

Kept outside default `signet-core` (separate workspace crate or `--features import`) so `signet-core` carries zero OpenAPI/YAML parsers:

1. **`signet-import openapi <spec.json|yaml> --op-id <operationId> --out <manifest.json>`:**
   - Parses OAS 3.0 / 3.1 / 3.2, resolves local `#/components/*` `$ref`s, flattens simple `allOf`, and **rejects** external `$ref`s, circular refs, `oneOf`/`anyOf`, `cookie` parameters, and unconstrained `servers` variables.
   - Maps `parameters` + `requestBody` into `param_bindings` + `ManifestSchemaV1` (`additionalProperties: false`).
   - Strips untrusted CommonMark/HTML `description` prose from runtime paths and emits explicit `TODO` markers for `grant_target_schema`, `target_matchers`, `budget_field`, `step_up_rules`, `target_ref_template`, and `output_projection`.
2. **`signet-import mcp <url> --tool <name> --out <manifest.json>`:**
   - Connects once via `EgressClient::hardened()` to `tools/list`, snapshots `inputSchema` and `outputSchema` (if present), converts untrusted `ToolAnnotations` (`destructiveHint`, `idempotentHint`) only into suggested draft defaults (`step_up`, `supports_idempotency_key`), strips `description` prose, and emits a draft `transport: "mcp_http"` manifest for human review and `signet manifest add` hash pinning.

### 3.4 Outbound `DeclarativeMcpAdapter` & Optional Local `signet-mcp-bridge`

- **Outbound `DeclarativeMcpAdapter` (inside `signet-core`, ~200 LOC over existing `reqwest` + `EgressClient::hardened()`):**
  - Sends a single `POST` JSON-RPC `tools/call` (`MCP-Protocol-Version: 2025-11-25` / `2026-07-28`) with `CustodyBackend::inject_http_auth`.
  - Ignores/refuses `GET` SSE push streams and `notifications/tools/list_changed` (no runtime schema mutation).
  - **Strict output gate:** Rejects `isError == true` with fixed `upstream_tool_error` (dropping upstream error prose). Requires `structuredContent` matching pinned `output_schema` and projects strictly via `output_projection` (discarding `content[]`, `annotations`, `_meta`). Legacy single-block JSON-only `TextContent` requires explicit `parse_text_json: true`; `resource_link`, `EmbeddedResource`, `image`, and `audio` are rejected by default.
- **Optional Inbound `signet-mcp-bridge` (separate local stdio CLI, outside `signet-core`):**
  - Translates local Claude Desktop / Cursor / OpenCode MCP `tools/call` requests into signed A2A 1.0 `SendMessage` (`SignetProof`) calls against the owner’s wallet, keeping `signet-core` purely A2A 1.0.

---

## 4. Incremental Slicing & Verification Plan

| Slice | Scope | Acceptance Evidence |
|---|---|---|
| **Slice 1: `HttpAuth` + `DeclarativeHttpAdapter` + `manifest_sha256` Pinning** | `Credential::HttpAuth` (`bearer`, `header_key`, `basic`, CLI/API pasted `oauth2` refresh); `DeclarativeHttpAdapter` (`ManifestSchemaV1`, `target_matchers`, `output_projection`); `manifests` + `grants.manifest_sha256` pinning in `policy.sqlite`. | Existing `github.issue.comment.v1` contract expressed declaratively and passing full A2A 1.0 + `budget_max` + `step_up` + OAuth2 refresh + `manifest_drift` tamper-rejection + `export`/`restore` portability tests in `tests/wallet.rs`; real/sandbox provider E2E verification. |
| **Slice 2: Offline `signet-import openapi`** | Separate `signet-import` CLI/crate compiling OAS 3.0/3.1/3.2 operations into draft `CapabilityManifest`s with `ManifestSchemaV1` normalization and strict rejection of `oneOf`/external `$ref`/unpinned `servers`. | Fixture tests against real OpenAPI specs (e.g. GitHub / Resend / Linear subsets) compiling cleanly to runnable Slice 1 manifests. |
| **Slice 3: Outbound `DeclarativeMcpAdapter` + `signet-import mcp`** | Minimal Streamable HTTP `tools/call` adapter with strict `structuredContent` + `output_projection` gate and `signet-import mcp` snapshot compiler. | Mock upstream MCP server tests proving `structuredContent` projection, `isError` prose stripping, `resource_link`/`list_changed` rejection, and `parse_text_json` strictness. |
| **Slice 4: Owner UI PKCE `S256` + RFC 9728 OAuth2 & Optional `signet-mcp-bridge`** | `:8091` browser OAuth2 PKCE `S256` + RFC 9728/8707/9207 discovery via `EgressClient::hardened()`, plus standalone local `signet-mcp-bridge` CLI. | Loopback OAuth2 mock-IdP test verifying `state` CSRF binding, `S256`, `iss` check, refresh rotation, and local MCP bridge round-trip over A2A 1.0. |
