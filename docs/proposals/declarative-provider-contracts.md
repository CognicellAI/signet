# Declarative provider contracts

Phase 1 targets v0.3.0-rc.3. Phases 2–4 are proposals awaiting consumer evidence.

## Goal and boundaries

A pack author must be able to describe a successful mutation that returns no document. Today a provider can complete such a mutation while the wallet fails to parse its response. Retrying it could repeat the effect. Gitea's empty HTTP 200 merge acknowledgement is one example.

Keep the [declarative adapter](../decisions/0009-declarative-capability-manifests.md) and [single Cedar PDP](../decisions/0019-authoritative-pdp.md). The owner authorizes a bounded request before dispatch. The adapter checks the provider's response and discloses only the declared result. The caller verifies business outcomes. Responses never confer authority, trigger another operation or retroactively satisfy an authorization condition. No provider-specific code, second policy language, new daemon or extra network request is required.

## Phase 1 — Explicit HTTP response contracts

A version 1 HTTP manifest can add one closed `response` object. These fragments show all response-related fields for each mode.

```json
{
  "response": {"success_status": [200, 204], "body": "empty"}
}
```

```json
{
  "response": {
    "success_status": [200, 201],
    "body": "json",
    "projection": {"id": "/id", "name": "/name"}
  },
  "output_schema": {
    "type": "object", "additionalProperties": false,
    "required": ["id", "name"],
    "properties": {"id": {"type": "integer"}, "name": {"type": "string", "maxLength": 128}}
  }
}
```

- Require a nonempty list of distinct integer statuses in 200–299. Reject 204 and 205 for JSON. Reject unknown keys, unknown modes, null contracts, mixed legacy fields (`success_status` or `output_projection` at the top level) and contracts on MCP. Preflight GETs still require bounded JSON and use their own status checks.
- In empty mode forbid projections and a supplied output schema. Require EOF with zero body bytes as delivered by the HTTP client. Reject even whitespace and JSON null. Do not trust Content-Length alone. Return the fixed closed artifact `{"acknowledged":true,"status":200}` with the actual status. HTTP 202 can acknowledge acceptance only. No provider headers, body or inferred business result are disclosed.
- In JSON mode require a nonempty projection and a closed output schema. Reuse the existing projection language, schema checks and the tighter of the wallet and PDP byte ceilings. No fallback between modes.
- With no `response`, keep the existing v1 contract, including the optional scalar success status. Digest the original canonical manifest before internal normalization. Any response edit changes the digest. Review, installation, grant binding and transfer retain the existing pinning rules. Existing manifests need no edits. Older wallets reject the new field.
- Expose accepted statuses, body expectations and disclosed fields on the inspection card. Synthesize matching mock exchanges in pack fixtures. Explicit `empty: true` in a mock reply sends no JSON. Omission retains the historical JSON behavior.
- On success store the approved artifact, record provider status and artifact digest as today, and complete the A2A task. On unexpected status, body mismatch, parse failure or transport failure after dispatch, fail with `outcome_unknown` and retain the reservation. Even an error status alone does not establish that a mutation had no effect. Keep existing pre-dispatch release rules and same-ID replay behavior. Never retry a write automatically.

### Acceptance

Run `cargo test --locked --features import --test pack_conformance` and the full wallet suite. Exercise empty 200 and 204, wrong status, unexpected bytes, provider error, malformed contracts, JSON alternatives, digest changes, disclosure and unchanged legacy and MCP behavior. Inspect an operation before accepting its new digest. Verify packaged binary startup and restart on both release platforms.

The downstream team tests a separately reviewed external pack against a disposable repository. Pin the expected PR head at the provider's mutation boundary. Verify CI belongs to that head and independently read back the merged state and commit. On an uncertain result reconcile before any new request. A fixture pass provides no live merge evidence.

## Later proposals

2. **Relative paths.** Validate demand across multiple providers. Define segment encoding, reject ambiguous normalization and traversal, and provide the exact canonical path to Cedar. Retain today's single-segment default.
3. **Structured facts.** Evaluate native Cedar representations when per-field sets lose necessary relationships within a collection. Require complete bounded input and parity between simulation and dispatch.
4. **Importer compatibility.** Normalize Swagger 2.0 offline and offer reviewed response drafts from explicit status and content definitions. Report ambiguity instead of inferring success from an absent schema.

Derived grants, workflow orchestration and response-dependent authorization remain outside this work.
