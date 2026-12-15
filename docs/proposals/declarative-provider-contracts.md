# Declarative provider contracts

Phase 1 shipped in v0.3.0-rc.3. Phases 2 and 3 target v0.3.0-rc.4 for consumer validation. Phase 4 remains proposed.

## Goal and boundaries

A pack author must be able to describe a successful mutation that returns no document. A provider can complete such a mutation while the wallet fails to parse its response. Retrying it could repeat the effect. Gitea's empty HTTP 200 merge acknowledgement is one example.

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

## Phase 2 — Relative resource paths

An owner delegates work within a resource collection. The caller discovers the resource names during execution. The manifest defines syntax and routing. The owner can pin an exact value in a grant or use Cedar to constrain a caller-selected path.

```json
{"type":"string","asciiClass":"relativePath","maxLength":512}
```

Use this schema at a path parameter or within a record. The canonical spelling is one or more slash-separated ASCII slugs. Each segment is 1–256 bytes of letters, digits, dots, underscores or hyphens, excluding `.` and `..`. The entire value is at most 4096 bytes. Tighter manifest length and enum constraints apply. Reject empty segments, absolute paths, backslashes, percent escapes, Unicode, whitespace, query strings and fragments. Never decode, fold case or silently normalize. Unclassified URL parameters retain single-segment validation.

A relative path binding must occur once as the complete terminal placeholder, for example `/collections/{collection}/{path}`. The same rule applies to preflight. Slashes separate segments on the wire. Require the HTTP client's constructed path to match the expanded path exactly. Cedar sees the original validated value. Schemas, bindings and the route remain digest-pinned. Keep audit targets on stable scalar identifiers. Pack reviewers must verify provider routing, case behavior and alias semantics. Lexical path validation cannot resolve remote symlinks or provider-side redirects.

## Phase 3 — Structured record facts

Consider two batches with identical path and operation sets. One deletes a public resource and writes a protected resource. The other deletes the protected resource. The second must be independently deniable. Projecting separate columns loses this distinction.

A manifest can declare one required top-level array in its input. Bind it to a JSON body pointer or use it as an MCP argument. Require explicit `1 <= minItems <= maxItems <= 1024` and a closed nonempty record of required String, Boolean or signed Long fields. Reject optional, nested or multiple arrays, ambiguous generated names and unsupported shapes at installation. Output projection is independent.

```json
{
  "type":"array","minItems":1,"maxItems":8,
  "items":{
    "type":"object","additionalProperties":false,"required":["path","op"],
    "properties":{
      "path":{"type":"string","asciiClass":"relativePath"},
      "op":{"type":"string","enum":["write","delete"]}
    }
  }
}
```

For an input named `changes`, each Cedar request includes `context.args.changes_item` (the complete typed record), `changes_index` (zero-based) and `changes_count`. The other operation arguments, grant, wallet state, time and approvals are common to all rows. Example owner rule for the sample operation follows.

```cedar
@reason("protected")
forbid(principal, action == Action::"sample.batch.v1", resource)
when {
    context.args.changes_item.path like "protected/*" &&
    context.args.changes_item.op == "delete"
};
```

Validate every item before authorization. The single local Cedar PDP evaluates each occurrence in order, including duplicates. Every row must match the grant. Any error or hard forbid denies the entire invocation. Combine required step-up revisions across rows and re-evaluate the complete approved invocation. Run obligation policies only after every row passes and take the tightest ceilings. Union decision evidence across passes. Simulation uses this same evaluator. Cost grows with row count, so choose a realistic operation maximum. The wallet reserves and dispatches once with the complete ordered array. Remote transaction atomicity remains the provider's responsibility.

### Breaking change and verification

RC4 replaces per-column value sets and maxima. Schema 20 refuses previous policy stores to avoid reinterpreting saved rules. Preserve older directories and use a fresh wallet. Update array policies, regenerate and inspect the pack, review its digest, reconnect credentials and issue reviewed grants. No automatic migration or policy translation.

Run `cargo test --locked --all-features`. Verify swapped pairings, step-up plus denial, multiple ceilings, unchanged duplicates, actual HTTP paths, invalid final rows, schema collisions and simulation parity. The owner description publishes the generated Cedar schema. The pack fixture generator emits complete records.

For AEPv2, bind the repository and constrain development branches. Mark file paths as `relativePath`, write Cedar rules over `files_item.path` and `files_item.operation`, and test protected paths, deletion and direct writes to the default branch. Give the developer an unfamiliar repository and an objective without prescribing files. Verify the batch, PR, checks on the exact head, SHA-bound merge, resulting commit and next ChangeSet without changing the grant mid-run. Record simulator and live results separately. This exercise is pending.

## Phase 4 — Importer support (proposed)

Normalize Swagger 2.0 offline and offer reviewed response drafts from explicit status and content definitions. Report ambiguity instead of inferring success from an absent schema.

Derived grants, workflow orchestration and response-dependent authorization remain outside this work.
