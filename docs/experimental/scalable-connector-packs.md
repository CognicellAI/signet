# Experimental Note: Scaling Per-Operation Connectors via Signed Packs & Ecosystem Ergonomics

> **Status:** Experimental guiding proposal for connector authoring and pack distribution (beyond slices 1–4 of [`ADR-0009`](../decisions/0009-declarative-capability-manifests.md))
>
> **Date:** December 2026
>
> **Related:** [Declarative Third-Party Capability Proxying](../proposals/declarative-third-party-capability-proxying.md) · [`ADR-0009 (Accepted)`](../decisions/0009-declarative-capability-manifests.md) · [Connector Authoring Guide](../../examples/connectors/README.md) · [`src/bin/signet-import.rs`](../../src/bin/signet-import.rs) · [`src/manifests.rs`](../../src/manifests.rs)

---

## Context

Signet onboards third-party `WalletExecuted` capabilities **one operation at a time** (e.g., `github.issue.read.v1`, `github.issue.comment.v1`, `stripe.refund.create.v1`). Each manifest binds its own `input_schema`, `grant_target_schema`, `budget_field` / `step_up_rules`, `output_projection`, and `manifest_sha256` pin inside `policy.sqlite`.

- **Why per-operation curation is mandatory:** Raw vendor OpenAPI specs (often 300–1,000+ endpoints) mix safe reads/writes with destructive admin endpoints and contain zero information about owner delegation bounds, cumulative budgets, preflight checks, or PII-safe response fields.
- **Why per-owner hand-authoring does not scale:** Expecting every wallet owner (Alice) to run `signet-import`, edit `TODO` fields, and install JSON files by hand is unusable beyond developer demos.
- **The scaling model — Author once, install as curated packs:** Like Terraform providers, Homebrew formulas, or curated toolkits, connector authoring happens **once per high-leverage operation** (95% of agent delegation sits in ~20–50 core operations across common SaaS tools) by maintainers, app vendors, or org security teams. Owners install a reviewed pack and connect one `HttpAuth` account per provider origin, while `policy.sqlite` continues to pin each operation’s individual `manifest_sha256` so upgrading `read.v2` never invalidates or widens existing `comment.v1` grants.

---

## Connector author workflow

The proposed batch workflow belongs in the standalone `signet-import` CLI. The author works once per provider and can reuse the resulting pack across wallets.

1. **Import the inventory.** Supply an MCP server URL or an OpenAPI document (file or URL). Authenticate to the source when required. For MCP, follow pagination to enumerate the tools visible to that identity. For OpenAPI, enumerate the operations in the document. Record stable source identifiers, inputs, and available output schemas. Keep unsupported operations in the inventory as drafts with a reason. Mark interrupted imports incomplete so a partial listing cannot be mistaken for provider removals.
2. **Publish a pack.** Select operations from the inventory, review their enforceable inputs and output projections, and publish a versioned pack referencing the individual manifest digests. For example, the inventory can include both issue reads and comment writes while the first pack ships only issue reads. An author supplies the bounds an operation can enforce. Alice chooses the bounds she grants to Bob.
3. **Install and delegate.** Alice installs the reviewed pack and connects her own provider account. Installation creates no grants. Under the proposed authenticated discovery workflow, Alice can choose which operations Bob may discover before granting access. [Authenticated operation discovery](../proposals/authenticated-a2a-operation-discovery.md)
4. **Re-import and compare.** Compare complete inventories from the same source and authorization context. Show additions, changes, and removals for review and preserve prior author decisions. Publishing or fetching a new pack leaves Alice’s installed versions and existing grants pinned. Alice explicitly installs an update. A grant on an earlier operation version never transfers automatically to a revised operation.

**First milestone.** Import an authenticated MCP catalog spanning two pages. Keep one unsupported tool visible with its reason and publish a supported read. Add one tool, change one, and remove one upstream. Re-import and verify the three differences, then verify that Alice’s installed read still uses its original digest and grant. An interrupted second page must produce an incomplete inventory rather than a removal list.

---

## Implementation observations and current status

The original review examined commit `4e64083`. The packaging and projection items below remain proposals. The historical findings distinguish subsequent fixes from remaining limitations.

### 1. Ecosystem Packaging & Expressiveness Gaps
1. **Batch / Pack Installation & Publisher Provenance:**
   - `signet-import` imports one `--op-id` / `--tool` per run, and `signet-core manifest add` installs one file while the wallet is stopped.
   - Scaling requires multi-operation **connector packs** (batch import + batch install) and optional **`did:webvh`-signed publisher packs** so owners can verify who curated a pack without auditing raw JSON files.
2. **Array-Element Output Projection (List/Search Endpoints):**
   - `output_projection` currently maps fixed top-level JSON pointers (`"/id"`, `"/html_url"`). Single-object reads and mutations work cleanly, while list/search APIs (returning arrays of objects with mixed public + PII fields) need bounded per-element `items` projection (`max_items` + field allowlist) before returning arrays to callers.

### Historical findings from the initial implementation

| Finding at `4e64083` | Current status |
|---|---|
| HTTP and MCP failures used different quota-release rules. | Resolved in `8bd5ebf`. A proven pre-dispatch failure releases the reservation. An ambiguous post-dispatch HTTP or MCP failure records `outcome_unknown` and consumes the reservation. [Acceptance evidence](../decisions/0009-declarative-capability-manifests.md#acceptance-evidence) |
| A broad grant could hide the actual invocation target from execution telemetry. | Resolved in `8bd5ebf`. Grant events describe the approved scope. Invocation events render declared target fields from validated arguments. [Connector regression tests](../../tests/support/connectors.rs) |
| Closed upstream output schemas and strict path identifiers limit some connectors. | The builder may explicitly discard unlisted top-level response fields. Declared MCP fields are still validated before output projection, and path arguments must pass the slug check. Report incompatible operations as drafts. [Declarative adapter](../../src/providers/declarative/mod.rs) |
| The MCP importer fetched one unauthenticated page, and the wallet served an inline OAuth form. | Authenticated, paginated catalog import remains open. The inline form was removed in `8bd5ebf`. OAuth initiation and the loopback callback are available through the headless owner surface. [Importer](../../src/bin/signet-import.rs) · [Owner routes](../../src/owner.rs) |

---

## Open Questions to Explore Later

1. **Signed pack format:** Should a connector pack be a directory/archive plus one `did:webvh`-signed manifest index (`pack_sha256` + list of `manifest_sha256` entries) where `signet-core` still pins individual `manifest_sha256` digests in `policy.sqlite`?
2. **Live manifest installation (`:8091`):** Should `POST /api/v1/manifests` stay disallowed while serving (preserving an immutable startup `CapabilityRegistry`), or support atomic hot-add of *new* operation names while keeping existing operations immutable until restart?
3. **Bounded array projection:** What minimal declarative syntax handles `items[]` field allowlisting without turning `output_projection` into JSONPath/JQ?
