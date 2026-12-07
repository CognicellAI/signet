# Proposal: Scalable Connector Packs, Batch Import, and Registry Ergonomics

> **Status:** Accepted and closed · [PR #11](https://github.com/CognicellAI/signet/pull/11) · 6 December 2026 *(Promoted from experimental note and aligned with `ADR-0010`, `ADR-0012`, `ADR-0013`, and the `connectors/<provider>/` layout)*
> **Related:** [Declarative Third-Party Capability Proxying](declarative-third-party-capability-proxying.md) · [`ADR-0009 (Accepted)`](../decisions/0009-declarative-capability-manifests.md) · [`ADR-0010 (Accepted)`](../decisions/0010-pluggable-pep-pdp-boundary.md) · [`ADR-0012 (Accepted)`](../decisions/0012-authenticated-operation-discovery.md) · [`ADR-0013 (Accepted)`](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [Connector Authoring Guide](../../connectors/README.md) · [`src/bin/signet-import.rs`](../../src/bin/signet-import.rs) · [`src/manifests.rs`](../../src/manifests.rs)

---

## 1. Context & Terraform-Style Scaling Model

Before connector packs, Signet onboarded third-party `WalletExecuted` capabilities **one operation at a time** (e.g., `connectors/github/github.issue.read.v1.json`, `connectors/linear/linear.issue.read.v3.json`, `connectors/stripe/stripe.refund.create.v1.json`). Each manifest pins its own `input_schema`, `grant_target_schema`, `budget_field`, `output_projection`, and `manifest_sha256` digest inside `policy.sqlite`.

- **Why per-operation curation is mandatory:** Raw vendor OpenAPI specs (300–1,000+ endpoints) and MCP tool catalogs mix safe reads with destructive admin actions and carry no delegation semantics (`grant_target_schema`, `budget_field`, preflight checks, or PII-safe `output_projection`).
- **Why per-owner hand-authoring does not scale:** Expecting every wallet owner (Alice) to run `signet-import` per operation, resolve `TODO` fields, and install JSON files one at a time does not scale beyond developer demos.
- **The scaling model — Curated Connector Packs (Terraform Provider / Lockfile Model):**
  Like Terraform providers, maintainers, SaaS vendors, or org security teams author and review a provider’s high-leverage operations **once**, publish a signed versioned **connector pack** under `connectors/<provider>/`, and owners install it into their wallet. Unlike Terraform provider binaries, Signet connector packs are **pure declarative JSON** executed inside `signet-core`’s closed schema validator and SSRF-hardened `EgressClient`—carrying **zero arbitrary code execution**. Meanwhile, `policy.sqlite` (`manifests` + `grants.manifest_sha256`) acts as Signet’s cryptographic lockfile so upgrading a pack never silently widens or invalidates existing grants.

---

## 2. Alignment with Signet’s Accepted Architecture (`main`)

Since the original experimental note, three accepted decisions shape how connector packs must behave:

1. **Authenticated Operation Discovery (`ADR-0012`, `src/discovery.rs`):**
   - `GetExtendedAgentCard` only publishes operations whose `input_schema` passes `safe_schema` and whose `description` passes `safe_description` (`<= 256` chars, no control characters). Declarative manifests with literal `enum`s (such as `connectors/stripe/stripe.refund.create.v1.json`) remain runnable by explicit invocation but are ineligible for discovery.
   - `signet-import` pack linting/publishing must report whether each operation is **`discovery-safe`** vs. **`explicit-invoke-only`**.
   - Installing a pack into a wallet creates **zero grants and zero `operation_listings`**—owners still choose per-agent discoverability and grants explicitly.
2. **PEP/PDP Policy Separation (`ADR-0010`, `src/pdp.rs`):**
   - Shared packs must focus on **structural API contracts** (`input_schema`, `grant_target_schema`, `target_matchers`, `budget_field`, `output_projection`, `target_ref_template`).
   - Contextual and organizational guardrails (business hours, incident freezes, dynamic dollar step-up thresholds, `app_origin` or `wallet_labels` rules) belong in wallet **OPA Rego (`RegorusPdp`) / AuthZEN (`AuthZenPdp`) policies**, not baked into public connector packs.
3. **A2A v1.x ProtoJSON Integer Compatibility (`ADR-0013`, `src/a2a.rs`):**
   - `normalize_task_integers` normalizes ProtoJSON whole-number floats (`1.0` → `1`) only for fields declared as `"type": "integer"`. `signet-import` and pack authors must preserve `"type": "integer"` (never degrading integers to `"number"`) on integer IDs and bounds.
4. **Publisher Provenance via Existing `did:webvh` + JCS (`src/identity.rs`):**
   - Sign pack index files (`pack.json`) with Signet’s existing **JCS + `did:webvh` JWS** signature mechanism (`identity::verify_agent_card` pattern), reusing `didwebvh-rs` and adding zero new cryptographic formats or external dependencies.
5. **Offline Install First, Safe Additive Hot-Reload for Live UIs (`src/providers/mod.rs`, `src/owner.rs`):**
   - Keep Milestone 1–2 pack installation offline against a stopped wallet (`signet-core pack add` / `manifest add`).
   - In Milestone 4, add live `:8091` pack installation (`GET/POST /api/v1/packs`) via `RwLock<CapabilityRegistry>` snapshots so upcoming Owner UIs can install reviewed packs without restarting `signet-core`.

---

## 3. Connector Author & Owner Workflows (`signet-import` + `signet-core`)

All batch inventory, diffing, and pack-publishing logic lives in the standalone **`signet-import`** (`--features import`) binary, keeping `signet-core` lean.

1. **Import the inventory (`signet-import`):**
   - Accept an OpenAPI 3.0–3.2 document (file or HTTPS URL) or an authenticated, paginated **MCP Streamable HTTP** server (`tools/list` with cursor pagination).
   - Record stable source identifiers, inputs, and available output schemas into an inventory file (`inventory.json`).
   - Keep unsupported operations visible in the inventory as **drafts with an explicit reason** (e.g., unsupported schema keyword, missing output schema, unsafe path template) rather than silently dropping them.
   - Mark interrupted/truncated pagination runs **incomplete** so a partial fetch can never be mistaken for upstream tool removals.
2. **Curate, lint, and publish a signed pack (`connectors/<provider>/`):**
   - Author selects operations from the inventory, completes `grant_target_schema`, `target_matchers`, `budget_field`, and PII-safe `output_projection`, and builds a versioned pack (`pack.json` + individual `<op>.json` manifests).
   - `signet-import` validates closed schemas, reports `discovery-safe` vs. `explicit-invoke-only` status per operation, computes each `manifest_sha256`, and optionally signs `pack.json` with a publisher `did:webvh` key.
3. **Install and delegate (`signet-core`):**
   - Alice verifies the pack’s `did:webvh` signature (or local digest) and installs the reviewed pack into her stopped wallet; `policy.sqlite` (`manifests`) and the owner-only manifest directory record each operation’s individual `manifest_sha256`.
   - Installation creates **no grants** and **no `operation_listings`**. Alice connects her own provider account (`http_auth` / OAuth 2.1 PKCE), optionally marks selected operations discoverable (`PUT /api/v1/agents/{did}/operation-listings`), and approves grants as needed.
4. **Re-import and compare (`signet-import`):**
   - Compare two **complete** inventories from the same source and auth context, surfacing **additions**, **schema/contract changes**, and **removals** while preserving prior author curation decisions.
   - Upgrading a pack never rewrites existing grants—grants remain pinned to their approved `manifest_sha256` until Alice explicitly authorizes a newer operation version.

---

## 4. Declarative Engine Enhancement: Bounded Array Output Projection

Before this change, `output_projection` (`src/providers/declarative/document.rs`) mapped top-level JSON pointers (`"/id"`, `"/html_url"`). List and search APIs return arrays of objects containing mixed public and PII fields.

- Extend `output_projection` / `output_schema` in `src/providers/declarative/` with a minimal, bounded array projection primitive (e.g., `items` field projection + explicit `max_items` cap) without introducing Turing-complete expressions, JSONPath, or JQ.
- Fail closed if the upstream array is missing, non-array, or exceeds `max_items` / violates element `output_schema`.

---

## 5. Live `:8091` Pack Installation & Hot-Reload Security Guardrails (Milestone 4)

Because `CapabilityRegistry` (`src/providers/mod.rs`) is already an immutable `Arc<BTreeMap<String, Arc<dyn CapabilityAdapter>>>` snapshot, supporting live Owner UI pack installation requires only wrapping it in `RwLock<CapabilityRegistry>` inside `WalletService`—subject to four security invariants:

1. **Strictly additive hot-reload & single-snapshot consistency:** Preserve `install_manifest`’s fail-closed rules (`existing == digest` only; block modifying/removing any operation with active grants or pending `AUTH_REQUIRED`/`WORKING` tasks) and serialize `:8091` installs with an install mutex. Commit `policy.sqlite` + `0600` manifest files before swapping the `RwLock<CapabilityRegistry>` snapshot, and pass **one** `CapabilityRegistry` snapshot per request across `normalize_task_integers`, `create_or_get_task`, and `execute_working_task` (`verify_pin` inside `BEGIN IMMEDIATE` remains the authoritative SQLite check).
2. **No remote URL fetching on `:8091` & route-scoped body limits:** Keep network downloads in the CLI/Owner UI—`POST /api/v1/packs` accepts a bounded inline pack bundle (`<= 1 MiB`, `<= 32` operations per pack) on that route only, keeping the global `64 KiB` body limit on all other `:8091` and `:8090` routes.
3. **Hard cap on total installed manifests:** Enforce a bounded wallet-wide installed manifest ceiling (e.g., `MAX_INSTALLED_MANIFESTS = 128`, alongside `128 KiB` per manifest) so `agent_card_visibility: "full"` and memory usage remain bounded.
4. **Publisher `did:webvh` verification & OTel provenance (`ADR-0008`):** Verify `pack.json`’s `did:webvh` signature via `HostPolicy::PublicOnly` / `--history-dir` (failing closed unless `allow_unsigned: true` is explicitly passed), emit a bounded `pack.installed` telemetry event (`pack_id`, `publisher_did`, `pack_sha256`), and create **zero grants and zero `operation_listings`**.

---

## 6. Phased Milestones & Acceptance Gates

| Milestone | Scope | Verification Criteria |
|---|---|---|
| **Milestone 1 — Authenticated Paginated Batch Import & Diffing (`signet-import`)** | Multi-page authenticated MCP `tools/list` + OpenAPI inventory export; incomplete-pagination guard; unsupported-tool draft reporting; inventory diff (`added` / `changed` / `removed`); preserve `"type": "integer"` (`ADR-0013`) and report `discovery-safe` status (`ADR-0012`). | Fixture test spanning 2 paginated authenticated MCP pages: keeps 1 unsupported tool as a draft with reason, publishes 1 reviewed read operation, detects 1 added + 1 changed + 1 removed tool on re-import while existing installed digest & grant stay pinned, and marks an interrupted page 2 as incomplete rather than reporting removals. |
| **Milestone 2 — Signed Pack Manifest (`pack.json`) & Batch Install (`signet-core`)** | Define `pack.json` schema (`pack_id`, `version`, `publisher_did`, `operations: [{op, manifest_sha256, file, discovery_safe}]`, JCS `signatures[0]`); add `signet-core pack add` (verified offline against `did:webvh` history or `--allow-unsigned` for local packs). | Integration test installing a multi-op pack into `policy.sqlite`: verifies valid signature, rejects tampered manifest/signature, creates zero grants and zero `operation_listings`, and preserves existing grants when installing a bumped operation version. |
| **Milestone 3 — Bounded Array Output Projection (`src/providers/declarative/`)** | Add bounded per-element array projection (`items` + `max_items`) with strict `output_schema` validation. | Fixture test projecting a multi-item list response while stripping unallowlisted PII fields per item and failing closed on missing required fields or oversized arrays. |
| **Milestone 4 — Live `:8091` Pack Install & `CapabilityRegistry` Hot-Reload (`src/owner.rs`, `src/runtime.rs`)** | Wrap `WalletService.registry` in `RwLock<CapabilityRegistry>` snapshots, add `GET /api/v1/packs` and `POST /api/v1/packs` (`<= 1 MiB`, `MAX_INSTALLED_MANIFESTS`), enforce additive/single-snapshot consistency, and emit `pack.installed` OTel events. | Integration test installing a signed pack on a running wallet via `:8091` while concurrent `/a2a` calls execute: new operation becomes immediately available for discovery/grants without restart, existing grants/tasks remain undisturbed, tampered/oversized/conflicting packs fail closed, and `pack.installed` telemetry emits cleanly. |


## Implementation and verification

The [pack guide](../operations/connector-packs.md) documents CLI and owner API usage. Source inventories and review decisions stay with the author. The owner supplies the expected publisher DID when installing signed packs. The wallet stores the latest receipt per pack and preserves every installed operation digest. An older version or a different publisher cannot replace a receipt.

- [Importer fixtures](../../src/bin/import/tests.rs) exercise authenticated MCP pagination, an incomplete second page, review-aware diffs, publication, OpenAPI component changes and integer preservation.
- [Wallet acceptance tests](../../tests/support/packs.rs) exercise signed offline install, idempotence, an in-flight signed A2A request during live install, explicit discovery listing, pack provenance, rejection, restart and wallet capacity.
- [Bounded array projection tests](../../src/providers/declarative/mod.rs) exercise the reviewed field allowlist, item types, required fields and size bounds.

[Architecture and pack lifecycle](../architecture/c4-dynamic-connector-pack.md) · [ADR-0014](../decisions/0014-connector-pack-installation.md) · [Live Google ADK and FinBrief results](../operations/acceptance.md#live-model-checks)
