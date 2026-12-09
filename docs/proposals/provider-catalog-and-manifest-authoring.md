# Proposal: Provider Catalog, Conformance Harness, and Self-Service Manifest Authoring

> **Status:** Accepted · Milestone 1 implemented; Milestone 2 trial in progress ([trial protocol & findings](../operations/onboarding-trial.md)) · 8 December 2026
> **Related:** [Manifest & pack guide](../../packs/README.md) · [Manifest packs operations guide](../operations/manifest-packs.md) · [Scalable manifest packs](scalable-manifest-packs.md) · [Policy starter kit](policy-starter-kit.md) · [Owner companion](owner-companion.md) · [Use cases](../use-cases.md) · [`ADR-0009 (Accepted)`](../decisions/0009-declarative-capability-manifests.md) · [`ADR-0010 (Accepted)`](../decisions/0010-pluggable-pep-pdp-boundary.md) · [`ADR-0014 (Accepted)`](../decisions/0014-manifest-pack-installation.md)

---

## 1. Problem: The Engine Is Built; the Authoring and Inspection Loop Is Not

`ADR-0009` and `ADR-0014` delivered Signet’s declarative execution engine, `signet-import`, atomic pack installation, and `did:webvh` publisher verification. Today `packs/` contains only development-era proofs (`github`, `linear`, `stripe`).

First-principles analysis rules out two tempting dead ends before scaling a catalog:

1. **Waiting on a federated vendor registry stalls at cold start:** SaaS vendors have no incentive to maintain Signet packs and manage publisher `did:webvh` keys before Signet has broad adoption. The actors with an immediate incentive to author manifests today are **AI app and agent builders** (who need 3–5 specific operations to close an enterprise "Reverse OAuth" deployment) and **internal security teams** (whitelisting the exact operations agents may call).
2. **Pre-building a large speculative catalog optimizes for the wrong bottleneck:** Auto-generating hundreds of pass-through wrappers from raw OpenAPI specs only works for platforms that forward broad OAuth tokens and dump raw responses back to the LLM—the exact failure mode Signet exists to prevent. Hand-maintaining dozens of speculative packs before real demand pulls for them creates stale contracts without proving the onboarding loop. **Speed of adoption comes from proving that an independent builder and an owner can author, verify, inspect, install, and invoke a new provider cleanly—before scaling catalog breadth.**
3. **Threat model mismatch (and why PEP/PDP cannot replace manifests):** Signed binary ecosystems (npm, apt, Terraform providers) rely on publisher identity because users cannot audit compiled machine code. A Signet manifest is ~80 lines of closed, non-executable JSON: it cannot execute arbitrary code, cannot read sealed credentials, cannot escape the owner’s pinned account origin, and creates zero grants on install. Its primary threat is **semantic misrepresentation** (for example, hiding an unconstrained caller input, using a destructive HTTP method, or mapping a benign output label to a sensitive upstream JSON pointer). Deterministic, **digest-bound inspection** protects owners far better than out-of-band DID pinning alone. Because manifests declare the lock geometry (inputs, grant bounds, preflights, output allowlists), the pluggable PEP/PDP (`ADR-0010`) cannot replace them—it only narrows authority contextually on top of the pinned contract.

---

## 2. Target Shape: Clean-Slate Catalog, Digest-Bound Inspection, and Per-Digest Evidence

The universal primitive is the **content-addressed operation manifest (`manifest_sha256`)**, not a publisher or registry. A pack is a transfer carton (`pack.json` + `<op>.json`) that dissolves into `policy.sqlite` and digest-named files on install.

### Authorship paths

| Path | Primary actor | Role in adoption | Trust mechanism |
|---|---|---|---|
| **1. Clean-Slate Reference Packs (`packs/` in-repo)** | Signet maintainers | Start clean by moving development-era `github` and `stripe` proofs out of `packs/` into test fixtures; prove both outbound transports on two reference packs (**Slack** via OpenAPI/HTTP and **Linear** via remote MCP) before adding more providers. | Reviewed in Git + per-digest fixture verification + dated live sandbox evidence. |
| **2. Self-Service / App-Supplied Manifests** | AI app builders & adopters | Turn any OpenAPI or MCP spec into 3–5 reviewed, fixture-verified operations (`signet-import` + `verify-pack`) and install locally (`--allow-unsigned` / inline owner bundle) without waiting on vendors. | Automated mock-fixture verification + deterministic digest-bound inspection in CLI and Owner Companion before install and grant approval. |
| **3. Signed Packs (`did:webvh`)** | Enterprise SecOps & eventual vendors | Where federation has immediate pull: an org’s security team signs company-approved packs under `did:webvh:secops.<org>` and enforces `--publisher` across company wallets. Vendors plug into the same mechanism once adoption creates pull. | Publisher `did:webvh` JWS signature verified against owner-pinned DID (`ADR-0014`). |

### Digest-bound manifest inspection (security requirement)

Listing only "boundable target fields" or cosmetic output names hides the exact permissions an owner cares about most—for example, an unconstrained `body` string the caller chooses freely, or a benign output label (`"summary"`) pointing at a sensitive upstream field (`"/customer/email"`).

Both `signet-core manifest inspect` and the Owner Companion install/approval views must generate a deterministic summary **directly from the exact `manifest_sha256` being installed or approved**, displaying four explicit sections:

1. **Upstream call & auth:** exact `METHOD https://origin/path_template` (or MCP `origin`, `tool`, `protocol_version`, `initialize_session`), credential scheme, and idempotency header.
2. **Grant-bounded inputs & safeguards:** every input constrained by `target_matchers`, the exact grant limits being approved, `budget_field`, `step_up_rules`, and any 1-hop `preflight` GET path and assertions.
3. **Caller-chosen (unbounded) inputs:** every input **not** constrained by `target_matchers`, its schema type and length/range bounds, and **where it goes** (path, query, JSON pointer, form key, or MCP argument).
4. **Disclosed upstream fields:** every output entry shown as `output_label ← /upstream/json/pointer` (and for list projections: `output_label ← /array/pointer` with `max_items` and each `item_label ← /item/pointer`), never cosmetic output labels alone.

### Per-operation-digest verification evidence

Verification evidence belongs to each **`manifest_sha256`**, never to a blanket pack-level badge (which would let one live-tested read mask three mock-only mutations):

- **What mock fixtures prove:** that Signet constructs the expected upstream request, enforces grant bounds and preflights, rejects manifest drift, and strips unlisted upstream fields. Fixtures **cannot** prove that an author chose appropriate fields to disclose—that remains a human review decision supported by digest-bound inspection.
- **Evidence format:** a companion verification report sitting alongside the existing closed `pack.json` index (`src/packs.rs` `Index` remains unchanged). Each operation entry records:
  - `op` and `manifest_sha256`,
  - source contract reference & revision (OpenAPI version/operationId or MCP server + protocol version),
  - mock fixture verification result, and
  - dated live sandbox verification evidence (if executed).
- **Pack summary:** reported as exact coverage (e.g., `"2 of 3 operations live-verified"`).

### Stock-wallet live install rule

A stock running wallet pre-registers legacy native operations (`github.issue.comment.v1`, `stripe.refund.create.v1`, and `s3.presign.get.v1` in `src/providers/mod.rs`), and live pack installation (`POST /api/v1/packs` in `src/manifests.rs`) fails closed on any operation ID collision. Therefore:

- Every catalog pack must pass first-time live installation on a **stock running wallet**.
- Any future declarative pack replacing a legacy native operation must use a distinct versioned operation ID (e.g., `.v2`) or ship alongside retiring the native adapter per `ADR-0009`.

---

## 3. Phased Delivery Plan

Sequenced to **prove the builder-to-owner loop first**, measure real friction on two concrete guinea pigs (**Slack** via OpenAPI/HTTP and **Linear** via remote MCP), and let empirical findings drive what gets built next.

### Milestone 1 — Verification Harness, Digest-Bound Inspection, and Clean-Slate Catalog *(zero engine changes)*

Build the shared verification and inspection primitives using existing manifests before writing new provider packs:

1. **Conformance runner & per-digest verification report (`signet-import verify-pack` + `tests/`):**
   - Build a declarative mock-fixture runner (modeled on `policies/library/fixtures/library.json` and `tests/support/policies.rs`) runnable both in `cargo test` and as `signet-import verify-pack <pack-dir> --fixtures <file>`.
   - Verify per operation: manifest parse, `pack.json` digest match, `discovery_safe` accuracy, authorized request shape, out-of-bounds grant denial, preflight fail-closed (where declared), unlisted/PII output stripping, manifest-drift rejection, and first-time live installation on a **stock running wallet**.
   - Emit the companion per-digest verification report alongside `pack.json`.
2. **Digest-bound manifest inspection (`signet-core manifest inspect` + Owner Companion card):**
   - Implement the deterministic four-section inspector (upstream call, grant-bounded inputs, caller-chosen inputs + destinations, and `label ← /pointer` outputs) driven strictly from the pinned `manifest_sha256`.
   - Surface the same structured inspection summary in Owner Companion during pack install and grant approval.
3. **Clean-slate `packs/` catalog & intake checklist (`packs/README.md`):**
   - Move the development-era `packs/github/` and `packs/stripe/` proof manifests out of `packs/` into `tests/fixtures/` (preserving all existing regression tests and updating internal test paths), leaving `packs/` strictly for verified, conformant catalog packs.
   - Document the curation bar, per-digest verification report format, and current MCP wire compatibility envelope (`2025-11-25` Streamable HTTP with `initialize_session` + `202 Accepted` empty-body notification ack; `2026-07-28` stateless per-request metadata without initialization handshake; `structuredContent` or single JSON text block; fixed origin; pre-registered OAuth or static auth).

### Milestone 2 — Measured End-to-End Trial: Slack (OpenAPI) + Linear (MCP)

Prove both outbound transports end-to-end on a **stock running wallet**, while deferring all other providers:

1. **`packs/slack/` (OpenAPI / REST HTTP guinea pig):**
   - Author 3–5 operations from Slack’s OpenAPI spec (e.g., channel-allowlisted `chat.postMessage`, thread reply, and bounded channel history list projection with `max_items` and fail-closed `ok: true` validation) packaged with `pack.json` and mock fixtures.
2. **`packs/linear/` (Remote MCP guinea pig):**
   - Formalize the existing OAuth 2.1 Streamable HTTP MCP pack (`linear.issue.create.v2`, `linear.issue.read.v3`, plus any schema-published read/list operation) with mock fixtures and per-digest verification evidence.
3. **Measured authoring & owner-comprehension trial (decoupled from publisher signing):**
   - Execute the Slack authoring workflow on a fresh provider using local unsigned installation first (`--allow-unsigned` / inline bundle on a stock running wallet).
   - Record **setup, drafting, fixture-writing, and owner-review times separately**—no unmeasured "5-minute" claims.
   - Have an owner inspect the digest-bound view, explain in their own words what the caller may choose, what limits apply, and what provider fields come back, approve the grant, and observe both an authorized invocation and an out-of-bounds denial.
   - Record dated per-digest live sandbox evidence for Slack and Linear operations.
4. **Separate enterprise signing check:**
   - Independently verify the SecOps governance path: sign a pack with a publisher `did:webvh`, install with `--publisher` on a stock running wallet, and verify tamper/wrong-publisher rejection.

### Milestone 3 — Evidence-Driven Next Investment *(Authoring Automation & Demand-Driven `ADR-0016`)*

Use Milestone 2’s measured timings and failure points to prioritize the next engineering slice rather than guessing upfront:

- **If authoring/fixture friction dominates:** add offline LLM-assisted drafting in `signet-import` (proposing `grant_target_schema`, `target_matchers`, `output_projection`, and starter mock fixtures as a reviewable diff—strictly offline, zero LLM in `signet-core`) and fixture-generation helpers.
- **If API expressiveness blocks the next demanded providers:** land `ADR-0016` with only the minimal, fail-closed, digest-changing declarative primitives demanded by concrete packs:

| Candidate primitive | What it adds | Example providers unblocked |
|---|---|---|
| **`static_headers`** | Constant, non-secret headers validated against `http_auth::header` (denylist enforced). | **Notion** (`Notion-Version`), **Anthropic**, version-pinned **GitHub** (`X-GitHub-Api-Version`). |
| **`suffix` & `subset_of` matchers** | String suffix matching and array-element membership against a grant allowlist. | **Cloudflare** DNS (`*.staging.example.com`), recipient domain caps (`@company.com`), label/tag arrays. |
| **Account-bound `origin_suffix`** | Manifest declares a suffix (e.g., `.myshopify.com`); wallet checks the sealed account origin ends with that suffix and dispatches to the account’s exact origin. | **Shopify** (`*.myshopify.com`), **Zendesk** (`*.zendesk.com`), **Jira**, self-hosted **GitLab**. |
| **Empty-body `204 No Content`** | Explicit empty-response mode for `DELETE` operations returning `204` with a fixed confirmation object. | Standard REST `DELETE` endpoints across SaaS APIs. |
| **Structured form key bindings** | Safe allowlisted support for nested form keys (e.g., Stripe’s `line_items[0][price]`), currently rejected by `slug()`. | Nested form-encoded APIs such as Stripe payment link creation. |

*(Each supported MCP revision continues to be tested against its actual wire contract—`2025-11-25` with `initialize_session` and `202 Accepted` empty-body notification ack, and `2026-07-28` with stateless per-request metadata and no initialization handshake.)*

---

## 4. Alignment with Signet’s North Star

- **Deterministic owner authority (zero LLM in the trust path):** Every executed operation is a reviewed, digest-pinned manifest. Any future LLM drafting lives strictly offline in `signet-import` as untrusted draft input; `signet-core` enforces only the pinned contract and renders its exact semantics deterministically.
- **Pluggability behind strict seams:** Verification (`verify-pack`), authoring, and drafting live in `signet-import` (`--features import`). `signet-core` keeps zero vendor SDKs and zero external daemons.
- **Lightweight single-binary operation:** Milestones 1 and 2 add only a pure deterministic manifest inspector to `signet-core`—zero new dependencies or runtime round trips.
- **True `did:webvh` portability:** Installed manifests, `manifest_packs` receipts, and `grants.manifest_sha256` pins continue to travel inside encrypted transfer bundles across Service Host Move and Portable Domain Rename.

---

## 5. Non-Goals (Anti-Roadmap)

- **No manifest-free MCP execution tier:** An MCP server’s `readOnlyHint` is an untrusted annotation (a server can preserve `readOnlyHint`, schemas, and catalog hashes while changing behavior), and even an honest unbounded read can return every record accessible to the credential. Call caps limit frequency, not data scope. Remote MCP catalogs are used strictly to draft ordinary, owner-reviewed manifests with explicit target bounds and output projections (`ADR-0009`).
- **No hosted registry or directory** until real multi-publisher pull exists. If added later, it will be a static, mirror-friendly, signed discovery index—never a trust root and never required at runtime.
- **No speculative catalog bloat:** keep `packs/` clean with Slack (OpenAPI/HTTP) and Linear (MCP) until Milestone 2’s measured trial proves the loop; add additional providers strictly on demand.
- **No speculative engine primitives:** nothing enters `src/providers/declarative/` without a concrete pack demanding it.
- **No policy-layer authority invention:** `RegorusPdp` and `AuthZenPdp` remain strictly narrowing context gates.

---

## 6. Delivery & Acceptance Gates

| Milestone | Scope | Verification Criteria |
|---|---|---|
| **Milestone 1 — Harness, Inspector & Clean-Slate `packs/`** | `signet-import verify-pack`, per-digest verification report, digest-bound `manifest inspect` (CLI + Owner Companion card), move dev-proof `github`/`stripe` manifests to `tests/fixtures/`, update `packs/README.md`. | `cargo test --locked --all-features` passes with zero lost regression coverage; `verify-pack` validates `packs/linear/` and HTTP test fixtures (including stock-wallet live install); `manifest inspect` displays exact destination, grant bounds, caller-chosen inputs + destinations, and `label ← /pointer` outputs from the pinned digest. |
| **Milestone 2 — Measured Trial (Slack OpenAPI + Linear MCP)** | `packs/slack/` (3–5 OpenAPI ops), formalized `packs/linear/` (MCP), timed unsigned onboarding trial + owner comprehension check + separate `did:webvh` signing check. | Setup, drafting, fixture-writing, and owner-review times recorded separately; owner explains permissions accurately from the inspection card and observes allowed + out-of-bounds calls on a stock running wallet; per-digest verification reports record fixture pass and dated live sandbox evidence (`"N of M operations live-verified"`); signed install + tamper rejection verified separately. |
| **Milestone 3 — Evidence-Driven Automation & `ADR-0016`** | Prioritized from Milestone 2 timings: offline LLM drafting / fixture helpers and/or demand-driven `ADR-0016` declarative primitives with new packs. | Each added primitive backed by a concrete pack, negative security tests (protected-header denylist, origin-suffix spoofing, invalid form/array bounds), and zero Milestone 1–2 regressions. |
