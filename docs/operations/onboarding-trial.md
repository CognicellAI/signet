# Manifest pack onboarding trial protocol

This protocol operationalizes the authoring-trial gates in the [provider catalog proposal](../proposals/provider-catalog-and-manifest-authoring.md). Its purpose is to measure — not assert — whether a builder who has never touched Signet can take a provider from spec to a governed invocation, and whether an owner can understand a permission from the digest-bound inspection card alone.

**Prerequisites:** Rust + Cargo; Python 3.11+, `curl`, `jq`; the provider's published docs/spec; a test account or sandbox for the live stage. Spec sources publishing Swagger 2.0 or loose schema keywords: run `python3 scripts/sanitize-openapi.py <spec> <clean.json>` first (record that you did).

## What gets measured

Each stage is a separate clock. No stage may borrow time from another.

| Clock | Starts | Stops |
|---|---|---|
| **Setup** | First command | Both binaries build, wallet initialized |
| **Spec study & inventory** | Opening the provider's docs/spec | Inventory file written, target operations chosen |
| **Drafting & curation** | First draft command | All manifests parse; `manifest inspect` reviewed by the author |
| **Fixture writing** | First fixture line | `verify-pack` exits zero |
| **Owner review** | Owner opens the inspection card | Owner states, unprompted: what the agent may choose, what is bounded, what fields return — then approves |

Record wall-clock minutes per stage, the number of `verify-pack` iterations, and every place the author needed repository documentation.

### Stage-timing template

~~~markdown
Provider: <name>        Author: <you>        Date: <date>

Setup:            ___ min   (binaries, wallet init)
Spec study:       ___ min   (docs/spec -> inventory written)
Drafting/curation:___ min   (hardened drafts -> all TODOs resolved)
Fixtures:         ___ min   (skeleton -> verify-pack first run)
Verification:     ___ n iters (issues found, each fixed)
Owner review:     ___ min   (three questions answered unprompted: Y/N)

Asked for help at: <list every point>
~~~


## The owner comprehension check (pass/fail, untimed)

1. Show only the `manifest inspect` card for one operation.
2. Ask: *what can the agent choose freely? what can you limit? what comes back?*
3. Pass requires all three answered correctly without reading the manifest JSON.
4. Then observe one authorized invocation and one out-of-bounds denial against the live provider.

## Verification-tier evidence

- `fixture-verified`: `verify-pack` report + this trial record.
- `live-verified`: adds a dated signed-agent invocation against the real provider (allowed call + out-of-bounds denial), recorded in [acceptance evidence](acceptance.md) with the task IDs and per-digest `manifest_sha256` values.

Enterprise `did:webvh` signing is exercised **separately** from the authoring trial.

## Trial 1 — maintainer reference run (Slack, 8 December 2026)

Executed by the Signet maintainer as the reference implementation (not an independent author; independent timing comes from trial 2). Scope: `chat.postMessage`, `chat.update`, `conversations.history` from Slack's published spec.

**Friction findings, verbatim:**

1. **Slack publishes Swagger 2.0, not OpenAPI 3.x** (`slackapi/slack-api-specs` `web-api/slack_web_openapi_v2.json`, `"swagger": "2.0"`). The importer takes 3.x, so conversion was required; `swagger2openapi` then failed on 32 `type: [..]` schemas until they were sanitized to single types.
2. **`token` appears as a required *parameter*** in Slack's spec. The importer cannot know credentials are wallet-injected; curation must strip it. An importer rule flagging credential-shaped parameters (name/type) would harden drafts.
3. **`conversations.history` drafting fails wholesale** ("unsupported schema type") because Slack types the `latest`/`oldest` timestamp params as `number`, outside the closed dialect. The importer should skip unsupported *optional* parameters with a recorded reason instead of rejecting the operation.
4. **Slack's always-200 envelope** (`{"ok":false,"error":…}`) cannot be expressed as a preflight assertion (assertions compare arg/target, not constants). Fail-closed still holds — required projected fields (`ts`) go missing and the task fails — but the failure reads as a validation error rather than "provider said not-ok". A literal-response assertion primitive would make the contract explicit.
5. **Curation is the value-add**: the draft offered 16 inputs for `chat.postMessage`; the reviewed manifest keeps 2. Minimal-subset proposal is the highest-value drafting automation target.

**Reference timings (maintainer, excludes branch/tooling detours):** spec study + inventory ≈ 5 min (plus ~10 min conversion debugging); drafting + curation of 3 manifests ≈ 20 min; fixture writing ≈ 15 min; verification to green ≈ 2 iterations. Owner review card rendered as designed. Live confirmation completed 8 December 2026 — recorded with task IDs and the independent provider check in [acceptance evidence](acceptance.md#slack-pack-live-verification--8-december-2026).

**Automation pulled forward by these findings** (all in `signet-import`, behind `--features import`; the wallet binary stays lean):

- `pack-scaffold` — hardened drafts from an OpenAPI 3.x spec (local file or HTTPS URL, `--server` for serverless specs): credential parameters stripped, unsupported optional parameters skipped with notes instead of failing the operation, mechanical operation names, optional provider-profile metadata file to seed descriptions and cross-check the base URL.
- `pack-build` — computes `pack.json` (canonical digests + `discovery_safe`) from the directory; byte-identical output to hand-writing, enforced by test.
- `pack-fixtures` — synthesizes a skeleton fixture document from the manifests themselves: response inverted from the output projection (with a decoy field to prove stripping), preflight and MCP handshake exchanges included, bound-respecting argument placeholders, and an automatic out-of-bounds case. Generated skeletons pass `verify-pack` unmodified for every current pack — enforced by test.
- `pack-inspect` — prints the digest-bound inspection card for every manifest in a pack.

The authoring loop is now: `pack-scaffold` → curate the TODOs (the three questions) → `pack-build` → `pack-fixtures` → edit canned responses → `verify-pack` → live install. apis.io provider profiles can be used out-of-band as the metadata file; nothing from any catalog enters the wallet's trust path.

**Owner comprehension check (8 December 2026, pass with one finding).** The wallet owner read only the digest-bound inspection card for `slack.chat.post.v1`, then stated unprompted: the agent may post up to 3,000 characters of message text (correct), the call uses a bearer token (correct), and posting targets a Slack channel (correct capability, ambiguous agency — the grant pins the channel; the card's grant-bounds section carried that, but the owner's phrasing blurred who chooses). **The owner did not mention the disclosed output fields** — the `label ← /pointer` notation in `disclosed_outputs` failed to communicate "only `ts` and `channel` leave Slack." Verdict: the caller-chosen-input disclosure works; the outputs section needs plain-language rendering ("the agent receives only: ts, channel — nothing else from the response") in the Owner Companion card and CLI output. Addressed in [ADR-0016](../decisions/0016-mcp-revisions-and-inspection-summaries.md): inspection cards carry a deterministic plain-language `summary` (`manifest inspect --plain`).

## Trial 2 — independent author (pending)

A builder who has not read this repository attempts the same loop on a fresh provider with only the published docs. Their stage timings, iteration counts, and help-requests decide whether Milestone 3 invests in drafting automation, fixture tooling, inspection UX, or engine primitives.
