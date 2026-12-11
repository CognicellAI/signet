---
name: pack-authoring
description: Author, curate, or verify a Signet manifest pack for a provider — scaffold from OpenAPI/MCP, apply the squeeze, write conformance fixtures, run verify-pack, open a review PR, or gather live evidence. Use when creating or onboarding a provider pack, curating a manifest draft, adding operations to packs/, or asked to live-verify a pack.
---

# Pack authoring

Turn one provider into a reviewed manifest pack. Every operation answers the three questions — what the agent may send, what the owner can pin, what comes back — and the harness proves it. The pipeline enforces the trust boundary: **you propose, the human curates, the digest pins, the wallet enforces.** Never auto-merge a pack PR, and never mark an operation `live-verified` without dated sandbox evidence.

## Pipeline

scaffold → curate (the squeeze) → pack-build → pack-fixtures → verify-pack → open review PR → live run

**Prerequisites:** Rust + Cargo; Python 3.11+, `curl`, `jq` (live stage); the binaries built from the repository root:

~~~sh
cargo build --locked --bin signet
cargo build --locked --features import --bin signet-import
~~~

All commands run from the repository root. Deep references — the [pack guide](../../packs/README.md) (conventions, MCP compatibility matrix), the [trial protocol](../../docs/operations/onboarding-trial.md) (known frictions, evidence rules) — are consulted on demand, not read start to finish.

## 1. Scaffold

~~~sh
signet-import pack-scaffold --provider <name> --spec <openapi.json|https://…> \
  --ops op_id_one,op_id_two --out packs/<name> [--server https://base.url]
~~~

The scaffold hardens drafts: credential-shaped parameters are stripped (the wallet injects them from sealed custody), unsupported optional parameters are skipped with notes instead of failing the operation. Read the printed notes — they are curation input. Known source frictions (Swagger 2.0 sources, `pattern`/`anyOf`/`uniqueItems` keywords, `number`-typed timestamps, missing schema types) are recorded in the trial protocol. If the scaffold fails on schema keywords, run the in-repo sanitizer first and scaffold from the cleaned spec: `python3 scripts/sanitize-openapi.py <spec> <spec>.clean.json`.

**Done when:** one hardened draft per requested operation exists in `packs/<name>/` and every compile note has been read.

## 2. Curate — the squeeze

The draft carries everything the provider accepts; the pack keeps the minimal delegation-bearing subset. Classify every parameter and record each keep/drop decision in `packs/<name>/SOURCE.md`:

| Class | Rule |
|---|---|
| Credential-shaped (`token`, `api_key`, `authorization`, …) | Strip — the wallet injects from sealed custody; the agent never passes secrets |
| Resource identity (channel, repo, charge, issue) | Keep and **grant-pin**: `grant_target_schema` + exact `target_matcher` |
| Content (message text, body) | Keep caller-chosen, cap the length |
| Impersonation surface (`username`, `icon_*`, `from_*`) | Drop — the agent must not rebrand its messages |
| Rendering knobs (`unfurl_*`, `parse`, `mrkdwn`, `link_names`) | Drop |
| JSON-in-string payloads (`blocks`, `attachments`) | Drop — outside the closed dialect; note for a future version |
| Pagination refinement (`cursor`, `latest`, `oldest`) | Drop |
| Rendering/typing quirks making an op undraftable | Skip the parameter; record why in `SOURCE.md` |

For each kept operation: fill `operation` (`<provider>.<verb>.v1`), `description` (≤256 chars, no control characters, no literal enums in the input schema — otherwise the operation stays undiscoverable), `grant_target_schema` + `target_matchers`, `output_projection` (smallest useful subset), and prune `required` to the kept set.

**Review your own curation as an owner** before proceeding:

~~~sh
signet manifest inspect packs/<name>/<op>.json --plain
~~~

Read the card and answer the three questions in one pass: what the agent freely chooses, what the owner pins, what fields leave the provider. A surprising card means a wrong manifest. **Done when:** every TODO is resolved, `SOURCE.md` documents the squeeze, and each card answers the three questions cleanly.

## 3. pack-build + pack-fixtures

~~~sh
signet-import pack-build --pack-id <name> --dir packs/<name>
signet-import pack-fixtures --pack packs/<name> --out tests/fixtures/packs/<name>.json
~~~

`pack-build` computes canonical digests and `discovery_safe`; `pack-fixtures` synthesizes a skeleton — response inverted from the output projection, a decoy field to prove stripping, preflight and MCP handshake exchanges, an automatic out-of-bounds case.

**Done when:** both commands succeed and the skeleton exists.

## 4. Fixtures to green

Replace placeholder canned responses with provider-realistic values (real field shapes from the spec examples; keep the decoy). Register the pack in `tests/pack_conformance.rs`, then run:

~~~sh
signet-import verify-pack --pack packs/<name> --fixtures tests/fixtures/packs/<name>.json
cargo test --locked --all-features --test pack_conformance
~~~

Iterate until both exit zero. Generated skeletons already pass unmodified — failures come from provider-realistic values, so fix the fixture, then re-check the manifest if the failure reveals a curation error. Verify first-time live installation on a stock running wallet (no native-operation ID collisions). **Done when:** `verify-pack` and `pack_conformance` both pass.

## 5. Open a review PR (the human curation gate)

When contributing to `packs/` in this repository, commit the pack as `fixture-verified` on a dedicated branch and open a **review PR** (never merge it yourself). When authoring outside this repository, print the same review report for the human author.

The PR description must include all three sections so a human can curate without reading raw manifest JSON:

1. **Per-parameter squeeze table** for each operation (every spec parameter → `grant-pinned` / `caller-chosen (cap)` / `stripped` / `dropped` + one-line reason).
2. **Verbatim `signet manifest inspect packs/<name>/<op>.json --plain` output** for every operation.
3. **Per-digest verification report** — each operation's `op`, `manifest_sha256`, `discovery_safe`, and `verify-pack` pass status (`0 of N operations live-verified`).

**Done when:** the PR is open with all three sections and awaits human curation/merge.

## 6. Live evidence (optional, human-gated)

Claiming `live-verified` for any operation digest requires dated real-provider evidence in this order:

1. Start a local wallet and install the pack live via `signet --dir ./wallet owner packs add packs/<name> --allow-unsigned` (following the [owner quick start](../../docs/manual/field-guides/owner-quick-start.md)).
2. Connect the provider credential (`signet --dir ./wallet owner accounts add …`), pair a caller, list operations, and create a grant pinned to a real target.
3. Run signed invocations: one allowed, one out-of-bounds, plus an independent provider-side confirmation outside the wallet (raw API read).
4. Record dated per-digest evidence in [acceptance](../../docs/operations/acceptance.md) — run date, task IDs, each operation's `manifest_sha256`, and pack coverage (`"N of M operations live-verified"`).

The owner — not the authoring agent — performs the comprehension check on the `manifest inspect --plain` card. Separate from all of it: a `did:webvh` publisher-signing pass (sign → install with `--publisher` → tamper and impostor rejection).

**Done when:** acceptance evidence names the run date, task IDs, and each verified operation's `manifest_sha256`.
