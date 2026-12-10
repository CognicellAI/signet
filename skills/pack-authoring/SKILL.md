---
name: pack-authoring
description: Author, curate, or verify a Signet manifest pack for a provider — scaffold from OpenAPI/MCP, apply the squeeze, write conformance fixtures, run verify-pack, gather live evidence. Use when creating or onboarding a provider pack, curating a manifest draft, adding operations to packs/, or asked to live-verify a pack.
---

# Pack authoring

Turn one provider into a reviewed manifest pack. Every operation answers the three questions — what the agent may send, what the owner can pin, what comes back — and the harness proves it. The pipeline enforces the trust boundary: **you propose, the human curates, the digest pins, the wallet enforces.** Never mark a pack live-verified without dated evidence.

## Pipeline

scaffold → squeeze → build → exercise realistic fixtures → stock-wallet install → review PR → human merge

**Prerequisites:** Rust + Cargo; Python 3.11+, `curl`, `jq` (live stage); the binaries built from the repository root:

~~~sh
cargo build --locked --bin signet
cargo build --locked --features import --bin signet-import
export PATH="$PWD/target/debug:$PATH"
~~~

All commands run from the repository root. An initialized wallet (`signet --dir "$wallet" init --address https://your-wallet.example`) is needed for the first-install check and provider live runs. Deep references — the [pack guide](../../packs/README.md) (conventions, MCP compatibility matrix), the [trial protocol](../../docs/operations/onboarding-trial.md) (known frictions, evidence rules) — are consulted on demand, not read start to finish.

## 1. Scaffold

~~~sh
signet-import pack-scaffold --provider <name> --spec <openapi.json|https://…> \
  --ops op_id_one,op_id_two --out packs/<name> [--server https://base.url]
~~~

For MCP, draft each selected tool with `signet-import mcp <url> --tool <tool> --out packs/<name>/<op>.json` and retain its original input schema for the squeeze.

The OpenAPI scaffold hardens drafts: credential-shaped parameters are stripped (the wallet injects them from sealed custody), unsupported optional parameters are skipped with notes instead of failing the operation. Read the printed notes — they are curation input. Known source frictions (Swagger 2.0 sources, `pattern`/`anyOf`/`uniqueItems` keywords, `number`-typed timestamps, missing schema types) are recorded in the trial protocol. If the scaffold fails on schema keywords, run the in-repo sanitizer first and scaffold from the cleaned spec: `python3 scripts/sanitize-openapi.py <spec> <spec>.clean.json`.

**Done when:** one hardened draft per requested operation exists in `packs/<name>/` and every compile note has been read.

## 2. Curate — the squeeze

The draft carries everything the provider accepts; the pack keeps the minimal delegation-bearing subset. Compare against the original operation, including parameters removed by sanitizing or scaffolding. In `packs/<name>/SOURCE.md`, record the source revision, selected operations, normalization steps and one row per original parameter with its disposition (kept, grant-pinned or dropped) and reason. Count grant-pinned inputs among those retained.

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

**Review your own curation as an owner** before finishing:

~~~sh
signet manifest inspect packs/<name>/<op>.json --plain
~~~

Read the card and answer the three questions in one pass: what the agent freely chooses, what the owner pins, what fields leave the provider. A surprising card means a wrong manifest. **Done when:** every TODO is resolved, and each card answers the three questions correctly.

## 3. pack-build + pack-fixtures

~~~sh
signet-import pack-build --pack-id <name> --dir packs/<name>
signet-import pack-fixtures --pack packs/<name> --out tests/fixtures/packs/<name>.json
~~~

`pack-build` computes canonical digests and `discovery_safe`; `pack-fixtures` synthesizes a skeleton — response inverted from the output projection, a decoy field to prove stripping, preflight and MCP handshake exchanges, an automatic out-of-bounds case.

**Done when:** both commands succeed and the skeleton exists.

## 4. Fixtures to green

Replace placeholder canned responses with provider-realistic values (real field shapes from the spec examples; keep the decoy). Register a new catalog pack in the existing `CATALOG_PACKS` table in `tests/pack_conformance.rs` so the suite exercises its fixture. Then run both checks.

~~~sh
signet-import verify-pack --pack packs/<name> --fixtures tests/fixtures/packs/<name>.json
cargo test --locked --all-features --test pack_conformance
~~~

Iterate until exit zero. Generated skeletons already pass unmodified — failures come from provider-realistic values, so fix the fixture, then re-check the manifest if the failure reveals a curation error. **Done when:** `verify-pack` exits zero and `cargo test --locked --all-features --test pack_conformance` includes the pack green.

## 5. Check first install on a stock wallet

Follow stage 1 of the [owner quick start](../../docs/manual/field-guides/owner-quick-start.md) with a fresh disposable wallet and a stock `signet` build. Once its Owner Control API is ready, install the candidate and inspect every operation.

~~~sh
signet --dir "$wallet" owner packs add packs/<name> --allow-unsigned
signet --dir "$wallet" owner inspect <operation> --plain
~~~

Use the unsigned flag for a local unsigned candidate. Compare each installed card and digest with the file inspection. Resolve any collision or mismatch before labeling the candidate fixture-verified.

## 6. Open the human curation gate

Open a review PR labeled `fixture-verified`. Lead the description with the following evidence for **each** operation:

1. Show the original → retained parameter count and the complete squeeze table from `SOURCE.md`.
2. Paste the verbatim output of `signet manifest inspect packs/<name>/<op>.json --plain` in a fenced text block. Include its `manifest_sha256` and the matching `verify-pack` case results.

Report the conformance result and stock-wallet first install. Outside the Signet repository, write the same review summary locally. Stop for the human to review the squeeze and cards and request changes or merge. Never merge or enable auto-merge. After requested edits, repeat verification and replace the review evidence for the new revision.

## Optional provider live evidence

Only claim `live-verified` for a digest with dated live evidence. For an authorized provider run, follow the [owner quick start](../../docs/manual/field-guides/owner-quick-start.md) with the pack’s provider, origin, operation and real target. Use `signet --dir "$wallet" owner accounts add` for sealed credentials, `owner pair-start` on the caller, then `owner pair`, `owner listings set`, and `owner grants create` on the wallet. Use `owner invoke` for an allowed call and an out-of-bounds call with distinct request IDs. Independently confirm the outcome at the provider. Record the date, task IDs, provider confirmation and each manifest digest in [acceptance](../../docs/operations/acceptance.md).

Publisher-signature verification is a separate exercise: sign with a did:webvh publisher, install with `owner packs add --expected-publisher`, and check tamper and impostor rejection.
