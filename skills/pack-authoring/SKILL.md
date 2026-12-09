---
name: pack-authoring
description: Author, curate, or verify a Signet manifest pack for a provider — scaffold from OpenAPI/MCP, apply the squeeze, write conformance fixtures, run verify-pack, gather live evidence. Use when creating or onboarding a provider pack, curating a manifest draft, adding operations to packs/, or asked to live-verify a pack.
---

# Pack authoring

Turn one provider into a reviewed manifest pack. Every operation answers the three questions — what the agent may send, what the owner can pin, what comes back — and the harness proves it. The pipeline enforces the trust boundary: **you propose, the human curates, the digest pins, the wallet enforces.** Never mark a pack live-verified without dated evidence.

## Pipeline

scaffold → curate (the squeeze) → pack-build → pack-fixtures → verify-pack → live run

**Prerequisites:** Rust + Cargo; Python 3.11+, `curl`, `jq` (live stage); the binaries built from the repository root:

~~~sh
cargo build --locked --bin signet-core
cargo build --locked --features import --bin signet-import
~~~

All commands run from the repository root. An initialized wallet (`signet-core --dir "$wallet" init --address https://your-wallet.example`) is needed only for the live stage. Deep references — the [pack guide](../../packs/README.md) (conventions, MCP compatibility matrix), the [trial protocol](../../docs/operations/onboarding-trial.md) (known frictions, evidence rules) — are consulted on demand, not read start to finish.

## 1. Scaffold

~~~sh
signet-import pack-scaffold --provider <name> --spec <openapi.json|https://…> \
  --ops op_id_one,op_id_two --out packs/<name> [--server https://base.url]
~~~

The scaffold hardens drafts: credential-shaped parameters are stripped (the wallet injects them from sealed custody), unsupported optional parameters are skipped with notes instead of failing the operation. Read the printed notes — they are curation input. Known source frictions (Swagger 2.0 sources, `pattern`/`anyOf`/`uniqueItems` keywords, `number`-typed timestamps, missing schema types) are recorded in the trial protocol. If the scaffold fails on schema keywords, run the in-repo sanitizer first and scaffold from the cleaned spec: `python3 scripts/sanitize-openapi.py <spec> <spec>.clean.json`.

**Done when:** one hardened draft per requested operation exists in `packs/<name>/` and every compile note has been read.

## 2. Curate — the squeeze

The draft carries everything the provider accepts; the pack keeps the minimal delegation-bearing subset. Classify each parameter:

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
signet-core manifest inspect packs/<name>/<op>.json --plain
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

Replace placeholder canned responses with provider-realistic values (real field shapes from the spec examples; keep the decoy). Then:

~~~sh
signet-import verify-pack --pack packs/<name> --fixtures tests/fixtures/packs/<name>.json
~~~

Iterate until exit zero. Generated skeletons already pass unmodified — failures come from provider-realistic values, so fix the fixture, then re-check the manifest if the failure reveals a curation error. **Done when:** `verify-pack` exits zero and `cargo test --locked --all-features --test pack_conformance` includes the pack green.

## 5. Live evidence

Commit the pack as `fixture-verified`. Claiming `live-verified` requires more, in this order:

1. Initialize a wallet, connect the provider account (`account add` with your token), and start `serve` per the [wallet setup recipe](../../docs/manual/field-guides/expose-wallet.md#2-initialize-the-wallet-and-publish-its-did-history).
2. Install on the stock **running** wallet through `POST /api/v1/packs` (first-install gate — no native-operation collisions); the inline-bundle recipe is in [pack-build guide](../../docs/operations/manifest-packs.md#install-on-a-running-wallet).
3. Pair a caller per [pairing](../../docs/manual/field-guides/expose-wallet.md#3-pair-from-a-second-machine), list the operations for the paired agent, create the grant pinned to a real target.
4. Signed invocations: one allowed, one out-of-bounds; plus an independent provider-side confirmation outside the wallet (raw API read).
5. Record dated per-digest evidence in [acceptance](../../docs/operations/acceptance.md) — run date, task IDs, each operation's `manifest_sha256`.

The owner — not you — performs the comprehension check on the `manifest inspect --plain` card. Separate from all of it: a `did:webvh` publisher-signing pass (sign → install with `--publisher` → tamper and impostor rejection).

**Done when:** acceptance evidence names the run date, task IDs, and each operation's `manifest_sha256`.
