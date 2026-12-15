# Build and install a manifest pack

A pack is a directory containing `pack.json` and reviewed JSON manifests. The index names each operation, its manifest file, its canonical SHA-256 digest, and its eligibility for authenticated discovery. The wallet installs all entries together. The owner then connects a provider account and chooses which agents may discover or invoke each operation.

## Maintain a provider in Git

Use `packs/<provider>/` for reviewed manifests and their pack index. The `publish --out` command writes a directory. Test its contents in a wallet, then commit the reviewed files to Git. Keep inventory credentials, publisher keys and owner account data outside the pack. Distribution through a hosted registry is deferred. [Maintainer and owner responsibilities](../architecture/c4-dynamic-manifest-pack.md)

## Try an existing pack

The repository includes a local Linear pack containing the reviewed issue create and read operations. On a stopped, initialized development wallet, run the following from the repository root.

```sh
cargo build --locked --bin signet
target/debug/signet --dir "$wallet" pack add packs/linear --allow-unsigned
```

The receipt includes the pack ID, version and index digest. Use `--allow-unsigned` only when you already trust the local files. For a signed pack, supply the publisher DID you expect. A missing signature, a different publisher, a changed manifest or a conflicting version rejects the whole installation. [Linear pack index](../../packs/linear/pack.json)

## Build one from a provider inventory

This example publishes a GitHub issue read using the repository’s OpenAPI fixture. Use a fresh work directory for each example run. The importer writes new files so earlier inventory and review records remain available.

```sh
cargo build --locked --features import --bin signet-import
importer=target/debug/signet-import
work=$(mktemp -d)
"$importer" inventory openapi tests/fixtures/import/github-issue.json --out "$work/inventory.json"
"$importer" review "$work/inventory.json" --source-id issues/get \
  --manifest tests/fixtures/packs/github/github.issue.read.v1.json --out "$work/reviewed.json"
"$importer" publish "$work/reviewed.json" --pack-id github --version 1 \
  --manifests tests/fixtures/packs/github --publisher-wallet "$publisher_wallet" --out "$work/github"
target/debug/signet --dir "$wallet" pack add "$work/github" --publisher "$publisher_did"
```

The publisher wallet is an initialized Signet signing identity. The CLI prompts for its passphrase or accepts an owner-only passphrase file. Omit `--publisher-wallet` to build a local unsigned pack. For offline DID verification add `--history-dir DIR` during installation and place the validated publisher history under the filename returned by `signet --dir "$wallet" history-name "$publisher_did"`. With `--history-dir` set, pack verification fails if the publisher history is missing from that directory. This also applies to signed packs installed through the running owner API. Omitting `--history-dir` allows Signet to resolve the expected publisher’s history over HTTPS.

For MCP, provide a stable label identifying the account, tenant and authorized scopes. Reference the environment variable holding the catalog credential. The importer performs session initialization and reads every catalog page visible to that identity. It issues discovery requests only. OpenAPI imports accept a local document or static HTTPS URL.

```sh
"$importer" inventory mcp "$provider_mcp_url" --auth-context team-a-read \
  --bearer-env PROVIDER_ACCESS_TOKEN --out "$work/mcp.json"
```

Each operation records its source contract, draft and input discovery assessment, or a reason it needs further work. The manifest author supplies enforceable grant bounds, output projections and the reviewed provider binding. Inspect the generated draft, complete a manifest, then use `review --manifest` to select it. Use `review --exclude` for operations you choose to omit. The batch review and publish commands block MCP tools that lack a published output schema. Existing operations with empirically documented outputs can still be installed as reviewed manifests even when the source inventory lacks an output schema. [Manifest authoring guide](../../packs/README.md)

On the next import, diff the newly captured inventory against the **reviewed** inventory. Use the resulting file as input to the next review or publication.

```sh
"$importer" inventory openapi tests/fixtures/import/github-issue.json --out "$work/next.json"
"$importer" diff "$work/reviewed.json" "$work/next.json" --out "$work/compared.json"
```

The result lists added, changed and removed source IDs. A changed contract retains its previous review for inspection and must be reviewed again before publication. A changed reviewed manifest must also be reviewed again. Comparisons require complete inventories with matching source and authorization context. Change the context label when the account or scopes change. If a page fails, the CLI writes an incomplete inventory and exits unsuccessfully.

## Install on a running wallet

Use the authenticated loopback owner API. `POST /api/v1/packs` takes the expected publisher DID and an inline bundle. A bundle contains the index as `index` and the manifest JSON objects keyed by filename as `manifests`. For local unsigned packs omit `expected_publisher` and explicitly set `allow_unsigned` to true. The public A2A endpoint only serves agents.

For the checked-in local pack, this command assembles and submits the exact files the owner selected.

```sh
jq -n --slurpfile index packs/linear/pack.json \
  --slurpfile create packs/linear/linear.issue.create.v2.json \
  --slurpfile read packs/linear/linear.issue.read.v3.json \
  '{allow_unsigned:true,bundle:{index:$index[0],manifests:{
    "linear.issue.create.v2.json":$create[0],"linear.issue.read.v3.json":$read[0]}}}' |
  curl --fail-with-body -sS -H "Authorization: Bearer $owner_token" \
    -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8091/api/v1/packs
```

`GET /api/v1/packs` lists the latest installed receipt and member operations of each pack. Installation is additive. Existing operations keep their individual digest. Reinstalling an identical version is safe. A new version can add operations, and dropping a member from an index leaves the previously installed operation and its grants in place. Live installation only adds previously unknown operations or confirms identical ones. Replacing a native operation with a reviewed manifest uses the stopped-wallet path and requires outstanding authority and pending work for that operation to clear.

The pack route accepts up to 1 MiB and 32 operations. A wallet accepts up to 128 installed manifest operations. The owner can list an eligible operation for a paired agent after installation. A signed invocation still goes through grant and wallet-policy checks. A successful live install emits `pack.installed` with the pack ID, publisher DID when signed, and index digest.

## Declare an empty HTTP response

For an operation documented to return an empty HTTP 200, remove top-level `success_status`, `output_projection` and `output_schema`. Add this member to the manifest.

```json
{"response":{"success_status":[200],"body":"empty"}}
```

List only statuses the provider documents for this operation. Signet accepts zero body bytes and returns `{"acknowledged":true,"status":200}` with the observed status. Verify the intended change independently. If Signet reports `outcome_unknown`, reconcile the provider state before attempting the operation again.

Rebuild the pack, regenerate and review fixtures, and inspect the new digest before granting access. Generated fixtures use `"empty":true` on the mock response. For JSON replies see the [response contract examples](../proposals/declarative-provider-contracts.md). Existing JSON manifests can keep their original fields.

## Project a list result

A projection entry can select an upstream array and allowlist fields for each returned object.

```json
{"issues":{"pointer":"/results","max_items":20,"items":{"id":"/id","title":"/title"}}}
```

Declare `issues` as an array with `maxItems: 20` in the output schema and define its closed object item schema with the approved fields and their types. An empty pointer selects a root array. Signet rejects an absent array, oversized result, invalid element type or missing required item field. Each item contains only its declared projection. Provider responses and credentials stay outside the pack.
