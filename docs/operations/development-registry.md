# Import a public Registry example

Use a disposable directory and synthetic accounts only. Development wallets still support normal wallet operations. This flag isolates the import workflow, and does not sandbox provider calls. Existing wallets default to normal mode. The flag lives inside the encrypted vault and follows copies of that vault.

1. Review the pack source and the matching entry in the private Registry checkout at an independently selected revision. Use the exact bundle SHA-256 from `development-lock.json`. Never use a digest supplied solely by the download site.
2. Use `--live` for anonymous HTTPS access to registry.signetlock.dev. Signet checks the requested version and withdrawal flag before fetching the bundle. It rejects redirects. The Registry can see the requested pack, version and client IP. No wallet or provider credentials are required by the site.
3. Run from Signet with the reviewed private Registry checkout as a sibling. For offline use replace `--live` with `--bundle path/to/bundle.json`. Offline imports skip the current withdrawal check.

```sh
set -eu
cargo build --locked --bin signet
registry=../signet-registry
# Use --live only after search shows the reviewed v2. For a local build
# replace --live with --bundle "$registry/dist/v1/packs/example/stripe/2/bundle.json".
target/debug/signet pack search stripe
pin=$(jq -er '."example/stripe@2"' "$registry/development-lock.json")
wallet=$(mktemp -d)
target/debug/signet --dir "$wallet" wallet create --development --address https://wallet.example.org
target/debug/signet --dir "$wallet" pack add-development example/stripe \
  --version 2 --live --confirm-sha256 "$pin"
```

Expect `trust=development`, `publisher_verified=false` and a receipt. The receipt's pack digest covers the index, distinct from the bundle digest. An install creates no listings or grants. Review each operation separately before authorizing it. Revocation stays local.

Stop on any mismatch. Check the revision and whether a login page was saved. A pin cannot detect a yank or prove publisher identity. There is no automatic promotion. Keep local pack directories separate because wallet IDs omit namespaces. Never repackage a rejected download for the local unsigned path.

## Upgrade an existing Stripe example

Use a client with pack admission support. Stop the wallet and use the import command above with the existing wallet directory, skipping wallet creation. For a local build use `--bundle "$registry/dist/v1/packs/example/stripe/2/bundle.json"` instead of `--live`. Check existing grants first because qualifying grants can make a newly admitted operation discoverable. The original v1 index remains archival. Its false disclosure flag cannot admit a new pack. No operation digest or grant changes during this upgrade.

The standalone [MCP bridge](../../bridges/mcp/README.md) requires the endpoint in the signed wallet DID and the public card to match. For a local-only sandbox use `verify: "loopback"` and a numeric loopback endpoint. A paired caller needs either an explicit listing or an applicable grant. A listing confers no refund authority. Preserve any existing listings when using `listings set`, which replaces the list.
