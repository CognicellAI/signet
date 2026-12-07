---
title: Build and install a signed pack
---
Start with one GitHub issue-read operation from the repository’s OpenAPI fixture. You’ll inventory the source, review one manifest, sign a release and verify it in a separate test wallet. This exercises the pack lifecycle offline.

## Inventory and review

From a Signet checkout with Rust and Cargo:

```sh
cargo build --locked --features import --bin signet-import --bin signet-core
work=$(mktemp -d)
imp=target/debug/signet-import
core=target/debug/signet-core
"$imp" inventory openapi tests/fixtures/import/github-issue.json --out "$work/inventory.json"
"$imp" review "$work/inventory.json" --source-id issues/get \
  --manifest connectors/github/github.issue.read.v1.json --out "$work/reviewed.json"
```

Open the reviewed manifest. Check the HTTP method and path, which repository and issue fields an owner can constrain, and which provider fields the wallet returns.

## Sign and install

Use throwaway identities for this exercise. Set a passphrase at each wallet prompt and use the publisher’s passphrase when signing.

```sh
publisher=$("$core" --dir "$work/publisher" init --address https://publisher.example)
"$imp" publish "$work/reviewed.json" --pack-id github --version 1 \
  --manifests connectors/github --publisher-wallet "$work/publisher" --out "$work/github"
"$core" --dir "$work/owner" init --address https://owner.example
mkdir "$work/history"
name=$("$core" --dir "$work/owner" history-name "$publisher")
cp "$work/publisher/did.jsonl" "$work/history/$name"
"$core" --dir "$work/owner" pack add "$work/github" \
  --publisher "$publisher" --history-dir "$work/history"
```

The receipt identifies the pack, version and digest. Installation creates **zero grants and zero agent listings**. The owner decides which provider account to connect and which agents can see and use the issue read. The example trusts a local copy of the publisher history because the example hostnames are placeholders. For a distributed pack, give owners the publisher DID through a channel they trust.

Next, [review a provider’s operations](review.md) or [prepare a release](releases.md).
