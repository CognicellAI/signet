---
title: Optional source walkthroughs
---
These exercises run in a disposable development environment. Use them to reproduce a grant decision, test the Python SDK or try the pack tooling. They require access to a Signet source checkout. The commands use a POSIX-compatible shell and run from the checkout root.

## Approve and revoke a test grant

Run these commands from a Signet checkout. You need Rust with Cargo and Python 3.11 or later. The example starts its own wallet and provider on loopback and removes the disposable wallet when it exits. It needs no provider account or model key.

```sh
cargo build --locked --bin signet --example sdk_fixture
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
python sdk/python/examples/owner_grant.py
```

1. Confirm pairing when prompted. The example verifies the agent and lists the resource-status operation for it. Pairing itself creates zero grants.
2. Read the proposed scope on the terminal. The agent may read **resource 7**, up to **two times** within **five minutes**. Press Enter to approve the pending request. The wallet completes that first read. Check the displayed result for `status: available` and `reads: 1`.
3. Press Enter to revoke the grant. The example sends a fresh signed request for resource 7 under the same grant. Expect HTTP 403. It also checks that the grant is revoked and only one call was used.

This exercise puts the owner prompts and the simulated caller in one terminal. In your own setup, keep the owner control token on the wallet machine. The external app authenticates with its agent signer.

## Try the Python client

From a Signet checkout with Rust and Python 3.11 or later:

```sh
cargo build --locked --bin signet --example sdk_fixture
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
python sdk/python/examples/quickstart.py
```

Confirm pairing, then approve two reads of resource 7 within five minutes. The script prints the discovered operation and its input schema. The first result contains `status: available` and `reads: 1`. The second has `reads: 2` and arrives without another approval. The reads have distinct task IDs and share one grant.

## Build a pack from a sample specification

From a Signet checkout with Rust and Cargo:

```sh
cargo build --locked --features import --bin signet-import --bin signet
work=$(mktemp -d)
imp=target/debug/signet-import
core=target/debug/signet
"$imp" inventory openapi tests/fixtures/import/github-issue.json --out "$work/inventory.json"
"$imp" review "$work/inventory.json" --source-id issues/get \
  --manifest tests/fixtures/tests/fixtures/packs/github/github.issue.read.v1.json --out "$work/reviewed.json"
```

Open the reviewed manifest. Check the HTTP method and path, which repository and issue fields an owner can constrain, and which provider fields the wallet returns.

Use throwaway identities for this exercise. Set a passphrase at each wallet prompt and use the publisher’s passphrase when signing.

```sh
publisher=$("$core" --dir "$work/publisher" wallet create --address https://publisher.example)
"$imp" publish "$work/reviewed.json" --pack-id github --version 1 \
  --manifests tests/fixtures/packs/github --publisher-wallet "$work/publisher" --out "$work/github"
"$core" --dir "$work/owner" wallet create --address https://owner.example
mkdir "$work/history"
name=$("$core" --dir "$work/owner" history-name "$publisher")
cp "$work/publisher/did.jsonl" "$work/history/$name"
"$core" --dir "$work/owner" pack add "$work/github" \
  --publisher "$publisher" --history-dir "$work/history"
```

The receipt identifies the pack, version and digest. Installation creates **zero grants and zero agent listings**. The owner decides which provider account to connect and which agents can see and use the issue read. The example trusts a local copy of the publisher history because the example hostnames are placeholders. For a distributed pack, give owners the publisher DID through a channel they trust.

## Start a wallet on loopback

This example is for someone operating the wallet process. Loopback addresses refer to the host running that process.

From the repository root, use an unused directory and choose a passphrase at the prompt. This example uses a placeholder identity address and a loopback service for local inspection.

```sh
cargo build --locked --bin signet
wallet="$HOME/signet-manual-wallet"
target/debug/signet --dir "$wallet" wallet create \
  --address https://wallet.example.org \
  --service-url http://127.0.0.1:8090/a2a
target/debug/signet --dir "$wallet" wallet start --owner 127.0.0.1:8091 \
  --public-url http://127.0.0.1:8090
```

The default agent listener uses port 8090. The owner API binds to loopback on port 8091. For a remote agent, choose an HTTPS identity address you control, publish its DID history, and configure the reachable A2A service URL and allowed host. Expose only the agent listener. A hosted runtime must be able to verify that the DID identifies this wallet at that destination.

In a second terminal on the wallet machine:

```sh
wallet="$HOME/signet-manual-wallet"
owner_api=http://127.0.0.1:8091/api/v1
owner_token=$(cat "$wallet/owner.token")
curl --fail --silent -H "Authorization: Bearer $owner_token" "$owner_api/wallet"
```

Check the `wallet_did` and public base URL. Read the current token from the directory after restarting. Treat it as an administrative credential.
