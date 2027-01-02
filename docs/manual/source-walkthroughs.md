---
title: Optional source walkthroughs
---
Pick the exercise that matches what you want to test. You can follow a grant decision, try the Python SDK, build a pack or start a local wallet independently.

Use a disposable development environment. Run the commands from the root of a Signet source checkout in a POSIX-compatible shell.

## Get the example files

A checkout is a local copy of the Signet repository. If you already have one, open its top directory, where you’ll find `Cargo.toml`, `sdk` and `tests`. Otherwise, with Git installed, run this once.

```sh
git clone https://github.com/CognicellAI/signet.git
cd signet
```

Start each exercise here. If you open another terminal, return to this directory first. Use a shell without an existing `SIGNET_PROFILE` or `SIGNET_DIR` so a practice command can’t select your usual wallet.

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

Once you’ve seen a denial after revocation, [compare it with a grant that still has one use](wallet-owners/first-grant.md#withdraw-access).

## Try the Python client

From a Signet checkout with Rust and Python 3.11 or later:

```sh
cargo build --locked --bin signet --example sdk_fixture
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
python sdk/python/examples/quickstart.py
```

Confirm pairing, then approve two reads of resource 7 within five minutes. The script prints the operation it discovered and the input schema. Look for `status: available` and `reads: 1` in the first result.

Why does the second result say `reads: 2` without asking again? You authorized two reads. Compare the task IDs to see that the caller used the same grant for two distinct actions.

To use this pattern in your own application, [connect your caller](app-developers/first-call.md). The next exercise is for maintainers adding an operation.

## Build a pack from a sample specification

From a Signet checkout with Rust and Cargo:

```sh
cargo build --locked --features import --bin signet-import --bin signet
work=$(mktemp -d)
imp=target/debug/signet-import
core=target/debug/signet
"$imp" inventory openapi tests/fixtures/import/github-issue.json --out "$work/inventory.json"
"$imp" review "$work/inventory.json" --source-id issues/get \
  --manifest tests/fixtures/packs/github/github.issue.read.v1.json --out "$work/reviewed.json"
```

Open the reviewed manifest. Check the HTTP method and path, which repository and issue fields an owner can constrain, and which provider fields the wallet returns.

Use throwaway identities for this exercise. The examples explicitly use `--unprotected` for temporary keys and sample data only. Never connect real accounts to these wallets. Set a passphrase at each wallet prompt and use the publisher’s passphrase when signing.

```sh
publisher=$("$core" --dir "$work/publisher" wallet create --unprotected --address https://publisher.example)
"$imp" publish "$work/reviewed.json" --pack-id github --version 1 \
  --manifests tests/fixtures/packs/github --publisher-wallet "$work/publisher" --out "$work/github"
"$core" --dir "$work/owner" wallet create --unprotected --address https://owner.example
mkdir "$work/history"
name=$("$core" --dir "$work/owner" history-name "$publisher")
cp "$work/publisher/did.jsonl" "$work/history/$name"
"$core" --dir "$work/owner" pack add "$work/github" \
  --publisher "$publisher" --history-dir "$work/history"
```

The receipt identifies the pack, version and digest. Installation creates **zero grants and zero agent listings**. The owner decides which provider account to connect and which agents can see and use the issue read. The example trusts a local copy of the publisher history because the example hostnames are placeholders. For a distributed pack, give owners the publisher DID through a channel they trust.

You can stop here. After checking the receipt, remove the disposable directory printed by `echo "$work"` when you’re sure it contains only this exercise. To check how a pack handles provider replies, [run the fixture test](pack-maintainers/first-pack.md#test-what-leaves-the-wallet).

## Start a wallet on loopback

This example is for someone operating the wallet process. Loopback addresses refer to the host running that process.

This loopback example gives the session token full authority. Keep it disposable and never supply real credentials. From the repository root, use an unused directory and choose a passphrase at the prompt. This example uses a placeholder identity address and a loopback service for local inspection.

```sh
cargo build --locked --bin signet
wallet="$HOME/signet-manual-wallet"
target/debug/signet --dir "$wallet" wallet create --unprotected \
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

Check the `wallet_did` and public base URL. Read the current token from the directory after restarting. Treat it as an administrative credential. When you finish, run `unset owner_token` in this terminal and stop the wallet with Ctrl+C in the first one. Before removing the test directory, confirm it’s the one you created. For a service you’ll keep, [plan a protected installation](operate.md#bring-a-wallet-online).
