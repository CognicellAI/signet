---
title: Run, back up and move a wallet
---
A wallet directory holds an encrypted vault, SQLite state, connector manifests and DID history. Restarting the process with the same directory reopens the wallet. In a container, mount that directory on persistent storage.

## Start a development wallet

From the repository root, use an unused directory and choose a passphrase at the prompt. This example uses a placeholder identity address and a loopback service for local inspection.

```sh
cargo build --locked --bin signet-core
wallet="$HOME/signet-manual-wallet"
target/debug/signet-core --dir "$wallet" init \
  --address https://wallet.example.org \
  --service-url http://127.0.0.1:8090/a2a
target/debug/signet-core --dir "$wallet" serve \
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

## Choose the right transfer

Stop the wallet before exporting. Keep the bundle and its passphrase private. Restore into a **new directory**.

| Situation | Commands after `signet-core --dir DIRECTORY` | What to expect |
| --- | --- | --- |
| Disaster recovery | On the source, `export backup.signet`. On the destination, `restore backup.signet`. | Restores wallet data and revokes restored grants. Review and reauthorize access. |
| Planned move | On the source, `export move.signet --handoff`. On the destination, `restore move.signet --resume-handoff`. | Fences the source and allows the destination to retain eligible grants and their counters. Plan downtime before starting. |
| New service host | `migrate-service --service-url URL` | Updates the service address while keeping the wallet DID. Publish the updated history. |
| New identity domain | `migrate-domain --new-address URL --service-url URL` | Changes the DID address while retaining its stable identifier (SCID). Clients must verify the updated history and use the current destination. |

Inspect installed packs and grants after recovery, then make a fresh bounded test call. Consult `signet-core export --help` and `restore --help` for your build before a real move.
