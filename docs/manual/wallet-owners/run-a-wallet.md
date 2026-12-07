---
title: Wallet hosting, backup and recovery
---
A wallet owner decides who may use a credential. A wallet operator runs the service, protects its storage and handles recovery. One person can do both jobs. An organization can assign them to different teams.

If someone operates the wallet for you, obtain its verified address and the way to access its owner controls from that operator. Before relying on it for recurring work, establish who can restore it and who will review grants after recovery.

## Operating a wallet

Keep the encrypted vault, policy state, installed manifests and DID history on persistent storage across service restarts. Configure a reachable agent endpoint and publish the wallet’s identity history so clients can verify it. Keep the administrative listener on loopback. Owner-facing applications need an authorized way to reach that listener within the deployment. External agents use the advertised A2A endpoint.

## Choose the right transfer

Stop the wallet before exporting. Keep the bundle and its passphrase private. Restore into a **new directory**.

| Situation | Commands after `signet-core --dir DIRECTORY` | What to expect |
| --- | --- | --- |
| Disaster recovery | On the source, `export backup.signet`. On the destination, `restore backup.signet`. | Restores wallet data and revokes restored grants. Review and reauthorize access. |
| Planned move | On the source, `export move.signet --handoff`. On the destination, `restore move.signet --resume-handoff`. | Fences the source and allows the destination to retain eligible grants and their counters. Plan downtime before starting. |
| New service host | `migrate-service --service-url URL` | Updates the service address while keeping the wallet DID. Publish the updated history. |
| New identity domain | `migrate-domain --new-address URL --service-url URL` | Changes the DID address while retaining its stable identifier (SCID). Clients must verify the updated history and use the current destination. |

Inspect installed packs and grants after recovery, then make a fresh bounded test call. Consult `signet-core export --help` and `restore --help` for your build before a real move.

For a disposable setup, see the [loopback wallet example](../source-walkthroughs.md#start-a-wallet-on-loopback).
