---
title: Wallet hosting, backup and recovery
---

For your first deployment, [check the local wallet](../operate.md#check-a-local-wallet) before exposing a public route. If you’re restoring data, [choose a recovery path](../operate.md#choose-a-recovery-path) first.

A wallet owner decides who may use a credential. A wallet operator runs the service, protects its storage, and handles recovery. One person can do both jobs, or an organization can separate them.

![Signet wallet containers and local stores: Signet core separates SQLite policy state from the age-encrypted vault and owner-only manifest files.](../../architecture/c4-containers.png)

Keep the [Owner Companion](owner-companion.md) and terminal controls on the wallet host. Before you set up a public address, check which files and interfaces should stay private.

## Storage layout and encryption

Every Signet wallet directory (`--dir DIRECTORY`) requires owner-only permissions (`0700` on Unix) and stores these artifacts:

| File / Directory | Purpose | Protection |
| --- | --- | --- |
| `wallet.age` | Wallet `did:webvh` private keys and connected provider credentials (API keys, OAuth2 client secrets & refresh tokens, S3 keys). | Encrypted with `age` (`scrypt` passphrase, minimum 15 characters), `0600`, zeroized in memory on drop. |
| `policy.sqlite` | Installed pack receipts, manifest digest pins, Cedar `policies`, `agents`, `operation_listings`, `grants`, `tasks`, and replay `nonces`. | Owner-only `0600` file; encrypted inside `age` on `export`. |
| `manifests/` | Content-addressed `<manifest_sha256>.json` manifest files verified against SQLite on evaluation and dispatch. | `0700` directory, `0600` files. |
| `did.jsonl` | Append-only `did:webvh` verifiable identity history (with `portable: true` and `nextKeyHashes` pre-rotation). | Public log served at `/.well-known/did.jsonl`. |
| `owner.sock` | Local owner listener on Unix. | `0600` inside the private wallet directory. |
| `owner.token` | Ephemeral bearer secret regenerated on each `wallet start` startup for the local Owner Control API. | `0600`; never expose outside the host. |

## Exposing the public A2A surface safely

A caller needs to reach the wallet to request an action. It should never reach the controls you use to approve it. `signet wallet start` separates those two interfaces.
- **Public Agent Surface (`--listen`, default `127.0.0.1:8090`):** Serves `/.well-known/did.json`, `/.well-known/did.jsonl`, signed `/.well-known/agent-card.json`, and `POST /a2a`.
- **Owner Control API (`owner.sock` on Unix):** Explicit --owner enables loopback TCP (`Host`-validated, CSRF-protected) administrative API. **Never expose port 8091 to the public internet.**

For a reverse proxy or tunnel, set `wallet` to your existing wallet directory and replace both occurrences of `alice-wallet.example` with your public host. Stop any running instance of this wallet before starting it with the new settings.

```sh
signet --dir "$wallet" wallet start \
  --listen 127.0.0.1:8090 \
  --public-url https://alice-wallet.example \
  --allowed-host alice-wallet.example,127.0.0.1:8090 \
  --visibility minimal
```

- Set `--public-url` to the exact external HTTPS origin so `/.well-known/agent-card.json` advertises `https://alice-wallet.example/a2a`.
- Set `--allowed-host` to match the `Host` header your reverse proxy forwards (requests with unrecognized `Host` headers are rejected with `403`).
- Keep `--visibility minimal` (the default) so unauthenticated scanners only see `signet.grant.request.v1`; paired agents discover permitted operations via authenticated `GetExtendedAgentCard`.
- If running in an isolated or air-gapped network where the wallet cannot fetch external `did:webvh` histories over public HTTPS, pass `--history-dir DIR` containing validated `.jsonl` files named by `signet history-name <did>`.

## Observability and telemetry

For a recent decision, check `GET /api/v1/events/recent`. The wallet keeps the last 500 events in memory. If you’ll need them after a restart or after they leave that window, configure an external collector. SQLite holds no long-term audit log. Signet can export OpenTelemetry traces, logs and metrics.

- **OpenMetrics:** Scrapable at `GET /api/v1/metrics` on the local owner API.
- **OTLP/HTTP JSON:** Pass `--otlp-endpoint https://collector.example` (or set `OTEL_EXPORTER_OTLP_ENDPOINT`), `--log-format json`, and optional `--audit-checkpoints` to sign periodic batch digests with the wallet's `did:webvh` key.
- **Webhooks:** Pass `--approval-webhook https://...` to receive `auth_required` and `task_updated` notifications for external approval bots.
- **Routine telemetry:** Credentials, signed JWS proofs, issued S3 presigned URLs, and raw provider payloads are excluded from routine wallet telemetry. Check any extra proxy or collector logging separately.

## Backup, handoff and identity migration

Stop the wallet before exporting or migrating. Restore to a **new directory that does not yet exist**. For either restore mode, a configured AuthZEN service must pass the [connectivity check](policies.md#storage-and-transfer).

| Situation | Commands after `signet --dir DIRECTORY` | What to expect |
| --- | --- | --- |
| Disaster recovery | Source: `export backup.signet`. Destination: `restore backup.signet`. | Restores vault, packs, manifests, and Cedar policies; revokes restored grants and clears `operation_listings`. |
| Planned host cutover | Source: `export move.signet --handoff`. Destination: `restore move.signet --resume-handoff`. | Fences the source directory (`handed-off` marker), preserves active grants/counters/listings, and checks the configured AuthZEN endpoint. |
| New A2A URL (same DID) | `migrate-service --service-url https://new-box.example/a2a` (add `--rotate-key` to rotate auth key) | Updates `did.jsonl` keeping the same `wallet_did` and `wallet_scid`. Publish the updated `did.jsonl`. |
| New DID domain | `migrate-domain --new-address https://new-home.example --service-url https://new-home.example/a2a` (optional `--rotate-key`) | Updates `wallet_did` while preserving immutable `wallet_scid` and existing grants. Old-DID `aud` proofs are rejected; rotate upstream provider secrets if exiting an untrusted host. |

For a disposable setup on loopback, see the [loopback wallet example](../source-walkthroughs.md#start-a-wallet-on-loopback).

For a cross-machine acceptance checklist and tunnel setup, follow the [public HTTPS field guide](../field-guides/expose-wallet.md).
