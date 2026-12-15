---
title: CLI commands
---
## `signet`

Global flags required on wallet-directory commands:
- `--dir PATH` — wallet or agent identity directory (`0700` on Unix).
- `--passphrase-file PATH` *(optional)* — read wallet passphrase from an owner-only (`0600`) file instead of prompting interactively (minimum 15 characters).

### Identity & server lifecycle

| Command | Flags & Purpose |
| --- | --- |
| `init` | `--address URL` (DID web address), optional `--service-url URL`, `--p256` (use ES256 instead of Ed25519), or `--agent-jwk-stdin` (import an existing Ed25519 private JWK from stdin; requires `--passphrase-file`). |
| `serve` | `--owner 127.0.0.1:8091` (loopback required), `--listen 127.0.0.1:8090`, `--allowed-host HOST,...` (comma-separated, default `localhost,127.0.0.1`), `--public-url URL`, `--visibility minimal\|full`, `--history-dir PATH`, `--approval-webhook URL`, `--otlp-endpoint URL`, `--log-format text\|json`, `--audit-checkpoints`. |
| `agent-card` | `--public-url URL`, `--visibility minimal\|full` — print the signed A2A 1.0 Agent Card JSON. |
| `history-name <DID>` | Print the `<sha256(did)>.jsonl` filename used in `--history-dir` mirrors. |

### Stopped-wallet installation & credentials

| Command | Flags & Purpose |
| --- | --- |
| `pack add <DIR>` | Install a reviewed pack (`pack.json` + manifests). Supply `--publisher <DID>` (plus optional `--history-dir PATH`) or `--allow-unsigned` for trusted local packs. |
| `manifest add <FILE>` | Install a single reviewed manifest JSON file. |
| `account add <HANDLE>` | Read one JSON credential (`http_auth`, `stripe`, `github`, or `s3`) from stdin and seal it into `wallet.age`. |

### Backup, handoff & portability

| Command | Flags & Purpose |
| --- | --- |
| `export <OUTPUT>` | Create an `age`-encrypted offline backup (`--handoff` fences the source directory with a `handed-off` marker so only the destination may retain active grants). |
| `restore <INPUT>` | Restore into a **new** directory after [checking configured AuthZEN connectivity](../wallet-owners/policies.md#storage-and-transfer). Use `--resume-handoff` with a planned `--handoff` bundle to preserve active grants and `operation_listings`. |
| `migrate-service` | `--service-url URL` (`--rotate-key` optional) — Case 5A service host move keeping the same `wallet_did` and `wallet_scid`. |
| `migrate-domain` | `--new-address URL --service-url URL` (`--rotate-key` optional) — Case 5B portable domain rename preserving `wallet_scid` and grants. |

### Standalone caller & verification utilities

| Command | Flags & Purpose |
| --- | --- |
| `sign-request` | `--wallet <WALLET_DID>` (`--ags-typ` or `--rfc9421` optional, mutually exclusive) — read exact HTTP POST body from stdin; default prints a `request-proof+jwt`, `--rfc9421` prints the RFC 9421 + RFC 9530 header set as `{ "content-digest", "a2a-target-did", "signature-input", "signature" }`. |
| `sign-connect` | `--wallet <DID> --app-origin URL --account-label STR --challenge STR --callback-url URL` — emit `{ "proof_jws", "payload_json" }`. |
| `verify-wallet` | `--wallet <DID>` — verify `{ "history", "card", "connect_proof"? }` JSON on stdin. |
| `inspect-discovery-peer` | `--wallet <DID> --endpoint <HTTPS_URL>` — fetch and verify public DID history + signed card for an HTTPS peer. |
| `verify-discovery` | `--wallet <DID> --caller <DID> --request-sha256 <HEX>` — verify `{ "history", "card" }` JSON on stdin and output eligible operations. |

---

## `signet-import` (`--features import`)

Standalone authoring CLI for building inventories, reviewing manifests, and publishing packs.

| Command | Flags & Purpose |
| --- | --- |
| `inventory <mcp\|openapi> <SOURCE>` | Capture an OpenAPI 3.0–3.2 file/URL or authenticated paginated MCP `tools/list` (`--auth-context LABEL` required for MCP, optional `--bearer-env VAR`, `--out FILE`). |
| `review <INVENTORY>` | `--source-id ID (--manifest FILE \| --exclude) --out FILE` — validate route/method/origin/tool match and bind a reviewed manifest (or explicit exclusion) to the inventory. |
| `diff <PREV> <CURR>` | `--out FILE` — compare two complete inventories with matching source and `--auth-context`, listing `added`, `changed`, and `removed` operations while preserving unaffected reviews. |
| `publish <INVENTORY>` | `--pack-id ID --version N --manifests DIR --out DIR` (optional `--publisher-wallet DIR --passphrase-file PATH`) — write `pack.json` and member manifests (signed if `--publisher-wallet` is given). |
| `openapi` / `mcp` | Legacy single-operation draft helpers (`--op-id` or `--tool`, `--out FILE`). |

## Environment variables (telemetry)

| Variable | Effect |
| --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Base OTLP/HTTP JSON URL (`--otlp-endpoint` overrides). Overridable per signal via `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `_LOGS_ENDPOINT`, `_METRICS_ENDPOINT`. |
| `OTEL_EXPORTER_OTLP_HEADERS` / `OTEL_RESOURCE_ATTRIBUTES` | Comma-separated `key=value` pairs for OTLP export. |
| `OTEL_SERVICE_NAME` | Overrides default service name (`signet-wallet`). |
| `SIGNET_LOG` | `text` (default) or `json` (`--log-format` overrides). |
| `SIGNET_AUDIT_CHECKPOINTS` | `1` or `true` to enable DID-signed batch checkpoints (`--audit-checkpoints`). |

## Standing grants

`owner grants create` starts at one call and one hour with routine approval. Choose `--budget` or explicitly choose `--no-budget-limit` for metered operations. Use `--no-call-limit` and `--no-expiry` separately. Only select `--unattended` after reviewing recurring access. For noninteractive confirmation, save the exact `change.grant` from `--prepare` and use `--from` with `--review-digest` and a separate `--acknowledge` for each accepted dimension. Use `signet-approve watch` to review incoming requests interactively.
