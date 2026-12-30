---
title: CLI commands
---
## `signet`

Global wallet options
- `--dir PATH` — wallet or agent identity directory (`0700` on Unix).
- `--passphrase-file PATH` *(optional)* — read wallet passphrase from an owner-only (`0600`) file instead of prompting interactively (minimum 15 characters).

### Identity & server lifecycle

| Command | Flags & Purpose |
| --- | --- |
| `wallet create` | `--address URL` (DID web address), optional `--service-url URL`, `--p256` (use ES256 instead of Ed25519), or `--agent-jwk-stdin` (import an existing Ed25519 private JWK from stdin; requires `--passphrase-file`). |
| `wallet start` | `--owner 127.0.0.1:8091` (explicit loopback opt-in, default owner.sock on Unix), `--listen 127.0.0.1:8090`, `--allowed-host HOST,...` (comma-separated, default `localhost,127.0.0.1`), `--public-url URL`, `--visibility minimal\|full`, `--history-dir PATH`, `--approval-webhook URL`, `--otlp-endpoint URL`, `--log-format text\|json`, `--audit-checkpoints`. |
| `agent-card` | `--public-url URL`, `--visibility minimal\|full` — print the signed A2A 1.0 Agent Card JSON. |
| `history-name <DID>` | Print the `<sha256(did)>.jsonl` filename used in `--history-dir` mirrors. |

### Stopped-wallet installation & credentials

| Command | Flags & Purpose |
| --- | --- |
| `pack add <DIR>` | Install a reviewed pack (`pack.json` + manifests). Supply `--publisher <DID>` (plus optional `--history-dir PATH`) or `--allow-unsigned` for trusted local packs. |
| `manifest add <FILE>` | Install a single reviewed manifest JSON file. |
| `account add <HANDLE>` | Read one JSON credential (`http_auth` or `sigv4`) from stdin and seal it into `wallet.age`. |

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

## Unified owner CLI

For a browser-led setup, use the [local companion walkthrough](../wallet-owners/owner-companion.md#create-or-start-a-wallet). Its launcher uses `--passphrase-stdin` for wallet creation, development import and startup. This option consumes a dedicated pipe through EOF with a 4096-byte limit. It conflicts with `--passphrase-file` and agent key import. Use the terminal prompt for manual entry.

Use the Rust `signet` binary for wallet administration. The web companion and CLI submit changes to the same wallet. The standalone caller keeps its signing key. No agent host, cloud service or Python interpreter is required by the CLI.

### First sandbox delegation

Use a new development profile for unsigned examples. If the wallet already exists, select it with `signet configure set /absolute/wallet/path --expected-did DID --profile sandbox` and skip creation. A new wallet starts with no provider operations. A conflicting digest for the same operation ID is rejected even while stopped. Use a separate development wallet for conflicting versions.

```sh
signet configure --profile sandbox
export SIGNET_PROFILE=sandbox
signet wallet create --development --address https://wallet.example.org
signet pack search stripe
```

Replace the example address with your DID address. Search reads public metadata without sending credentials. For a fresh wallet use version 3. Obtain the exact bundle digest independently from the reviewed Registry checkout in `development-lock.json` under `example/stripe@3`. The example is unsigned. Stop if search and the reviewed digest disagree. Existing version 2 installations can continue with local approvals. Do not install a conflicting version over a pinned operation.

```sh
signet pack add-development example/stripe --version 3 --live --confirm-sha256 REVIEWED_SHA256
signet wallet start --public-url http://127.0.0.1:8090
```

Start runs in the foreground. In a second terminal select the same profile. Use a sandbox credential and a fresh, unrefunded USD 100 sandbox charge. No network call is made when sealing a static token. Check the sandbox independently in Stripe before continuing.

```sh
export SIGNET_PROFILE=sandbox
signet wallet status
signet pack describe stripe.refund.create.v1 --plain
signet account connect stripe --name stripe-test
```

The caller creates a signed Connect request in its own environment using the wallet DID. The owner inspects and confirms that request. Review existing listings before replacing them. Pairing and listing alone grant no access.

```sh
signet agent pair --request connect.json
signet agent list
signet agent listing list CALLER_DID
signet agent listing set CALLER_DID stripe.refund.create.v1
signet grant create --cli-auto-prompt
```

Select the caller, account and refund operation. Pin one charge and currency `usd`. Leave optional invocation fields blank unless intended as restrictions. Enter 75.00 for the decimal charge cap, 3 calls, 30m, and a 75.00 total budget. Choose `rules` to allow automatic calls where permitted. Create attachment-only revisions `refund-review@1` above 25.00 and `refund-ceiling@1` above 50.00. Confirm each policy separately. Saved policies can be reused if you cancel issuance. Simulate `25 25.01 50 50.01`. Stop if the outcome differs from allow, step-up, step-up, deny. Verify the caller DID, account handle, target, expiry, policy revisions, limits, warnings and manifest before confirming.

```sh
signet grant list
signet approval watch
```

Have the paired caller use the issued grant explicitly. Omit JIT. Check each result before the next call. A 51.00 request should be denied. A 25.00 request should succeed. A 30.00 request should pause for the owner. Approve only the expected request and poll its original task. A 21.00 request now exceeds the remaining budget. A 20.00 request uses the final call. Check for exactly three provider refunds totaling 75.00. The charge preflight uses observed provider state. Concurrent external activity can change it. Reconcile uncertain writes before retrying.

```sh
signet activity list
signet grant describe GRANT_ID
signet grant revoke GRANT_ID
```

When `signet invoke` reports `policy_denied` (exit 5), give the request ID to the wallet owner. On the issuing wallet, run `signet activity list --request-id ID` and match the caller, operation and grant. The wallet keeps specific reasons such as `grant_revoked` and `grant_budget_exceeded` in owner activity. An empty result means no matching recent events are available. Reconcile unknown outcomes before retrying.

For an independent revocation check, revoke before exhaustion and expiry, then attempt an otherwise eligible request. Check wallet and provider records. A previously issued artifact may survive revocation until its own expiry.

### Command map

| Group | Running wallet commands |
| --- | --- |
| wallet | status |
| pack | list, describe OPERATION, install DIRECTORY |
| account | connect, list, describe, oauth, review-network, trust-network, revoke-network, rm |
| agent | list, describe, pair, listing list, listing set, disconnect |
| grant | create, clone, template, renew, authority, list, describe, revisions, simulate, rebind, revoke |
| policy | schema, list, describe, create, validate, export, prepare, confirm, simulate, delete |
| approval | watch, list, describe, approve, deny |
| bridge | create (`--label`, `--out FILE` or piped `--token-stdout`, optional `--prepare` or `--proof FILE`), list, describe TOKEN_ID, revoke TOKEN_ID |
| activity | list, describe SEQUENCE |

Use `signet configure list-profiles`, `get` or `set` without a running wallet. Profiles record the directory, optional expected DID, fixed public registry origin and preferred terminal display. For example, use `signet configure set /absolute/wallet/path --expected-did DID --display json --profile sandbox`. Keep keys out of profiles. Explicit profile selection takes precedence over SIGNET_PROFILE. A configured default profile applies when no directory or profile is supplied. Keep caller profiles and owner directories separate. Use `--output json` in automation. `--output table` is for terminals. `--no-cli-auto-prompt` disables interactive review. Never place a provider token in command history.

### Operator workflows

Use [the CLI guide](../operators/cli.md) to persist a trusted history mirror with `configure history PATH`. Reset with `configure clear-history`. Replacing the profile using `configure set` clears its mirror. Check the saved profile before restart.

Use `grant authority ID` to inspect remaining limits and policy references. `grant clone ID --ttl 2h --out draft.json` fixes a cutoff now. `grant template ID --ttl 2h --out template.json` defers it until planning. `grant renew ID --ttl 2h` asks for confirmation before issuing separate authority for an expired or exhausted grant.

For [one JSON change](../operators/configuration.md), run `validate FILE`, `plan FILE --cases CASES --out PLAN`, then `apply PLAN`. Planning accepts an optional scenario suite. Saved plans require interactive review. Do not commit private plans or real account identifiers.

### Review files and automation

Generate a starting document with `signet grant create --generate-cli-skeleton json-input`. Keep `schema_version` at 1 and replace every placeholder. An unversioned wallet-issued grant can also be supplied directly. JSON documents use integer manifest units and absolute Unix expiry. Interactive money inputs use the displayed currency. Treat the prepared digest as an identifier of a specific change. It does not confer authority.

```sh
signet grant create --cli-input-json file://grant.json --prepare
signet grant simulate suite.json
signet grant create --cli-input-json file://grant.json --review-digest REVIEWED_DIGEST
```

Use the same unchanged document. For flag-based preparation, save only the exact returned change.grant before confirmation. Acknowledge each uncapped dimension individually with --acknowledge. Use `signet policy prepare change.json` and `signet policy confirm change.json --review-digest DIGEST` for a complete change. Supply --proof FILE when independent authorization is enrolled. For stale state, prepare and review again. A policy file can be authored directly with `signet policy create --file FILE --id ID --revision REVISION`. Only select --wallet-wide after checking the impact on existing grants.

### Upgrade from earlier builds

Back up the wallet and stop the old service. Keep the same wallet directory. Replace init and serve with wallet create and wallet start. Never initialize over existing data. Replace the former owner command prefix, signet-owner and signet-approve executables with the command map above. Migrate automation and update the web companion at the same time. Explicitly opt into TCP on both sides only where needed. For clients using the old loopback API, start with `--owner 127.0.0.1:8091` and supply `--owner-url http://127.0.0.1:8091/api/v1` to the Rust CLI. The web companion accepts the origin without the path. Profile selection and socket permissions cannot protect against a process running with your own OS identity.

### Shell completion and exit status

Run `signet completion zsh > _signet` and put the generated file on your shell’s completion path. Bash, Elvish, Fish and PowerShell are also supported. Completion only reads the command definitions.

Piped owner result objects include `schema_version` (currently 1). Keep signed documents, input skeletons and export files in their native format. Read diagnostics from stderr. A successful simulation can return a denial decision with exit status 0.

| Exit | Meaning | Next action |
|---|---|---|
| 2 | Invalid arguments or other unclassified failure | Check command help and the diagnostic |
| 3 | Wallet unavailable | Check the profile, local socket and wallet process |
| 4 | Stale review or conflicting state | Refresh state and prepare a new review |
| 5 | Access denied | Check the identity and authority required |
| 6 | Unknown outcome | Reconcile receipts and task state before any retry |
| 7 | Registry connection failure | Check connectivity to registry.signetlock.dev |
