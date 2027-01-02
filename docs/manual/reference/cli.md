---
title: CLI commands
---
## `signet`

Global options apply to the wallet or caller identity you select. Check the directory before running a command that changes access.

- `--dir PATH` — wallet or agent identity directory (`0700` on Unix).
- `--passphrase-file PATH` *(optional)* — read wallet passphrase from an owner-only (`0600`) file instead of prompting interactively (minimum 15 characters).

### Identity & server lifecycle

| Command | Flags & Purpose |
| --- | --- |
| `wallet generate-owner-key` | Write the private signer to `--private-out FILE` and the enrollment document to `--public-out FILE`. Keep the signer outside the wallet directory. |
| `wallet reset-owner` | Offline recovery with `--owner-key FILE` and the original passphrase. Inspect the consequences before adding `--yes`. Invalidates grants, approvers, bridge tokens, listings and pending reviews. |
| `wallet sign-consent` | Review the challenge before signing with `--challenge FILE --key FILE`. |
| `wallet create` | Supply `--owner-key FILE` with the public enrollment document. Only disposable wallets should use `--unprotected`. Standalone agent key import is exempt. `--development` separately enables unsigned Registry examples.  `--address URL` (DID web address), optional `--service-url URL`, `--p256` (use ES256 instead of Ed25519), or `--agent-jwk-stdin` (import an existing Ed25519 private JWK from stdin; requires `--passphrase-file`). |
| `wallet start` | `--owner 127.0.0.1:8091` (explicit loopback opt-in, default owner.sock on Unix), `--listen 127.0.0.1:8090`, `--allowed-host HOST,...` (comma-separated, default `localhost,127.0.0.1`), `--public-url URL`, `--visibility minimal\|full`, `--history-dir PATH`, `--approval-webhook URL`, `--otlp-endpoint URL`, `--log-format text\|json`, `--audit-checkpoints`. |
| `agent-card` | `--public-url URL`, `--visibility minimal\|full` — print the signed A2A 1.0 Agent Card JSON. |
| `history-name <DID>` | Print the `<sha256(did)>.jsonl` filename used in `--history-dir` mirrors. |

### Stopped-wallet installation & credentials

For a protected wallet, supply `--owner-sign-key FILE` with offline pack installation. Single-manifest installation and offline credential import below are for disposable unprotected wallets. On a protected wallet, install a reviewed pack and use signed `account connect` while running.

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

Follow [your first sandbox delegation](../sandbox.md) to set up a test account, simulate the rules and check the resulting refunds.

### Command map

| Group | Running wallet commands |
| --- | --- |
| wallet | status |
| pack | list, describe OPERATION, install DIRECTORY (use search and add-development for Registry examples) |
| account | connect, list, describe, oauth, review-network, trust-network, revoke-network, rm |
| agent | list, describe, pair, listing list, listing set, disconnect |
| grant | create, clone, template, renew, authority, list, describe, revisions, simulate, rebind, revoke |
| policy | schema, list, describe, create, validate, export, share, compare, prepare, confirm, simulate, delete |
| approval | watch, list, describe, approve, deny |
| bridge | create (`--label`, `--out FILE` or piped `--token-stdout`, optional `--prepare` or `--proof FILE`), list, describe TOKEN_ID, revoke TOKEN_ID |
| activity | list, describe SEQUENCE |

Protected wallets require a fresh proof for changes that grant or redirect authority. For local Ed25519 signing use `signet --owner-sign-key /private/owner.jwk COMMAND` on a trusted owner machine. The CLI signs supported changes when you submit them. Review the inputs first. Keep the private key out of profiles and agent environments.

`bridge create` writes the secret once to a new private file or a non-terminal pipe. Listing and inspection return metadata only. If you lose the secret, revoke the token and issue another. Replaying the receipt won’t recover the secret. A bridge token does not grant caller access to provider accounts.

Use `signet configure list-profiles`, `get` or `set` without a running wallet. Profiles record the directory, optional expected DID, fixed public registry origin and preferred terminal display. For example, use `signet configure set /absolute/wallet/path --expected-did DID --display json --profile sandbox`. Keep keys out of profiles.

Explicit profile selection takes precedence over SIGNET_PROFILE. A configured default profile applies when no directory or profile is supplied. Keep caller profiles and owner directories separate.

Use `--output json` in automation. `--output table` is for terminals. `--no-cli-auto-prompt` disables interactive review. Never place a provider token in command history.

### Operator workflows

Use [the CLI guide](../operators/cli.md) to persist a trusted history mirror with `configure history PATH`. Reset with `configure clear-history`. Replacing the profile using `configure set` clears its mirror. Check the saved profile before restart.

Use `grant authority ID` to inspect remaining limits and policy references. For a two-hour permission, choose when the clock starts.

- `grant clone ID --ttl 2h --out draft.json` fixes the cutoff when you create the draft.
- `grant template ID --ttl 2h --out template.json` sets it when you plan the change.
- `grant renew ID --ttl 2h` asks you to confirm a separate grant after the original expires or runs out.

For [one JSON change](../operators/configuration.md), run `validate FILE`, `plan FILE --cases CASES --out PLAN`, then `apply PLAN`. Planning accepts an optional scenario suite. Saved plans require interactive review. Do not commit private plans or real account identifiers.

### Review files and automation

Generate a starting document with `signet grant create --generate-cli-skeleton json-input`. Keep `schema_version` at 1 and replace every placeholder. An unversioned wallet-issued grant can also be supplied directly. JSON documents use integer manifest units and absolute Unix expiry. Interactive money inputs use the displayed currency. Treat the prepared digest as an identifier of a specific change. It does not confer authority.

```sh
signet grant create --cli-input-json file://grant.json --prepare
signet grant simulate suite.json
signet --owner-sign-key owner-private.jwk grant create --cli-input-json file://grant.json --review-digest REVIEWED_DIGEST
```

Use the same unchanged document. For flag-based preparation, save only the exact returned change.grant before confirmation. Acknowledge each uncapped dimension individually with --acknowledge.

Use `signet policy prepare change.json` and `signet policy confirm change.json --review-digest DIGEST` for a complete change. Supply --proof FILE when independent authorization is enrolled. For stale state, prepare and review again.

A policy file can be authored directly with `signet --owner-sign-key owner-private.jwk policy create --file FILE --id ID --revision REVISION`. Only select --wallet-wide after checking the impact on existing grants.

### Share and compare one restriction

Use a running protected wallet. Run these commands in a private terminal. Keep the account handle, signing key and synthetic arguments on the owner machine.

1. Run `signet policy list` to check the ID, exact revision and wallet-wide status. Use `signet policy share RULE REVISION baseline.json` to preview and save the source, its SHA-256 digest, wallet DID, policy ID, scope and capture time. Anyone with this file can read the entire restriction.
2. Edit a copy in a compatible policy editor. Use a new revision and update any revision references in step-up guards. Keep the baseline unchanged. A wallet-wide publication replaces the prior wallet-wide revision and applies to future grants. Explicit pins remain in force. An attachment-only publication leaves the current wallet-wide policy active.
3. Run `signet policy compare policy-draft.json`. Enter one grant ID, a shareable example label and a JSON object of synthetic arguments at each prompt. Finish with an empty grant ID. Alternatively pass `--cases examples.json` with an array of objects containing `name`, `grant_id` and `args`. Use distinct short labels. No new grant is created.
4. Start with zero pin moves. To compare a specific migration, repeat the command with `--move-pin GRANT_ID@VERSION` for each exact grant revision. Only the named baseline pin moves. Review the new and retained pins, skipped external checks and paired verdicts. A simulated allow cannot guarantee a future result.
5. Optionally add `--report comparison.json`. Inspect all fields before saving. Labels, grant IDs and applicable revision names can disclose information. Raw arguments, credentials, targets, proofs and detailed diagnostics stay local. An imported summary cannot establish consent or adoption.
6. To adopt, rerun the same comparison with `--adopt` and the same cases and pin selections. For a local key use `signet --owner-sign-key owner-private.jwk policy compare policy-draft.json --cases examples.json --adopt`. Inspect the exact local review and answer the confirmation prompt. Cancel if it differs from the intended change. If the response is interrupted, inspect `signet policy list` and `signet grant list` before retrying.

These file operations require no network governance service. For a local-only draft use a JSON editor to copy the shared baseline, remove `captured_at`, set `format` to `signet.policy.draft.v1`, replace `source` and add a `candidate` object with `policy_revision`, `enabled` and `source_digest` (lowercase SHA-256 of the exact UTF-8 source). Preserve `wallet_did`, `policy_id` and `baseline`. The owner client rejects extra fields and rechecks live state. There are no new bridge permissions or wallet migrations.


### Upgrade from earlier builds

Stop the old service and back up the wallet. Reuse its directory only with a compatible schema. For incompatible storage follow the [recovery guide](../operate.md#choose-a-recovery-path).

Replace init and serve with wallet create and wallet start. Never initialize over existing data. Replace the former owner command prefix, signet-owner and signet-approve executables with the command map above. Migrate automation and update the web companion at the same time.

Explicitly opt into TCP on both sides only where needed. For clients using the old loopback API, start with `--owner 127.0.0.1:8091` and supply `--owner-url http://127.0.0.1:8091/api/v1` to the Rust CLI. The web companion accepts the origin without the path. Profile selection and socket permissions cannot protect against a process running with your own OS identity.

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

### Bounded proposals and reductions

Run `signet grant create` for independent local setup. With a proposal file, run `signet grant plan intent.json` in a terminal. Check the wallet, caller, operation and existing grants before proceeding. Select the account, resource, budget, approvals and exact policy pins privately. Each confirmation issues a new grant. After an interrupted response, use `signet grant list` and inspect IDs before retrying. No file supplies owner consent.

The closed JSON object has `format` equal to `signet.grant.intent.v1`, `wallet_did`, `agent_did`, `operation`, integer `calls` (1–100000), integer `seconds` (1–31536000) and boolean `recurring` (true exactly for multiple calls). Recurrence allows repeated calls within the same limits. It never renews the grant.

Use `signet grant narrow ID --revision 1 --calls 2 --ttl 30m` to lower total ceilings. Supply at least one of calls, TTL or `--budget` in integer units. Only include dimensions being reduced. The owner change is a single `narrow` object with `grant_id`, `grant_revision` and optional `limit_calls`, `budget_max`, `expires_at` (UTC epoch seconds). Omit unchanged limits. Null, widened bounds, reductions below consumption and combined edits fail. Inspect rules that depend on changed limits or revision, since a lower ceiling may change their verdict. Usage and pins carry forward. Check history with `signet grant revisions ID`.

After expiry or exhaustion, `signet grant renew ID --ttl 1h` requires a separate review and starts a fresh balance under a new ID. Check overlapping grants before signing.
