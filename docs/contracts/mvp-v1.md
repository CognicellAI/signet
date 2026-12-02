# Signet MVP interoperability profile

This is the v1 profile implemented by the development wallet. Use the [public vectors](../../tests/fixtures/intents-v1.json), the [Rust conformance tests](../../tests/wallet.rs), the [captured AGS signature](../../tests/fixtures/ags-intent-v1.json), and the [independent signature verifier](../../scripts/verify-wire.py) to check another host. The [delegated-use proposal](../../delegated-use.md) describes the broader protocol.

## Pair a signer

1. Alice supplies the agent DID through the local owner UI. Signet creates a random 16-byte challenge, associated with that DID and wallet for five minutes.
2. The agent host signs a Compact JWS with the authentication key in its published DID document. The protected header carries `alg`, `kid` and `typ=ags-agent-authentication+jwt`. The claims are `iss` (agent DID), `aud` (wallet DID), `nonce` (wallet challenge), `purpose=agent-authentication`, and integer Unix seconds `iat` and `exp`. The maximum lifetime is 300 seconds.
3. The wallet verifies the DID history, signature and challenge and consumes the challenge atomically. Alice creates a grant naming this DID, a credential handle, an operation, an exact resource, expiry, call allowance, and approval mode. The grant ID is an opaque reference. Give the host the wallet DID, MCP endpoint and grant ID.

## Call an MCP tool

Perform standard Streamable HTTP initialization and tool discovery at `/mcp`. Send exactly one `Signet-Intent` HTTP header on each `tools/call`. Keep the native MCP arguments in the request body. The wallet compares the parsed signed arguments to those delivered by MCP. A connector that rewrites a resource or strips the header causes a denial.

| JWS field | Value or rule |
|---|---|
| Header | Exactly `alg`, `typ=signet-intent+jwt` and `kid`. Use an absolute authentication verification-method ID under the enrolled DID. |
| Signature | Sign the ASCII encoded header, a period, and the encoded payload. All three segments use unpadded base64url. Ed25519 uses `EdDSA`. P-256 uses `ES256` with the 64-byte JOSE signature `r || s`. |
| Claims | Exactly `ver=1`, `iss` (agent DID), `aud` (wallet DID), `sub` (grant ID), `op` (native tool name), `args` (typed JSON object), `iat`, `exp`, `jti`. |
| Time and replay | Unix seconds, 1–60 second lifetime, up to five seconds of future issuance skew, strictly unexpired at verification. `jti` encodes 16 random bytes. SQLite admits each issuer and nonce combination once across restarts. |
| Bounds and errors | At most 6,144 bytes for the compact token. Unknown fields, unsupported algorithms and argument mismatches fail closed. An MCP tool failure returns `isError`. Inspect receipts before retrying a provider operation with an uncertain outcome. |

The verifier checks the multicodec against the declared algorithm and the verification method against the DID document’s authentication relationship. It verifies the historical chain and requires newly fetched histories to extend the last accepted version. Pinned identity data is usable for five minutes. A failed key check can trigger an earlier refresh after ten seconds. The optional operator-supplied public-history directory supports offline verification.

## Provider boundaries

| Operation | Signed argument schema | Owner-approved egress or capability |
|---|---|---|
| `github.issue.comment.v1` | Exactly `owner`, `repo`, positive integer `issue`, and `body` of 1–3,000 bytes | A compiled rule permits HTTPS origin `https://api.github.com`, method POST, relative path `/repos/{owner}/{repo}/issues/{issue}/comments`, and JSON body with one field `body`. Repository components are validated. Redirects are disabled. The runtime injects the PAT and returns the numeric comment ID on HTTP 201. |
| `s3.object.get.v1` | Exactly `bucket` and `key` | The wallet presigns GET against the configured S3 endpoint for the exact bucket and key. The TTL is at most 60 seconds or the grant’s remaining lifetime, whichever expires first. The holder can reuse that URL within its TTL. Revocation prevents further issuance. |

## Encrypted transfer v1

Stop the wallet before exporting. The source process and exporter take the same instance lock. The outer format is passphrase-encrypted binary age. Its UTF-8 JSON plaintext carries `version: 1`, `kind: "backup" | "handoff"`, the full `wallet` DID, and standard-base64 fields `wallet_age` and `policy_sqlite`. The latter is a consistent SQLite snapshot including committed WAL frames. The v1 exporter caps the combined vault and database below 32 MiB. Owner-session tokens, passphrases and offline DID mirrors are provisioned separately.

A local software wallet carries its encrypted identity keys and configured PAT or S3 credentials. The restored wallet validates its identity and database, closes outstanding challenges, interrupts pending requests, treats interrupted dispatch as uncertain, and refreshes agent pins before use. A backup restore revokes imported active grants so the owner must issue fresh authority. A planned handoff preserves grants and counters only when the owner explicitly selects the latest handoff for resumption. The exporter durably writes the encrypted handoff to the source marker before publishing it to the requested path. The source refuses subsequent service and signer commands. If writing the requested output fails, the owner can recover the encrypted bundle from the source’s `handed-off` file.

Maintain control of the same public DID hostname and private keys for this move. Local fencing assumes the original host and its backups remain under the owner’s control. DNS migration with a new DID log entry, hardware-key rotation, independently fenced old copies and hosted OAuth re-consent are later acceptance gates.
