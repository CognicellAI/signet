---
title: Connect an app to a wallet
---
Start with a user's request and the wallet they selected. The app can be a web backend, a CLI, or a scheduled job. It needs an agent `did:webvh` identity, a way to sign exact HTTP request bytes, and a per-user store binding `(user_id, wallet_did, endpoint)`.

## 1. Provision an agent identity

Every caller authenticates with a `did:webvh` identity (`EdDSA` Ed25519 or `ES256` P-256). For standalone Python apps, generate an Ed25519 keypair and initialize its `did:webvh` log once:

```sh
signet-core --dir ./agent-id --passphrase-file ./agent.pass init \
  --address https://agent.example.com --agent-jwk-stdin < agent-key.jwk.json
```

Publish `./agent-id/did.jsonl` at the DID's HTTPS URL (or copy it into the wallet's `--history-dir` mirror for local development).

## 2. Pair with the user's wallet (`ConnectAttempt`)

Install the Python SDK (`pip install ./sdk/python`) and pair the user's browser session with their wallet:

```python
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signet_client import (
    ConnectAttempt,
    DirectA2aTransport,
    LocalKeySigner,
    RustCliVerifier,
    SignetClient,
)

signer = LocalKeySigner(agent_did, ed25519_private_key)
verifier = RustCliVerifier("signet-core")

async with httpx.AsyncClient() as http:
    client = SignetClient(
        endpoint=wallet_a2a_url,      # e.g. "https://alice-wallet.example/a2a"
        wallet_did=wallet_did,
        agent_did=agent_did,
        verifier=verifier,
        transport=DirectA2aTransport(http, signer),
    )
    # 1. Resolve and verify the wallet's did.jsonl + signed Agent Card
    history = await client.verify_peer()  # or verify_local_peer(http) for numeric loopback

    # 2. Create a session-bound Connect payload signed by your agent
    connect = ConnectAttempt(
        wallet_did=wallet_did,
        app_origin="https://app.example",
        account_label="alice@acme.com",
        callback_url="https://app.example/connect/callback",
        agent_did=agent_did,
    )
    signed_connect = await connect.signed_request(signer)
```

Hand `signed_connect` to the owner's Wallet UI (`POST /api/v1/connect/inspect` → `POST /api/v1/connect/confirm`). When the owner returns `connect_proof` to your browser callback session, verify it before storing the binding:

```python
    verified = await connect.verify_callback(verifier, history, public_card, connect_proof)
    # Persist (user_id -> wallet_did, verified["endpoint"], history) outside the LLM.
```

## 3. Choose a signer and transport mode

`signet-client` separates **verification** (`RustCliVerifier`, using `signet-core` once per pairing/discovery) from **signing and transport**:

| Deployment shape | Signer / Transport | When to use |
| --- | --- | --- |
| Standalone Python app | `LocalKeySigner` + `DirectA2aTransport` | Single-tenant or trusted host process signing RFC 9421 + RFC 9530 headers in memory (under 1 ms, zero external signer; `profile="bearer"` opts back into `request-proof+jwt`). |
| Existing `signet-core` agent dir | `SignetCliSigner` + `DirectA2aTransport` | Reusing a passphrase-sealed `wallet.age` agent identity via CLI (`sign-request --rfc9421`). |
| Remote signing API (e.g. delegated signer, KMS) | `HttpProofSigner` + `DirectA2aTransport(profile="bearer")` | Keys stay in an external HTTPS signing service; `HttpProofSigner` receives `(agent_did, wallet_did, content_sha256)`. |
| Outbound signing gateway | Custom `A2aTransport` | Your runtime sends workload-authenticated JSON-RPC to an egress gateway that hashes the final serialized body and attaches RFC 9421 `Signature`/`Content-Digest` headers (or the bearer proof) on the wire. |

Keep `owner.token` and `:8091` strictly on the wallet owner's machine—external apps only ever talk to `:8090` (`/.well-known/*` and `/a2a`).

Continue with [discovery](discovery.md) and [task continuation](continuation.md), or run the [Python walkthrough](../source-walkthroughs.md#try-the-python-client).

To call a wallet on another machine, follow [the public HTTPS field guide](../field-guides/expose-wallet.md).
