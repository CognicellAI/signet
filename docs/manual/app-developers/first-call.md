---
title: Connect an app to a wallet
---
A user asks your app to read an issue and chooses a wallet. When that user returns, how will your app know which wallet to contact? Save the verified association `(user_id, wallet_did, endpoint)` for that user.

Whether you’re writing a web backend, a CLI or a scheduled job, your caller also needs its own `did:webvh` identity and a way to sign the exact bytes of each HTTP request.

If you want to run a complete example first, [try the Python client](../source-walkthroughs.md#try-the-python-client). It supplies both sides of the connection. The snippets here show what to put in your own async application. You’ll need the Signet binary on your `PATH`, the Python SDK and a wallet owner who can confirm pairing.

## 1. Provision an agent identity

Every caller authenticates with a `did:webvh` identity (`EdDSA` Ed25519 or `ES256` P-256). For standalone Python apps, generate an Ed25519 keypair and initialize its `did:webvh` log once:

```sh
signet --dir ./agent-id --passphrase-file ./agent.pass wallet create \
  --address https://agent.example.com --agent-jwk-stdin < agent-key.jwk.json
```

The command expects an existing private Ed25519 key in JWK format and a private passphrase file. Keep both outside source control. Save the printed DID as `agent_did`. Use the same key for `ed25519_private_key` in your application. Generating another key at startup would break the identity binding.

Publish `./agent-id/did.jsonl` at the DID's HTTPS URL (or copy it into the wallet's `--history-dir` mirror for local development).

## 2. Pair with the user's wallet (`ConnectAttempt`)

Install the Python SDK (`pip install ./sdk/python`) from the checkout. Get `wallet_did` and the full HTTPS `wallet_a2a_url` ending in `/a2a` from the user’s wallet selection. Replace the sample origin, label and callback with your app’s values.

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
verifier = RustCliVerifier("signet")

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

    card_url = wallet_a2a_url.removesuffix("/a2a") + "/.well-known/agent-card.json"
    public_card = (await http.get(card_url)).raise_for_status().json()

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

Give the signed request to the [wallet owner for confirmation](../wallet-owners/setup.md#4-connect-an-agent). Only the owner’s tools call the local inspection and confirmation routes. Keep the original `connect` object, history and card with the initiating session. When the owner returns `connect_proof` to your browser callback session, verify it before storing the binding:

```python
verified = await connect.verify_callback(verifier, history, public_card, connect_proof)
# Persist (user_id -> wallet_did, verified["endpoint"], history) outside the LLM.
```

## 3. Choose a signer and transport mode

Your app has two jobs here. First, verify the wallet. For this, `signet-client` uses `RustCliVerifier`, which runs `signet` once per pairing or discovery. Then choose how the caller will sign and send its requests. That choice depends on where you keep the caller’s key.

| Deployment shape | Signer / Transport | When to use |
| --- | --- | --- |
| Standalone Python app | `LocalKeySigner` + `DirectA2aTransport` | Single-tenant or trusted host process signing RFC 9421 + RFC 9530 headers in memory (under 1 ms, zero external signer; `profile="bearer"` opts back into `request-proof+jwt`). |
| Existing `signet` agent dir | `SignetCliSigner` + `DirectA2aTransport` | Reusing a passphrase-sealed `wallet.age` agent identity via CLI (`sign-request --rfc9421`). |
| Remote signing API (e.g. delegated signer, KMS) | `HttpProofSigner` + `DirectA2aTransport(profile="bearer")` | Keys stay in an external HTTPS signing service; `HttpProofSigner` receives `(agent_did, wallet_did, content_sha256)`. |
| Outbound signing gateway | Custom `A2aTransport` | Your runtime sends workload-authenticated JSON-RPC to an egress gateway that hashes the final serialized body and attaches RFC 9421 `Signature`/`Content-Digest` headers (or the bearer proof) on the wire. |

Keep `owner.token` and `:8091` strictly on the wallet owner's machine—external apps only ever talk to `:8090` (`/.well-known/*` and `/a2a`).

You now have a verified connection. To read that issue, your app still needs to find the operation and submit a signed request.

Continue with [discovery](discovery.md) and [task continuation](continuation.md), or run the [Python walkthrough](../source-walkthroughs.md#try-the-python-client).

To call a wallet on another machine, follow [the public HTTPS field guide](../field-guides/expose-wallet.md).
