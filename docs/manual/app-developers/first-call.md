---
title: Make your first signed call
---
Build an app that can ask for the status of resource 7, pause for the owner, and make a second authorized read. The local provider counts how many times it was read. You can check what happened without creating a SaaS account or calling a model.

## Run the example

From a Signet checkout with Rust and Python 3.11 or later:

```sh
cargo build --locked --bin signet-core --example sdk_fixture
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
python sdk/python/examples/quickstart.py
```

Confirm pairing, then approve two reads of resource 7 within five minutes. The script prints the discovered operation and its input schema. The first result contains `status: available` and `reads: 1`. The second has `reads: 2` and arrives without another approval. The reads have distinct task IDs and share one grant.

## Put it in your app

1. **Connect a wallet.** Bind the user’s wallet selection to the current app account. Verify its DID history, endpoint and public card. Use the SDK’s `ConnectAttempt` for the introduction and verify the signed confirmation before storing the binding.
2. **Give the runtime a destination.** Pass the user’s words and the verified wallet binding. Give the agent a signer for its own DID. The owner token used in the local example belongs to the owner interface.
3. **Discover and invoke.** The runtime retrieves the operations available to this agent. The model or application chooses one, supplies its typed inputs and sends a signed request.
4. **Deliver the result.** Save the wallet task ID. If approval is required, show the pending state and resume the same task after the owner acts.

In the local example a script chooses the discovered operation. A model-backed runtime can use the same SDK and wallet contract. Continue with [discovery and runtime integration](discovery.md) and [task continuation](continuation.md).
