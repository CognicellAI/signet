---
title: Approve a read and revoke it
---
You own a disposable wallet that can read the status of a test resource. You’ll authorize an agent to read resource 7 twice, let it use one call, then revoke the remaining call. Leaving one call unused lets you distinguish revocation from an exhausted allowance.

## Prepare the local example

Run these commands from a Signet checkout. You need Rust with Cargo and Python 3.11 or later. The example starts its own wallet and provider on loopback and removes the disposable wallet when it exits. It needs no provider account or model key.

```sh
cargo build --locked --bin signet-core --example sdk_fixture
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
python sdk/python/examples/owner_grant.py
```

## Make the decisions

1. Confirm pairing when prompted. The example verifies the agent and lists the resource-status operation for it. Pairing itself creates zero grants.
2. Read the proposed scope on the terminal. The agent may read **resource 7**, up to **two times** within **five minutes**. Press Enter to approve the pending request. The wallet completes that first read. Check the displayed result for `status: available` and `reads: 1`.
3. Press Enter to revoke the grant. The example sends a fresh signed request for resource 7 under the same grant. Expect HTTP 403. It also checks that the grant is revoked and only one call was used.

This exercise puts the owner prompts and the simulated caller in one terminal. In your own setup, keep the owner control token on the wallet machine. The external app authenticates with its agent signer.

Next, [set up a persistent wallet](run-a-wallet.md) or [manage accounts, agents and grants](accounts-and-access.md).
