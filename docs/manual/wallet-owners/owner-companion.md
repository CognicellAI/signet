---
title: Use the Owner Companion
---

The Owner Companion gives a running Signet wallet a browser dashboard. The Rust signet CLI handles terminal approvals. Run it on the wallet host so it can read the short-lived owner token from your wallet directory.

## Create or start a wallet

Install the Python package below and put the matching `signet` binary on your trusted PATH. Use a new private directory for first run.

```sh
python -m signet_owner.web --setup --dir "$HOME/.signet/trial"
```

Open the single-use sign-in link, check the selected directory and choose **Create wallet**. Save the DID. Select **Unlock and start wallet** separately. Until you do, the companion blocks all account, approval and policy actions. Restarting setup with the same directory lets you resume. Use `--setup-bundle PATH` only with an independently reviewed unsigned development bundle. The companion asks for the digest before installation.

The browser and local companion handle the passphrase in setup mode. Use a trusted browser and machine. For terminal-only passphrase entry, start Signet yourself and attach as described below. Closing a browser tab leaves the server running. Stopping the setup companion normally also stops the wallet it launched.

## Open the browser companion

PyPI publication is pending. With Python 3.11 or later, install the browser companion from a Signet checkout and start it on the wallet host.

```sh
python -m pip install './sdk/owner[web]'
python -m signet_owner.web --dir ~/.signet/wallet
```

After publication, a fresh machine can install the browser companion with `python -m pip install 'signet-owner[web]'`.

Use the directory you supplied when starting your wallet. The browser opens on `127.0.0.1:8092`. If you use `--no-open`, paste the printed single-use link into your browser. The link expires after five minutes. Restart the companion for a fresh link when the 15-minute browser session expires.

1. In **Manifest packs**, paste the bundle and enter the expected publisher DID. Check the receipt and operation list after installation.
2. In **Accounts**, start the provider’s OAuth flow, authorize in the new tab, then refresh Accounts. A provider credential can also be sealed directly. Use Verify to review the proposed destination before allowing a provider read. Restart or credential rotation clears the previous result.
3. In **Connect**, paste the signed envelope from the agent’s app. Inspect the verified origin, DID, and account label before confirming. Return the proof to the app that initiated pairing.
4. In **Agents**, open the paired agent’s discovery listings and select the operations it may discover.
5. In **Approvals**, review the requester, operation details, target, and limits. For a new grant, choose a provider account and approve the requested bounds, narrow them, or deny. When an existing grant requires another approval, review its effective bounds and approve or deny that invocation.
6. In **Give access**, revoke access by typing the grant ID as confirmation. Open **Wallet**, then have the requesting app send a fresh request with that grant. Recent wallet activity shows `a2a.policy_denied` with reason `grant_revoked`. Previously issued presigned URLs remain usable until their expiry.

Use **Policy Studio** for Cedar rules, simulation, wallet and agent labels, and AuthZEN configuration. Use **Backup and migration** for commands you can run with the wallet stopped.

## Use the terminal

Install `./sdk/owner` without the web extra if you only need the terminal commands.

```sh
signet approval watch --dir ~/.signet/wallet
signet approval list --dir ~/.signet/wallet
signet grant list --dir ~/.signet/wallet
signet grant revoke GRANT_ID --dir ~/.signet/wallet
```

The CLI also manages manifest packs, policies, discovery listings, and accounts. Run `signet --help` to see the command groups. The [Owner Control API reference](../reference/owner-api.md) documents the loopback API for automation and direct `curl` use.
