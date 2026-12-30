---
title: Setup guide
sidebar_label: Setup guide
---

Go from an installed `signet` binary to a running wallet with a real provider account and a connected agent.

By default, `signet` stores your wallet in `~/.signet/wallet` (override with `--dir` or `SIGNET_DIR`).

## 1. Create and start your wallet

Generate a separate Owner Key on a trusted signing device. Store the private file outside the wallet directory, with access limited to the owner. Transfer only the signed public document to the wallet host. Compare its fingerprint and the wallet DID during setup. Your wallet passphrase (at least 15 characters) encrypts `wallet.age`.

```sh
signet wallet generate-owner-key --private-out owner-private.jwk --public-out owner-public.json
```

Create the wallet on its host.

```sh
signet wallet create --owner-key owner-public.json --address https://wallet.example.org --service-url http://127.0.0.1:8090/a2a
```

Start the wallet in its own terminal (keep it running):

```sh
signet wallet start --public-url http://127.0.0.1:8090
```

This starts the **Owner Control API** on `~/.signet/wallet/owner.sock` (with a fresh bearer token in `~/.signet/wallet/owner.token`) and the **A2A Agent Surface** on `127.0.0.1:8090`. Leave this terminal open and run the next steps in a second terminal.

## 2. Install a pack and inspect its authority

The remaining CLI examples assume a trusted local operator with the private file available. Keep the file out of agent workspaces. When using a separate signer, use the [Owner Companion](owner-companion.md) and the [protected wallet signing flow](https://github.com/CognicellAI/signet/blob/main/docs/contracts/signed-decisions.md#protected-wallets).

For an existing wallet without an ownership decision, stop and back up the wallet. Read the recovery instructions before running `wallet reset-owner`. Recovery revokes outstanding delegations. Use `--unprotected` only when creating a disposable wallet.

Install a reviewed manifest pack (for example, the live-verified Slack pack from a Signet checkout) and read its plain-English authority summary:

```sh
signet --owner-sign-key owner-private.jwk pack install packs/slack --allow-unsigned
signet pack describe slack.chat.post.v1 --plain
```

Installing a pack creates **zero grants**. `inspect --plain` renders the exact contract from the pinned manifest digest: which endpoint is called, what your grant pins (`channel`), what the agent chooses freely (`text`, up to 3,000 characters), and which response fields come back (`channel`, `ts` — everything else is discarded).

## 3. Connect your provider account

Seal your provider credential into wallet custody (for example, a Slack bot token):

```sh
signet --owner-sign-key owner-private.jwk account connect slack --provider slack --origin https://slack.com
```

Signet prompts privately for the token (or pass `--token-file <path>`) and encrypts it inside `wallet.age`. Agents never see the credential. For OAuth 2.1 providers such as Linear, see [Accounts and access](accounts-and-access.md).

## 4. Connect an agent

Pick the path that matches how your agent runs:

- **Local coding or desktop agent (Claude Code, Cursor, OpenCode):** Install the standalone stdio bridge (`cargo install --locked --path bridges/mcp`) so your editor discovers and invokes Signet operations without ever holding credentials. Follow the [Local MCP bridge guide](../app-developers/local-mcp-bridge.md).
- **Try the full owner & caller CLI flow locally (grant, invoke, step-up, revoke):** Walk through pairing, channel-pinned grants, out-of-bounds denial, step-up approval, and revocation in the [Owner Slack walkthrough](../field-guides/owner-quick-start.md).
- **Manage grants and approvals in a browser:** Launch the loopback web UI with the [Owner Companion](owner-companion.md) or forward approvals to Slack/Telegram/Discord via [Approval bridges](approval-bridges.md).
- **Connect external or cloud agents over public HTTPS:** Expose only the public A2A routes behind Caddy, Tailscale Funnel, or Cloudflare Tunnel with [Packaged hosting](../field-guides/hosting-packaged.md).

## Day-2 commands

Once your wallet is running, these are the commands you’ll reach for daily:

| Goal | Command |
|---|---|
| See pending approval requests | `signet approval list --state TASK_STATE_AUTH_REQUIRED` |
| Approve or deny a paused task | `signet --owner-sign-key owner-private.jwk approval approve <TASK_ID>` · `signet approval deny <TASK_ID>` |
| Create a bounded standing grant | `signet --owner-sign-key owner-private.jwk grant create --agent <DID> --account slack --op slack.chat.post.v1 --target '{"channel":"C0..."}' --calls 5 --ttl 1h` |
| Revoke a grant immediately | `signet grant revoke <GRANT_ID>` |
| Add contextual guardrails (office hours, kill switch) | See [Wallet policies](policies.md) |
| Back up or move your wallet to a new host | `signet export ./backup.signet` · see [Run a wallet](run-a-wallet.md) |

## Interrupted account changes

If Signet reports an interrupted account change, stop the wallet. Preserve a private copy of the entire stopped wallet directory. Normal export is blocked. Do not delete `account-change.pending`.

Run `signet wallet reset-owner --owner-key replacement-public.json` against the affected wallet with its original passphrase. Review the consequences before repeating with `--yes`. This revokes existing grants, approvers and bridge tokens and cancels pending approvals. Previously issued artifacts can remain valid until expiry.

When the report contains `interrupted_account_change: true`, inspect the account list and network trust after restart. The vault may contain the old or new state. Confirm the intended account configuration before issuing new grants.
