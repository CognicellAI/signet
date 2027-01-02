---
title: Setup guide
sidebar_label: Setup guide
---

Start with [an installed Signet binary](quickstart.md#1-install-signet). Now you’ll create a wallet you can keep, connect a real provider account and pair an agent. By the end, the wallet will recognize the agent. You’ll decide separately what the agent may do.

For the Slack example you’ll need a [source checkout](../source-walkthroughs.md#get-the-example-files), a test bot token and a caller that can send a signed Connect request. If you don’t have a caller yet, try the [self-contained grant exercise](../source-walkthroughs.md#approve-and-revoke-a-test-grant) first.

By default, `signet` stores your wallet in `~/.signet/wallet` (override with `--dir` or `SIGNET_DIR`).

## 1. Create and start your wallet

You’ll use the Owner Key to confirm owner decisions and the passphrase to unlock stored secrets. Plan where to keep each before creating the wallet.

For a local setup, use a private directory outside the source checkout on a trusted owner machine. If you sign on a separate device, generate the Owner Key there. Store the private file outside the wallet directory, with access limited to the owner. For a separate signer, transfer only the signed public document to the wallet host. Compare its fingerprint and the wallet DID during setup. Your wallet passphrase (at least 15 characters) encrypts `wallet.age`.

```sh
signet wallet generate-owner-key --private-out owner-private.jwk --public-out owner-public.json
```

On the wallet host, replace `wallet.example.org` with a domain you control. Keep the loopback service address for a caller on this machine. For a remote caller, [plan the public address](../field-guides/expose-wallet.md) before creation. Save the wallet DID printed by the command.

```sh
signet wallet create --owner-key owner-public.json --address https://wallet.example.org --service-url http://127.0.0.1:8090/a2a
```

Start the wallet in its own terminal (keep it running):

```sh
signet wallet start --public-url http://127.0.0.1:8090
```

This starts the **Owner Control API** on `~/.signet/wallet/owner.sock` (with a fresh bearer token in `~/.signet/wallet/owner.token`) and the **A2A Agent Surface** on `127.0.0.1:8090`. Leave this terminal open and run the next steps in a second terminal.

In the second terminal, check that `signet` is on your path. Run `signet wallet status` and compare the DID with the one you saved. If it differs, check the profile and wallet directory before connecting an account.

## 2. Install a pack and inspect its authority

The remaining CLI examples assume a trusted local operator with the private file available. Keep the file out of agent workspaces. When using a separate signer, use the [Owner Companion](owner-companion.md) and the [protected wallet signing flow](https://github.com/CognicellAI/signet/blob/main/docs/contracts/signed-decisions.md#protected-wallets).

For an existing wallet without an ownership decision, stop and back up the wallet. Read the recovery instructions before running `wallet reset-owner`. Recovery invalidates grants, delegated approvers, bridge tokens, operation listings and pending requests. Use `--unprotected` only when creating a disposable wallet.

Run the next commands from the checkout root. Replace `owner-private.jwk` throughout with the absolute path to your private key. The unsigned flag here applies only to the local Slack example you reviewed.

```sh
signet --owner-sign-key owner-private.jwk pack install packs/slack --allow-unsigned
signet pack describe slack.chat.post.v1 --plain
```

Installing a pack gives the agent no permissions. Read the output of `pack describe --plain` before deciding what to grant. It shows the contract tied to the exact manifest digest, including the destination.

In this Slack example, you choose the `channel`. The agent can choose the `text` freely, up to 3,000 characters. Only `channel` and `ts` come back. Would you be comfortable letting the agent write its own message in that channel?

## 3. Connect your provider account

Seal your provider credential into wallet custody (for example, a Slack bot token):

```sh
signet --owner-sign-key owner-private.jwk account connect slack --provider slack --origin https://slack.com
```

Signet prompts privately for the token (or pass `--token-file <path>`) and encrypts it inside `wallet.age`. Agents never see the credential. For OAuth 2.1 providers such as Linear, see [Accounts and access](accounts-and-access.md).

## 4. Connect an agent

Give the caller your wallet DID. Ask it for a fresh signed Connect request and save it as `connect.json` in a private directory. From that directory, run these commands with your signing key path.

```sh
signet --owner-sign-key owner-private.jwk agent pair --request connect.json --out confirmation.json
signet agent list
```

Before confirming, compare the origin, account label and full agent DID with the caller you expected. Return `confirmation.json` privately to the initiating app so it can verify the response. If the request expired, ask for a fresh one. Check that the agent appears in the list. It still has no grant.

If you need help obtaining that request, choose the path that fits your setup.

- **Local coding or desktop agent (Claude Code, Cursor, OpenCode):** To try the experimental local integration, install the standalone stdio bridge (`cargo install --locked --path bridges/mcp`) so your editor discovers and invokes Signet operations without ever holding credentials. Follow the [Local MCP bridge guide](../app-developers/local-mcp-bridge.md).
- **Try the full owner & caller CLI flow locally (grant, invoke, step-up, revoke):** Walk through pairing, channel-pinned grants, out-of-bounds denial, step-up approval, and revocation in the [Owner Slack walkthrough](../field-guides/owner-quick-start.md).
- **Manage grants and approvals in a browser:** Launch the loopback web UI with the [Owner Companion](owner-companion.md) or forward approvals to Slack/Telegram/Discord via [Approval bridges](approval-bridges.md).
- **Connect external or cloud agents over public HTTPS:** Expose only the public A2A routes behind Caddy, Tailscale Funnel, or Cloudflare Tunnel with [Packaged hosting](../field-guides/hosting-packaged.md).

Once paired, [give the caller limited access](first-grant.md). The caller still needs a grant before it can use your account.

## Day-2 commands

Use these commands to check what the wallet currently allows before you change access.

| Goal | Command |
|---|---|
| See pending approval requests | `signet approval list --state TASK_STATE_AUTH_REQUIRED` |
| Approve an existing grant’s paused action or deny a task | `signet --owner-sign-key owner-private.jwk approval approve <TASK_ID>` · `signet approval deny <TASK_ID>` |
| Review a request for a new grant | `signet --owner-sign-key owner-private.jwk approval watch` |
| Create a bounded standing grant | `signet --owner-sign-key owner-private.jwk grant create --agent <DID> --account slack --op slack.chat.post.v1 --target '{"channel":"C0..."}' --calls 5 --ttl 1h` |
| Revoke a grant immediately | `signet grant revoke <GRANT_ID>` |
| Add contextual guardrails (office hours, kill switch) | See [Wallet policies](policies.md) |
| Back up a stopped wallet or plan a move | `signet export ./backup.signet` · see [Run a wallet](run-a-wallet.md) |

## Interrupted account changes

If Signet reports an interrupted account change, stop the wallet. Preserve a private copy of the entire stopped wallet directory. Normal export is blocked. Do not delete `account-change.pending`.

Run `signet wallet reset-owner --owner-key replacement-public.json` against the affected wallet with its original passphrase. Review the consequences before repeating with `--yes`. This revokes existing grants, approvers and bridge tokens, clears operation listings and cancels pending approvals. Previously issued artifacts can remain valid until expiry.

When the report contains `interrupted_account_change: true`, inspect the account list and network trust after restart. The vault may contain the old or new state. Confirm the intended account configuration before issuing new grants.
