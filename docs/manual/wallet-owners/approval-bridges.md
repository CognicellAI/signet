---
title: Review requests from chat or the menu bar
---

Do you want to see requests in a private conversation or also make decisions there? The experimental approval bridge starts in read-only mode. It supports Slack, Discord and Telegram. If you prefer to keep requests on your Mac, a separate menu bar companion can display them locally.

Live platform delivery and hardware Touch ID acceptance still need verification.

The chat adapter’s mode is only a limit on its interface. It cannot override Owner Key protection. Use the [Owner Companion](owner-companion.md) for protected decisions that need a signature. The chat bridge below uses a local owner client. It does not provide a separate production isolation boundary or a dedicated bridge socket.

## Connect a private channel

On the wallet host, install the owner client and one platform adapter in a private Python environment. For Slack, run the following from the checkout.

```sh
python -m pip install ./sdk/owner './bridge/signet-bridge[slack]'
install -d -m 700 ~/.signet/bridge
(umask 077 && set -C && openssl rand -hex 32 > ~/.signet/bridge/slack-ipc)
```

Configure a Slack app for Socket Mode and interactive actions. Save its app and bot tokens in separate owner-readable files. For Discord, use a gateway bot. For Telegram, start the bot in a private chat so it can deliver confirmations. Use a separate IPC token and port for each concurrently running platform.

Before you connect a channel, check who else can read it. Seeing a request and having permission to approve it are separate questions.

Bind the owner's exact platform user ID, channel ID, enrolled agent DID and wallet credential handle. Channel members can see the operation and limits. Use a private channel whose membership you control.

```sh
bridge() { signet-bridge --dir "$HOME/.signet/wallet" --state "$HOME/.signet/bridge/state.sqlite" "$@"; }
bridge bind --platform slack --channel C123 --user U123 --agent "$AGENT_DID" --credential "$HANDLE"
bridge serve-core --platform slack --ipc-token-file ~/.signet/bridge/slack-ipc
# In a second terminal, define the same bridge function, then run
bridge start-slack --ipc-token-file ~/.signet/bridge/slack-ipc \
  --bot-token-file ~/.signet/slack-bot-token --app-token-file ~/.signet/slack-app-token
```

The core reads the local owner token. The adapter receives its own platform-scoped control token. Keep the wallet owner API and the bridge IPC listener on loopback. Protect platform credentials, IPC tokens and the bridge database. The setup assumes the adapter process and its operating-system account are trusted. [Owner Companion security model](https://github.com/CognicellAI/signet/blob/main/docs/proposals/owner-companion.md)

## Choose what the owner can do

| Command | Available actions |
| --- | --- |
| `bridge mode readonly` | View requests |
| `bridge mode deny-only` | View or deny requests |
| `bridge mode full` | View, deny or approve within the wallet's limits |

Inspect the agent, operation, target, account and requested limits on the card. For a new grant, narrow the call count, duration or requested budget and review the final values before confirming. A standing grant retains its approved limits. An expired or changed request requires a fresh card. If the result is uncertain after a disconnect, check the wallet's task before acting again. Use the Owner Companion to revoke an issued grant. [Owner Companion guide](./owner-companion.md)

## Use the macOS companion

On the wallet host, run `swift run --package-path bridge/menubar SignetMenu`. The companion reads the default wallet directory and asks for biometric authentication before submitting a decision. The current distribution is an unsigned development build.
