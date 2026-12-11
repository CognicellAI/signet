# Experimental approval bridge

This is an experimental, owner-operated Python satellite with Slack Socket Mode, Discord gateway and Telegram long-polling adapters. It has not passed live platform or security acceptance and must not yet be relied on for production decisions. The adapters run separately from the owner-token holder and authenticate events through their platform SDKs. A loopback IPC bearer token is scoped to one platform and authorizes its trusted adapter to request decisions; protect this token like an owner-control credential. A SwiftUI companion is included but has not been live-tested. Nothing is exposed inbound. The wallet remains the sole decision authority.

Install `sdk/owner`, then install `bridge/signet-bridge` with the relevant optional extra (`[slack]`, `[discord]`, or `[telegram]`). Keep the wallet, bridge state database and platform token files private. Token files must be owner-only regular files; use `chmod 600`. Example for Slack (replace all values with IDs obtained through the platform):

```sh
signet-bridge --dir ~/.signet/wallet --state ~/.signet/bridge/state.sqlite \
  bind --platform slack --channel C123 --user U123 --agent 'did:webvh:…' --credential account
# Create an owner-only, random IPC token file before starting either process.
signet-bridge --dir ~/.signet/wallet --state ~/.signet/bridge/state.sqlite \
  serve-core --platform slack --ipc-token-file ~/.signet/bridge/ipc-token
# Run in another terminal.
signet-bridge --dir ~/.signet/wallet --state ~/.signet/bridge/state.sqlite \
  start-slack --ipc-token-file ~/.signet/bridge/ipc-token \
  --bot-token-file ~/.signet/slack-bot-token --app-token-file ~/.signet/slack-app-token
```

Use `start-discord` or `start-telegram` with `--bot-token-file` and bindings for `discord` or `telegram`; both IDs are the platform's numeric channel/chat and owner-user IDs. `bindings` or `bindings ls` lists and `unbind` or `bindings rm` removes the exact platform/channel/user/agent tuple. `mode readonly|deny-only|full` and `mode set readonly|deny-only|full` persist the selected mode; the core checks the current mode again on every decision. Only bind a channel and a user controlled by the owner; everyone in the channel can read the displayed request. Read-only is the default. `deny-only` exposes only deny; `full` adds approve-one-call and a separately confirmed approve-as-asked action. Slack and Discord show the second confirmation only to the bound user; Telegram sends it to that user’s private chat, so the owner must first start the bot there. The narrowing flow supports call limit, budget maximum and duration (a budget override is accepted only when the request already has a budget); the core rejects nonpositive or widened values, rejects unknown fields and disallows overrides for standing grants. The owner confirms the exact chosen values after reviewing the refreshed task. JIT approvals require a bound, currently eligible credential handle and a wallet-provided approval summary. Review the full details before acting. Approval summaries and targets may themselves be sensitive, so only bind trusted private channels.

The bridge stores bindings and hashed callback tokens in an owner-only SQLite database. An opaque callback is bound to the complete task and standing grant snapshot, one action, an explicitly authorized platform user and channel, a short expiry, and the current mode. It consumes a task decision before dispatch. A crash or timeout after dispatch leaves an unknown outcome that requires owner reconciliation, never automatic replay. A changed task or grant invalidates old buttons. The database contains task identifiers, DIDs and bindings, though not owner tokens, proofs or provider responses; keep its directory private. The schema is experimental and has no migration guarantees.

The adapters poll reconciled task snapshots over authenticated IPC every two seconds, retry IPC outages, and repost changed requests. Platform message references and snapshot fingerprints are stored in the private bridge database, and terminal tasks are edited to remove actions on reconciliation. An unchanged pending card is not reposted after restart until its callback refresh deadline; interrupted delivery can still duplicate cards. Completed task references are retained so a later grant revocation can replace the card with a revocation notice; references are removed after that update. A platform edit failure stops the feed until the process is restarted. Old buttons fail closed when the authoritative wallet no longer considers a task pending.

## Proposal audit

### Async approval bridges (#4)

1. **Package/core:** experimental feed, renderer, bindings and callback/decision ledger exist. Loopback bearer-authenticated IPC and separate processes exist; the IPC bearer is powerful and the adapters remain trusted.
2. **Slack, Discord, Telegram:** experimental adapters and offline mocked callback tests exist. Synthetic sanitized callback fixtures, durable message references and terminal-state edits exist; real recorded payloads, production hardening and live platform verification are outstanding.
3. **Menu bar:** A local SwiftUI client uses biometric LocalAuthentication before decisions, and the Swift package builds locally. Signed distribution, hardware and live-wallet acceptance are pending.
4. **CLI/bindings/mode:** start, bind, unbind and list commands exist. The `mode` and `mode set` commands persist mode and the core rechecks it before dispatch; `start --platform` is an alias for the existing platform-specific start commands and checks any supplied mode against the core; the wallet-supported narrowing dimensions are available in chat.
5. **State/migration:** The idempotent v1 SQLite schema is mirrored in `migrations/001_bridge_state.sql`; durable card references and mode are stored locally. A future schema upgrade mechanism remains untested.
6. **Owner docs:** this experimental setup and read-only adapter mode are documented; production operational guidance remains outstanding.
7. **Acceptance:** offline tests cover mode checks, owner/channel binding, changed task, duplicate/unknown decision handling, rendering without raw arguments, snapshot reconciliation and mocked callbacks for each adapter. The suite includes a full rendered-card golden, a loopback SSE disconnect/reconnect test, persistent terminal and revocation card checks, a CI adapter-source token-hygiene check, and captured marker checks. Full IPC hardening, live Slack, broader log-hygiene and Touch ID gates remain. A disposable real wallet was paired and approved through loopback IPC and a mocked Slack callback, with a one-call grant verified. Production acceptance remains open; the local tests do not substitute for the required live platform and hardware sessions. No external platform messages were sent in testing.
