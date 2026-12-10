---
title: Owner quick start
---

Run a local Signet wallet, inspect and install the Slack pack, seal your Slack bot token, grant a paired agent bounded access to one channel, watch an out-of-bounds call get blocked, approve a step-up call, and revoke the grant.

## Prerequisites

- Rust and Cargo
- A Slack test workspace with the [Signet Conformance app](slack-app-manifest.json) installed (`chat:write`, `channels:history`), `@signet` invited to a test channel, and that channel’s ID (for example `C0123ABCDEF`)

Build the two binaries once and put them on `PATH`:

~~~sh
cargo build --locked --bin signet-core --bin signet-owner
export PATH="$PWD/target/debug:$PATH"
~~~

## Fast path: one-command tour

Run the entire lifecycle end to end in a disposable `./signet-journey` directory:

~~~sh
signet-owner journey --channel C0123ABCDEF
~~~

It prompts for your Slack bot token, runs all stages against the live Slack API, and prints each result.

---

## Step by step

Run each owner command yourself. Replace `<CHANNEL_ID>`, `<WALLET_DID>`, `<AGENT_DID>`, `<GRANT_ID>`, and `<TASK_ID>` with the values printed by the previous command.

### 1. Initialize and start your wallet

~~~sh
mkdir -p ./mirror
signet-core --dir ./wallet init --address https://alice.example
signet-core --dir ./wallet serve --history-dir ./mirror &
~~~

`init` prompts for a passphrase (15+ characters) and prints `<WALLET_DID>`. `serve` starts the Owner Control API on `127.0.0.1:8091` (token in `./wallet/owner.token`) and the public A2A endpoint on `127.0.0.1:8090`.

### 2. Install and inspect the Slack pack

~~~sh
signet-owner --dir ./wallet packs add packs/slack --allow-unsigned
signet-owner --dir ./wallet inspect slack.chat.post.v1 --plain
~~~

Installing a pack creates **zero grants**. `inspect --plain` renders the exact authority contract from the pinned manifest digest: the upstream call, what your grant pins (`channel`), what the agent chooses freely (`text`, up to 3,000 characters), and which response fields come back (`channel`, `ts` — everything else is discarded).

### 3. Connect your Slack account

~~~sh
signet-owner --dir ./wallet accounts add slack \
  --provider slack \
  --origin https://slack.com
~~~

This prompts privately for your `xoxb-…` bot token (or pass `--token-file ~/.secrets/slack-test-token`) and seals it in wallet custody. Agents never see the token.

### 4. Pair an agent and expose operations

Create a local caller identity, mirror its public `did.jsonl` into `./mirror` so offline localhost pairing can verify it, and complete the signed Connect handshake:

~~~sh
signet-core --dir ./agent init --address https://bob.example
cp ./agent/did.jsonl "./mirror/$(signet-core --dir ./wallet history-name <AGENT_DID>)"

signet-owner --dir ./agent pair-start --wallet-did <WALLET_DID> --out ./connect.json
signet-owner --dir ./wallet pair --request ./connect.json
signet-owner --dir ./wallet listings set <AGENT_DID> slack.chat.post.v1 slack.conversations.history.v1
~~~

Pairing authenticates the agent’s `did:webvh` identity; `listings set` controls which operations appear in that agent’s discovery card.

### 5. Create a channel-pinned grant

~~~sh
signet-owner --dir ./wallet grants create \
  --agent <AGENT_DID> \
  --account slack \
  --op slack.chat.post.v1 \
  --target '{"channel":"<CHANNEL_ID>"}' \
  --calls 5 \
  --ttl 1h
~~~

Save the printed grant `id` as `<GRANT_ID>`. This agent can now post to `<CHANNEL_ID>` up to 5 times for 1 hour — nothing else.

### 6. Invoke — allowed and out-of-bounds

Allowed call (posts to your pinned channel and returns only `channel` and `ts`):

~~~sh
signet-owner --dir ./wallet invoke \
  --wallet-did <WALLET_DID> \
  --agent-dir ./agent \
  --grant-id <GRANT_ID> \
  --op slack.chat.post.v1 \
  --args '{"channel":"<CHANNEL_ID>","text":"Hello from Signet"}'
~~~

Out-of-bounds call (different channel — rejected with `target outside grant` before Slack is ever contacted):

~~~sh
signet-owner --dir ./wallet invoke \
  --wallet-did <WALLET_DID> \
  --agent-dir ./agent \
  --grant-id <GRANT_ID> \
  --op slack.chat.post.v1 \
  --args '{"channel":"C0000000000","text":"Should not send"}'
~~~

### 7. Require approval (step-up)

Create a grant with `--step-up`, invoke it, and approve the paused task:

~~~sh
signet-owner --dir ./wallet grants create \
  --agent <AGENT_DID> \
  --account slack \
  --op slack.chat.post.v1 \
  --target '{"channel":"<CHANNEL_ID>"}' \
  --calls 3 \
  --ttl 1h \
  --step-up
~~~

Invoke using that new `<STEP_GRANT_ID>` with a stable `--request-id`:

~~~sh
signet-owner --dir ./wallet invoke \
  --wallet-did <WALLET_DID> \
  --agent-dir ./agent \
  --grant-id <STEP_GRANT_ID> \
  --op slack.chat.post.v1 \
  --args '{"channel":"<CHANNEL_ID>","text":"Approved message"}' \
  --request-id step-demo-1
~~~

It pauses with `TASK_STATE_AUTH_REQUIRED` and prints `<TASK_ID>`. Approve it as the owner:

~~~sh
signet-owner --dir ./wallet tasks ls --state TASK_STATE_AUTH_REQUIRED
signet-owner --dir ./wallet tasks approve <TASK_ID>
~~~

Re-running the exact same `invoke` command with `--request-id step-demo-1` recovers the completed result without double-posting.

### 8. Revoke

~~~sh
signet-owner --dir ./wallet grants revoke <GRANT_ID>
~~~

Any further invocation on `<GRANT_ID>` fails immediately while your Slack token stays sealed in the wallet.

### Clean up

Stop the background `signet-core serve` process (`fg` then `Ctrl-C`) and remove the scratch files:

~~~sh
rm -rf ./wallet ./agent ./mirror ./connect.json
~~~

## Next steps

- **Contextual policies** — add office-hours step-up, weekend freezes, or kill switches from the [starter policy library](../../../policies/library/).
- **Signed packs** — publish under a `did:webvh` publisher identity and install with `--expected-publisher` ([pack operations guide](../../operations/manifest-packs.md)).
- **Backup & transfer** — export and restore your wallet, packs, grants, and sealed accounts ([ADR-0004](../../decisions/0004-offline-wallet-transfer.md)).
