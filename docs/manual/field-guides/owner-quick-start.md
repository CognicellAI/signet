---
title: Owner quick start
---

Run a local Signet wallet, inspect and install the Slack pack, seal your Slack bot token, grant a paired agent bounded access to one channel, watch an out-of-bounds call get blocked, approve a step-up call, and revoke the grant.

## Prerequisites

- Rust and Cargo, plus `jq`
- A Slack test workspace with the [Signet Conformance app](slack-app-manifest.json) installed (`chat:write`, `channels:history`), `@signet` invited to a test channel, and that channel’s ID

Build the two binaries once and set the one value that comes from outside:

~~~sh
cargo build --locked --bin signet
export PATH="$PWD/target/debug:$PATH"
channel=C0123ABCDEF        # your test channel ID from Slack
~~~

Everything else below flows from these commands — paste each block in order. If `wallet start` later fails with `Address already in use`, identify the listener and stop the previous wallet from its terminal if appropriate.

## 1. Initialize and start your wallet

~~~sh
mkdir -p ./mirror
wallet_did=$(signet --dir ./wallet wallet create --address https://alice.example)
echo "$wallet_did"
signet --dir ./wallet wallet start --history-dir ./mirror &
~~~

`wallet create` prompts for a passphrase (15+ characters) and prints the wallet DID. `wallet start` starts the Owner Control API on `./wallet/owner.sock` (token in `./wallet/owner.token`) and the public A2A endpoint on `127.0.0.1:8090`.

## 2. Install and inspect the Slack pack

~~~sh
signet --dir ./wallet pack install packs/slack --allow-unsigned
signet --dir ./wallet pack describe slack.chat.post.v1 --plain
~~~

Installing a pack creates **zero grants**. `inspect --plain` renders the exact authority contract from the pinned manifest digest: the upstream call, what your grant pins (`channel`), what the agent chooses freely (`text`, up to 3,000 characters), and which response fields come back (`channel`, `ts` — everything else is discarded).

## 3. Connect your Slack account

~~~sh
signet --dir ./wallet account connect slack \
  --provider slack \
  --origin https://slack.com
~~~

This prompts privately for your `xoxb-…` bot token (or add `--token-file ~/.secrets/slack-test-token`) and seals it in wallet custody. Agents never see the token.

## 4. Pair an agent

Create the caller identity, mirror its public `did.jsonl` into `./mirror`, and complete the signed Connect handshake:

~~~sh
agent_did=$(signet --dir ./agent wallet create --address https://bob.example)
cp ./agent/did.jsonl "./mirror/$(signet --dir ./wallet history-name "$agent_did")"
~~~

Re-running stage 4 after an earlier attempt? `wallet create` refuses to overwrite an existing identity — recover the DID and continue from the mirror copy:

~~~sh
agent_did="did:webvh:$(head -1 ./agent/did.jsonl | jq -r '.parameters.scid'):bob.example"
cp ./agent/did.jsonl "./mirror/$(signet --dir ./wallet history-name "$agent_did")"
~~~

~~~sh
signet --dir ./agent pair-start --wallet-did "$wallet_did" --out ./connect.json
signet --dir ./wallet agent pair --request ./connect.json
signet --dir ./wallet agent listing set "$agent_did" \
  slack.chat.post.v1 slack.conversations.history.v1
~~~

Pairing authenticates the agent’s `did:webvh` identity; `listings set` controls which operations appear in that agent’s discovery card.

## 5. Create a channel-pinned grant

~~~sh
grant_id=$(signet --dir ./wallet grant create \
  --agent "$agent_did" \
  --account slack \
  --op slack.chat.post.v1 \
  --target "{\"channel\":\"$channel\"}" \
  --calls 5 --ttl 1h --unattended | jq -er .id)
echo "grant: $grant_id"
~~~

Read the grant as a sentence: *this agent may post to `$channel`, five times, for one hour.* The manifest guarantees nothing else can be sent — no other channels, no fields beyond `channel` and `text`.

## 6. Invoke — allowed and out-of-bounds

Allowed call (posts to your pinned channel and returns only `channel` and `ts`):

~~~sh
signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$grant_id" --op slack.chat.post.v1 \
  --args "{\"channel\":\"$channel\",\"text\":\"Hello from Signet\"}" \
  --request-id quickstart-post-1
~~~

Out-of-bounds call (different channel — rejected with `target outside grant` before Slack is ever contacted):

~~~sh
signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$grant_id" --op slack.chat.post.v1 \
  --args '{"channel":"C0000000000","text":"Should not appear"}' \
  --request-id quickstart-oob-1
~~~

Confirm `#general` gained nothing from the second call.

## 7. Step-up: sensitive sends pause for the owner

~~~sh
step_grant_id=$(signet --dir ./wallet grant create \
  --agent "$agent_did" \
  --account slack \
  --op slack.chat.post.v1 \
  --target "{\"channel\":\"$channel\"}" \
  --calls 3 --ttl 1h | jq -er .id)

signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$step_grant_id" --op slack.chat.post.v1 \
  --args "{\"channel\":\"$channel\",\"text\":\"Needs approval\"}" \
  --request-id quickstart-step-1
~~~

The invocation pauses with `TASK_STATE_AUTH_REQUIRED` and prints its task ID. Approve as the owner:

~~~sh
task_id=$(signet --dir ./wallet approval list \
  --state TASK_STATE_AUTH_REQUIRED | jq -er '.tasks[0].id')
signet --dir ./wallet approval approve "$task_id"
~~~

Re-running the exact same `invoke` command with `--request-id quickstart-step-1` recovers the completed result without double-posting.

## 8. Revoke — the kill switch

Revoke the step-up grant, then try one more post — with a **new request ID** so it's a fresh call, not a retry recovery:

~~~sh
signet --dir ./wallet grant revoke "$step_grant_id"

signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$step_grant_id" --op slack.chat.post.v1 \
  --args "{\"channel\":\"$channel\",\"text\":\"After revoke\"}" \
  --request-id quickstart-revoked-1
~~~

Expect rejection before Slack is contacted (the exact message varies: `no matching active grant` or `target outside grant`), while the token stays sealed. Note the deliberate semantics: a **retry** with the same request ID still recovers the earlier completed result — idempotency blocks *new* calls, not retries of completed ones.

### Clean up

Stop the background `signet wallet start` process (`fg` then `Ctrl-C`) and remove the scratch files:

~~~sh
rm -rf ./wallet ./agent ./mirror ./connect.json
~~~

## Next steps

- **Contextual policies** — add office-hours step-up, weekend freezes, or kill switches from the [starter policy library](../wallet-owners/policies.md) and the [policy reference](../reference/cli.md).
- **Signed packs** — publish under a `did:webvh` publisher identity and install with `--expected-publisher`; see `signet pack install --help` and the pack maintainer reference ([manifest & pack](../reference/manifest-and-pack.md)).
- **Backup & transfer** — export and restore your wallet, packs, grants, and sealed accounts (ADR-0004, [CLI reference](../reference/cli.md)).
