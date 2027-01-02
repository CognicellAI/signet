---
title: Slack channel example
---

import useBaseUrl from "@docusaurus/useBaseUrl";

:::caution[Source example under review]
Live Slack delivery hasn’t been tested here. Use only a disposable wallet and a Slack test workspace.
:::

Can an agent post to one Slack channel without getting permission to post to another? You’ll install the Slack pack in a local wallet, store your bot token and pair an agent. Then you’ll try both channels, review a message that needs your approval and withdraw access.

## Prerequisites

- Rust and Cargo, plus `jq`
- A Slack test workspace with the <a download="slack-app-manifest.json" href={useBaseUrl("/examples/slack-app-manifest.json")}>Signet Conformance app</a> installed (`chat:write`, `channels:history`), `@signet` invited to a test channel, and that channel’s ID

Build the binary once and set the one value that comes from outside:

~~~sh
cargo build --locked --bin signet
export PATH="$PWD/target/debug:$PATH"
channel=C0123ABCDEF        # your test channel ID from Slack
~~~

Run the blocks in order so later commands can reuse the variables you set here. If `wallet start` later fails with `Address already in use`, identify the listener and stop the previous wallet from its terminal if appropriate.

## 1. Initialize and start your wallet

~~~sh
root=$PWD
umask 077
work=$(mktemp -d)
cd "$work"
pwd
mkdir ./mirror
signet wallet generate-owner-key --private-out owner-private.jwk --public-out owner-public.json
wallet_did=$(signet --dir ./wallet wallet create --owner-key owner-public.json --address https://alice.example)
echo "$wallet_did"
echo "$root/target/debug/signet"
~~~

Keep this shell open for owner commands. In a second terminal, change to the directory printed by `pwd` and use the printed binary path in place of `signet`. Keep the private JWK away from the caller.

~~~sh
signet --dir ./wallet wallet start --history-dir ./mirror
~~~

`wallet create` prompts for a passphrase (15+ characters) and prints the wallet DID. `wallet start` starts the Owner Control API on `./wallet/owner.sock` (token in `./wallet/owner.token`) and the public A2A endpoint on `127.0.0.1:8090`.

## 2. Install and inspect the Slack pack

~~~sh
signet --dir ./wallet --owner-sign-key owner-private.jwk pack install "$root/packs/slack" --allow-unsigned
signet --dir ./wallet pack describe slack.chat.post.v1 --plain
~~~

Installing a pack creates **zero grants**. `pack describe --plain` renders the exact authority contract from the pinned manifest digest: the upstream call, what your grant pins (`channel`), what the agent chooses freely (`text`, up to 3,000 characters), and which response fields come back (`channel`, `ts` — everything else is discarded).

## 3. Connect your Slack account

~~~sh
signet --dir ./wallet --owner-sign-key owner-private.jwk account connect slack \
  --provider slack \
  --origin https://slack.com
~~~

This prompts privately for your `xoxb-…` bot token (or add `--token-file ~/.secrets/slack-test-token`) and seals it in wallet custody. Agents never see the token.

## 4. Pair an agent

Use `--unprotected` only for this disposable caller with no accounts. Create the caller identity, mirror its public `did.jsonl` into `./mirror`, and complete the signed Connect handshake:

~~~sh
agent_did=$(signet --dir ./agent wallet create --unprotected --address https://bob.example)
cp ./agent/did.jsonl "./mirror/$(signet --dir ./wallet history-name "$agent_did")"
~~~

Re-running stage 4 after an earlier attempt? `wallet create` refuses to overwrite an existing identity — recover the DID and continue from the mirror copy:

~~~sh
agent_did="did:webvh:$(head -1 ./agent/did.jsonl | jq -r '.parameters.scid'):bob.example"
cp ./agent/did.jsonl "./mirror/$(signet --dir ./wallet history-name "$agent_did")"
~~~

~~~sh
signet --dir ./agent pair-start --wallet-did "$wallet_did" --out ./connect.json
signet --dir ./wallet --owner-sign-key owner-private.jwk agent pair --request ./connect.json
signet --dir ./wallet --owner-sign-key owner-private.jwk agent listing set "$agent_did" \
  slack.chat.post.v1 slack.conversations.history.v1
~~~

Pairing verifies the agent’s `did:webvh` identity. The `agent listing set` command chooses what appears on its discovery card. The agent can now learn how to post a message. Which channel may it use? You’ll decide that in the grant.

## 5. Create a channel-pinned grant

~~~sh
grant_id=$(signet --dir ./wallet --owner-sign-key owner-private.jwk grant create \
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

Out-of-bounds call (different channel — rejected with `policy_denied` before Slack is ever contacted):

~~~sh
signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$grant_id" --op slack.chat.post.v1 \
  --args '{"channel":"C0000000000","text":"Should not appear"}' \
  --request-id quickstart-oob-1
~~~

Check the denial in wallet activity. The example channel ID must differ from your approved channel.

## 7. Step-up: sensitive sends pause for the owner

~~~sh
signet --dir ./wallet grant revoke "$grant_id"
step_grant_id=$(signet --dir ./wallet --owner-sign-key owner-private.jwk grant create \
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
signet --dir ./wallet approval list --state TASK_STATE_AUTH_REQUIRED
task_id="paste the matching task ID after checking the caller, channel and text"
signet --dir ./wallet --owner-sign-key owner-private.jwk approval approve "$task_id"
~~~

Re-running the exact same `invoke` command with `--request-id quickstart-step-1` recovers the completed result without double-posting.

## 8. Revoke — the kill switch

Revoke the step-up grant, then try one more post with a **new request ID**. Reusing the previous ID could retrieve the old result instead of testing revocation.

~~~sh
signet --dir ./wallet grant revoke "$step_grant_id"

signet --dir ./wallet invoke \
  --wallet-did "$wallet_did" --agent-dir ./agent \
  --grant-id "$step_grant_id" --op slack.chat.post.v1 \
  --args "{\"channel\":\"$channel\",\"text\":\"After revoke\"}" \
  --request-id quickstart-revoked-1
~~~

Expect `policy_denied` before dispatch. An exact retry of an earlier completed request can still recover its result.

### Clean up

Stop the wallet with Ctrl+C in the second terminal. Revoke the disposable Slack token and remove the scratch directory after checking its path.

## Next steps

- **Contextual policies** — add office-hours step-up, weekend freezes, or kill switches from the [starter policy library](../wallet-owners/policies.md) and the [policy reference](../reference/cli.md).
- **Signed packs** — publish under a `did:webvh` publisher identity and install with `--expected-publisher`; see `signet --owner-sign-key owner-private.jwk pack install --help` and the pack maintainer reference ([manifest & pack](../reference/manifest-and-pack.md)).
- **Backup & transfer** — [choose a transfer method](../operate.md). Backup recovery revokes restored grants.
