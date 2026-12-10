---
title: The owner journey in ten commands
---

**Source baseline:** `main` after the pack-authoring skill. One machine, one terminal, a Slack test workspace with the [Signet Conformance app](slack-app-manifest.json) (manifest alongside this guide) installed and `@signet` invited to `#general`. Uses the [`signet-owner` CLI](../../../src/bin/signet-owner.rs) end to end. Budget 30 minutes. Record every friction — this guide doubles as the [operator-trial](../../operations/onboarding-trial.md) scenario.

**The one-command tour:** `signet-owner journey` walks every stage below interactively — it builds a throwaway wallet, installs the pack, seals your Slack token, pairs the agent, walks you through the grant, runs the allowed and out-of-bounds invocations, pauses for your step-up approval, and revokes. Requires `cargo build --locked --bin signet-core --bin signet-owner` and `packs/slack` to exist:

~~~sh
target/debug/signet-owner journey --work signet-journey --channel C0123ABCDEF
~~~

The staged walkthrough below is the same journey run manually — useful when you want to inspect each step's raw output, or drive the owner and caller from different machines.

Set up the shells once:

~~~sh
cargo build --locked --bin signet-core --bin signet-owner
cargo build --locked --features import --bin signet-import
import="$PWD/target/debug/signet-import"
core="$PWD/target/debug/signet-core"
own="$PWD/target/debug/signet-owner"
umask 077
work=$(mktemp -d)
token=$(cat ~/.secrets/slack-test-token)     # or paste it when asked
channel=C0123ABCDEF                          # your test channel ID
~~~

## 1. Initialize the wallet

~~~sh
wallet_did=$("$core" --dir "$work/wallet" --passphrase-file <(printf 'quick-start-pass-15') \
  init --address https://signet-quickstart.example)
printf '%s\n' "$wallet_did"
~~~

Expect a `did:webvh:…` DID. The wallet's signing identity is sealed in `wallet.age`.

## 2. Install a pack (capabilities arrive; authority does not)

~~~sh
"$import" pack-build --pack-id slack --dir packs/slack
"$core" --dir "$work/wallet" --passphrase-file <(printf 'quick-start-pass-15') serve \
  --listen 127.0.0.1:8090 --owner 127.0.0.1:8091 \
  --allowed-host 127.0.0.1:8090 --history-dir "$work/history" &
sleep 1
"$own" --dir "$work/wallet" packs --dir packs/slack --allow-unsigned
~~~

Expect a receipt: `pack_id: slack`, `pack_sha256: …`. Note what is absent: **grants**. The operations exist; nothing is authorized yet.

## 3. Connect the provider account (custody)

~~~sh
jq -n --arg token "$token" '{
  type:"http_auth", provider:"slack", origin:"https://slack.com",
  auth:{scheme:"bearer", token:$token}}' > "$work/slack-credential.json"
"$own" --dir "$work/wallet" accounts add slack --file "$work/slack-credential.json"
~~~

Expect an account summary. The token is now sealed in the wallet's custody — delete your copy when convenient; the wallet never releases it.

## 4. Pair an agent

In a **second terminal** (the caller), create the agent identity and produce a signed connect request:

~~~sh
agent_did=$("$core" --dir "$work/agent" --passphrase-file <(printf 'agent-passphrase-15') \
  init --address https://signet-agent.example)
printf '%s\n' "$agent_did"
"$own" --dir "$work/agent" --passphrase-file <(printf 'agent-passphrase-15') pair-start \
  --wallet-did "$wallet_did" --app-origin https://quickstart.example \
  --account-label quickstart --out "$work/connect-request.json"
~~~

Back on the owner terminal, confirm it:

~~~sh
"$own" --dir "$work/wallet" pair --request "$work/connect-request.json" --out "$work/confirmation.json"
~~~

Expect the inspection of the request (who is asking, from where) and a connect proof. Give `$agent_did` and `$work/confirmation.json` back to the caller terminal.

## 5. Make operations discoverable to this agent

~~~sh
"$own" --dir "$work/wallet" listings set "$agent_did" slack.chat.post.v1 slack.conversations.history.v1
"$own" --dir "$work/wallet" listings get "$agent_did"
~~~

Discovery is per-agent: other paired agents see nothing until listed.

## 6. Grant authority — the decision

~~~sh
jq -n --arg did "$agent_did" --arg channel "$channel" \
  --argjson until "$(($(date +%s) + 3600))" \
  '{agent_did:$did, credential_handle:"slack", op:"slack.chat.post.v1",
    target:{channel:$channel}, limit_calls:5, expires_at:$until}' |
  "$own" --dir "$work/wallet" grants create --from -
~~~

Expect a grant ID. Read it as a sentence: *this agent may post to this one channel, five times, for one hour.* The manifest guarantees nothing else can be sent — no other channels, no fields beyond `channel` and `text`.

## 7. Invoke (the agent's call)

~~~sh
"$own" --dir "$work/wallet" --agent-dir "$work/agent" \
  --a2a-url http://127.0.0.1:8090/a2a invoke \
  --wallet-did "$wallet_did" --grant-id "$grant_id" \
  --op slack.chat.post.v1 --args '{"channel":"'"$channel"'","text":"Hello from Signet"}' \
  --request-id quickstart-post-1
~~~

Expect `TASK_STATE_COMPLETED` and an artifact `{channel, ts}` — nothing else from Slack's response. Check `#general`: the message is there, posted by the app.

## 8. Out-of-bounds dies before the provider

~~~sh
"$own" --dir "$work/wallet" --agent-dir "$work/agent" \
  --a2a-url http://127.0.0.1:8090/a2a invoke \
  --wallet-did "$wallet_did" --grant-id "$grant_id" \
  --op slack.chat.post.v1 --args '{"channel":"C-other","text":"should not appear"}' \
  --request-id quickstart-oob-1
~~~

Expect `target outside grant` — and confirm `#general` gained nothing.

## 9. Step-up: sensitive sends pause for the owner

~~~sh
step_grant=$(jq -n --arg did "$agent_did" --arg channel "$channel" \
  --argjson until "$(($(date +%s) + 3600))" \
  '{agent_did:$did, credential_handle:"slack", op:"slack.chat.post.v1",
    target:{channel:$channel}, limit_calls:5, expires_at:$until, step_up:true}' |
  "$own" --dir "$work/wallet" grants create --from - | jq -er .id)
printf '%s\n' "$step_grant"
~~~
"$own" --dir "$work/wallet" --agent-dir "$work/agent" \
  --a2a-url http://127.0.0.1:8090/a2a invoke \
  --wallet-did "$wallet_did" --grant-id "$step_grant" \
  --op slack.chat.post.v1 --args '{"channel":"'"$channel"'","text":"needs approval"}' \
  --request-id quickstart-step-1
~~~

Expect `TASK_STATE_AUTH_REQUIRED` and a task ID. As the owner:

~~~sh
"$own" --dir "$work/wallet" tasks ls --state TASK_STATE_AUTH_REQUIRED
"$own" --dir "$work/wallet" tasks approve "$task_id"
~~~

Then the caller re-runs the same invoke command — same request ID recovers the completed result.

## 10. Revoke — the kill switch

~~~sh
"$own" --dir "$work/wallet" grants revoke "$grant_id"
"$own" --dir "$work/wallet" --agent-dir "$work/agent" --a2a-url http://127.0.0.1:8090/a2a invoke … # next call dies
~~~

Expect the next invocation rejected. The token stays sealed; the agent is simply out of authority.

## Where to go next

- **Policies** — contextual guardrails on top of grants (`policy put`, the [starter library](../../../policies/library/)): office-hours step-up, incident freeze, origin allowlists.
- **Signed packs** — publish with a `did:webvh` publisher wallet and install with `--publisher` (the [pack guide](../../operations/manifest-packs.md)).
- **Backup & transfer** — `export`/`restore` carry the packs, grants and sealed credentials ([portability](../../../docs/decisions/0004-offline-wallet-transfer.md)).
- **Inspection** — `manifest inspect --plain` on any manifest shows the full authority statement before you ever approve it.
