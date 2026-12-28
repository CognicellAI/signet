# Run Signet v3 (A2A 1.0 Deterministic Wallet Agent)

Signet v3 runs as one single-binary Rust process per wallet directory (`0700`). The public listener (`:8090`) serves `/.well-known/did.json`, `/.well-known/did.jsonl`, the DID-signed A2A `v1.0.0` Agent Card (`/.well-known/agent-card.json`), and strict A2A 1.0 JSON-RPC at `POST /a2a` (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`). The headless Owner Control API (`127.0.0.1:8091/api/v1`) binds exclusively to loopback and authenticates with `Authorization: Bearer <owner_token>`.

## 1. Build, test, and start a wallet

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked --bin signet
SIGNET=./target/release/signet

"$SIGNET" --dir ./alice wallet create \
  --address https://wallet.example.org/alice \
  --service-url http://127.0.0.1:8090/a2a

"$SIGNET" --dir ./alice pack add tests/fixtures/packs/stripe --allow-unsigned
"$SIGNET" --dir ./alice wallet start --owner 127.0.0.1:8091 \
  --public-url http://127.0.0.1:8090 \
  --visibility full \
  --allowed-host wallet.example.org,localhost,127.0.0.1
```

Read the generated loopback bearer token from `./alice/owner.token` (`0600`). Inspect the DID-signed A2A 1.0 Agent Card with `curl -s http://127.0.0.1:8090/.well-known/agent-card.json | jq .` or `a2a card get http://127.0.0.1:8090 -o json`. Subscribe to live owner approval events with `curl -N -H "Authorization: Bearer $(cat ./alice/owner.token)" http://127.0.0.1:8091/api/v1/events`.

## 2. Connect an external `did:webvh` agent and grant Stripe bounded refunds

```sh
TOKEN=$(cat ./alice/owner.token)
WALLET_DID=$(curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8091/api/v1/wallet | jq -r .wallet_did)

# Bob initializes an external P-256 did:webvh agent (with preRotation + portable: true)
AGENT_DID=$("$SIGNET" --dir ./bob wallet create --address https://bob.example.org/support --p256)

# Browser-mediated Connect: Bob signs `{ proof_jws, payload_json }` using the generic request-integrity proof;
# Alice inspects (repeatable, consumes no nonce) & confirms in her Wallet UI
CONNECT_REQ=$("$SIGNET" --dir ./bob sign-connect \
  --wallet "$WALLET_DID" \
  --app-origin https://app.bob.example \
  --account-label alice@acme.com \
  --challenge "demo_challenge_123456" \
  --callback-url https://app.bob.example/connect/callback)

curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "$CONNECT_REQ" http://127.0.0.1:8091/api/v1/connect/inspect | jq .
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "$CONNECT_REQ" http://127.0.0.1:8091/api/v1/connect/confirm | jq .

# Alice connects Stripe (Test Mode sk_test_...) and creates a bounded grant with cumulative budget_max:
# Max $50/charge, $150 total cumulative budget, max 5 calls, auto <= $25, step-up > $25
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"handle":"stripe-main","credential":{"type":"http_auth","provider":"stripe","origin":"https://api.stripe.com","auth":{"scheme":"bearer","token":"sk_test_replace_me"}}}' \
  http://127.0.0.1:8091/api/v1/accounts | jq .

EXPIRES=$(( $(date +%s) + 3600 ))
GRANT_ID=$(curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"agent_did\":\"$AGENT_DID\",\"credential_handle\":\"stripe-main\",\"op\":\"stripe.refund.create.v1\",\"target\":{\"max_amount_cents\":5000,\"currency\":\"usd\",\"step_up_above_cents\":2500},\"limit_calls\":5,\"budget_max\":15000,\"expires_at\":$EXPIRES,\"step_up\":false,\"approval_ttl\":600}" \
  http://127.0.0.1:8091/api/v1/grants | jq -r .id)
```

## 3. Invoke over strict A2A `v1.0.0` JSON-RPC (`POST /a2a`)

```sh
BODY=$(cat <<EOF
{"jsonrpc":"2.0","id":"rpc-1","method":"SendMessage","params":{"message":{"messageId":"msg-1","role":"ROLE_USER","parts":[{"mediaType":"application/json","data":{"wallet_did":"$WALLET_DID","request_id":"req-refund-001","action":"invoke","op":"stripe.refund.create.v1","grant_id":"$GRANT_ID","args":{"charge":"ch_test_123","amount_cents":1850,"currency":"usd","reason":"requested_by_customer"}}}]}}}
EOF
)
PROOF=$(printf '%s' "$BODY" | "$SIGNET" --dir ./bob sign-request --wallet "$WALLET_DID")

curl -s -X POST \
  -H "Content-Type: application/a2a+json" \
  -H "A2A-Version: 1.0" \
  -H "Authorization: SignetProof $PROOF" \
  -d "$BODY" http://127.0.0.1:8090/a2a | jq .
```

When a call triggers `TASK_STATE_AUTH_REQUIRED` (either JIT grant or `$42.00 > $25.00` step-up), Alice approves (optionally narrowing limits) via `POST /api/v1/tasks/{task_id}/approve`, while Bob streams completion via A2A `SubscribeToTask` or polls via `GetTask`.

## 4. Portability: export, handoff, service move & domain rename

```sh
# Planned handoff (fences source ./alice so it can no longer open)
"$SIGNET" --dir ./alice export ./handoff.signet --handoff
"$SIGNET" --dir ./alice-new restore ./handoff.signet --resume-handoff

# Case 5A: Service Host Move (same DID, new A2A service URL + rotated auth key)
"$SIGNET" --dir ./alice-new migrate-service --service-url https://new-box.example/a2a --rotate-key

# Case 5B: Portable Domain Rename (new DID, immutable wallet_scid, all grants preserved)
"$SIGNET" --dir ./alice-new migrate-domain \
  --new-address https://new-home.example \
  --service-url https://new-home.example/a2a \
  --rotate-key
```

## 5. Run live demo & verification suites

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
uv run --script scripts/verify-wire.py
python3 examples/finbrief/run.py --binary target/release/signet --mock-agent
```

Use the [FinBrief guide](../../examples/finbrief/README.md) to run the same workflow with a delegated HTTP signer and remote A2A peer agent.
