# Run Signet (Headless API-Driven Wallet)

Signet runs as one Rust process per wallet directory (`0700`). The public listener (`:8090`) serves `POST /v1/invoke`, `POST /v1/attempts/{id}/result`, dynamic `/mcp`, and the wallet’s public `did.jsonl`. The headless Owner Control API (`127.0.0.1:8091/api/v1`) binds exclusively to loopback and authenticates with `Authorization: Bearer <owner_token>`.

## 1. Build, test, and start a wallet

```sh
cargo test --locked
cargo build --release --locked
SIGNET=./target/release/signet-core

"$SIGNET" --dir ./alice init --address https://wallet.example.org/alice
"$SIGNET" --dir ./alice serve --allowed-host wallet.example.org,localhost,127.0.0.1
```

Read the generated loopback bearer token from `./alice/owner.token` (`0600`). Subscribe to real-time step-up events with `curl -N -H "Authorization: Bearer $(cat ./alice/owner.token)" http://127.0.0.1:8091/api/v1/events` or pass `--approval-webhook https://...` to `serve`.

## 2. Pair an external `did:webvh` agent and grant Stripe bounded refunds

```sh
TOKEN=$(cat ./alice/owner.token)
WALLET_DID=$(curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8091/api/v1/wallet | jq -r .wallet_did)

# Bob initializes an external P-256 did:webvh agent (with preRotation enabled)
AGENT_DID=$("$SIGNET" --dir ./bob init --address https://bob.example.org/support --p256)

# Alice issues a pairing challenge and enrolls Bob's signed proof
CHALLENGE=$(curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"did\":\"$AGENT_DID\"}" http://127.0.0.1:8091/api/v1/agents/challenges | jq -r .challenge)
PROOF=$("$SIGNET" --dir ./bob enroll-proof --wallet "$WALLET_DID" --challenge "$CHALLENGE")
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"proof\":\"$PROOF\"}" http://127.0.0.1:8091/api/v1/agents/enroll | jq .

# Alice connects her Stripe key (safe to test live with sk_test_...) and creates a bounded grant:
# Max $50.00 USD, max 3 calls, auto <= $25.00, one-tap step-up above $25.00 (10-minute approval window)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"handle":"stripe-main","credential":{"type":"stripe","api_key":"sk_test_replace_me"}}' \
  http://127.0.0.1:8091/api/v1/accounts | jq .

EXPIRES=$(( $(date +%s) + 3600 ))
GRANT_ID=$(curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"agent\":\"$AGENT_DID\",\"credential\":\"stripe-main\",\"op\":\"stripe.refund.create.v1\",\"target\":{\"max_amount_cents\":5000,\"currency\":\"usd\",\"step_up_above_cents\":2500},\"expires\":$EXPIRES,\"limit\":3,\"step_up\":false,\"approval_ttl\":600}" \
  http://127.0.0.1:8091/api/v1/grants | jq -r .grant_id)
```

## 3. Invoke directly or wrap any MCP client in < 10 minutes

**Direct signed HTTP call (`POST /v1/invoke`):**
```sh
ARGS='{"charge":"ch_test_123","amount_cents":1850,"currency":"usd","reason":"requested_by_customer"}'
JWS=$(printf '%s' "$ARGS" | "$SIGNET" --dir ./bob sign --wallet "$WALLET_DID" --grant "$GRANT_ID" --op stripe.refund.create.v1)
curl -s -X POST -H "Content-Type: application/json" -H "Signet-Intent: $JWS" \
  -d "{\"op\":\"stripe.refund.create.v1\",\"args\":$ARGS}" http://127.0.0.1:8090/v1/invoke | jq .
```

**Drop-in local MCP signing proxy (`scripts/mcp-signing-proxy.py`):**
```sh
python3 scripts/mcp-signing-proxy.py --binary "$SIGNET" --dir ./bob --passphrase-file ./bob.pass \
  proxy --listen 127.0.0.1:8095 --upstream http://127.0.0.1:8090/mcp \
  --wallet "$WALLET_DID" --grant "stripe.refund.create.v1=$GRANT_ID"
```
Point any standard MCP client at `http://127.0.0.1:8095/mcp`—`initialize` and `tools/list` pass straight through, and every `tools/call` is signed automatically.

When a call triggers `step_up` (e.g., `$42.00` > `$25.00`), Alice approves it via `POST /api/v1/attempts/{attempt_id}/approve` and Bob’s agent retrieves the completed receipt via `POST /v1/attempts/{attempt_id}/result` signed with `"$SIGNET" --dir ./bob sign-attempt-query`.

## 4. Back up, move, and run acceptance suites

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/verify-wire.py
python3 -m unittest tests/test_kennel_acceptance.py
```

- **S3 + transfer acceptance:** `python3 scripts/accept-s3.py --endpoint http://127.0.0.1:9000`
- **Live Stripe Test Mode acceptance:** `STRIPE_TEST_SECRET_KEY=sk_test_... python3 scripts/accept-stripe.py`
