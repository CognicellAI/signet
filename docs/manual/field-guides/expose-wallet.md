---
title: Reach a wallet over public HTTPS
---

**Before you begin** Use the guide, scripts and binary from the same checkout. Live acceptance on all three paths is pending.

You need two machines, a disposable wallet directory, Rust with Cargo, Python 3.11 or later, `curl`, and `jq`. Run the commands from the Signet checkout.

The owner machine keeps `wallet.age` and `owner.token`. The caller machine keeps its own private signing identity. Copy the wallet DID to the caller over an authenticated channel.

## 1. Choose one HTTPS route

You’ll test the connection from both sides. The caller should be able to verify the wallet’s identity over HTTPS. The owner controls must remain unreachable from that same public address.

All three routes forward to `127.0.0.1:8090` on the wallet machine. Run the chosen tunnel or proxy on that machine so both Signet listeners can stay on loopback. The Agent Card, DID history and `POST /a2a` use the public origin. The owner API stays on `127.0.0.1:8091`.

### Cloudflare Quick Tunnel

With `cloudflared` installed, start it in a dedicated terminal.

~~~sh
cloudflared tunnel --url http://127.0.0.1:8090
~~~

Copy the printed HTTPS origin into `public_url` below. The URL may return an error until Signet starts. Quick Tunnel names change when the tunnel is recreated and Quick Tunnels cannot carry SSE. This exercise uses JSON-RPC request/response and `GetTask`. Use a stable named tunnel for a wallet you intend to keep. [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

### Tailscale Funnel

On a node with Funnel enabled and HTTPS certificates approved, run:

~~~sh
tailscale funnel --bg 8090
tailscale funnel status
~~~

Use the displayed `https://node.tailnet-name.ts.net` origin as `public_url`. Funnel is internet-facing. Retain the node name for this test so the DID and certificate still resolve. [Tailscale Funnel CLI](https://tailscale.com/docs/reference/tailscale-cli/funnel)

### Caddy reverse proxy

Point a DNS name you control at the proxy host, allow inbound TCP 80 and 443, and install Caddy. Replace the example hostname in the Caddyfile. This example forwards only Signet's three public discovery resources and A2A.

~~~caddy
wallet.example.org {
	@signet path /a2a /.well-known/agent-card.json /.well-known/did.json /.well-known/did.jsonl
	handle @signet {
		reverse_proxy 127.0.0.1:8090 {
			header_up Host {http.request.host}
		}
	}
	handle {
		respond 404
	}
}
~~~

~~~sh
caddy validate --config Caddyfile --adapter caddyfile
caddy run --config Caddyfile --adapter caddyfile
~~~

Set `public_url` to `https://wallet.example.org` using your own hostname. Preserve `Authorization`, `Content-Type`, `A2A-Version`, the request path, and the raw body. Caddy forwards those request headers by default and sets the `X-Forwarded-*` headers. Signet validates the actual upstream `Host` header. [Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

## 2. Initialize the wallet and publish its DID history

On the wallet machine, set `public_url` to the origin you obtained above, with no trailing slash.

~~~sh
cargo build --locked --bin signet
core="$PWD/target/debug/signet"
umask 077
work=$(mktemp -d)
wallet="$work/wallet"
history="$work/history"
mkdir "$history"
public_url=https://your-public-host.example
public_host=$(printf '%s' "$public_url" | cut -d/ -f3)
"$core" wallet generate-owner-key --private-out "$work/owner.jwk" --public-out "$work/owner.json"
owner_cli() {
  "$core" --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 --owner-sign-key "$work/owner.jwk" "$@"
}
wallet_did=$("$core" --dir "$wallet" wallet create --owner-key "$work/owner.json" \
  --address "$public_url" --service-url "$public_url/a2a")
printf '%s\n' "$wallet_did"
~~~

Keep this shell for owner commands. The `owner_cli` function signs changes with the private key. Keep that file on the owner machine. In a second terminal at the same checkout, set `work` to the path printed below, then start the wallet in the foreground.

~~~sh
# Owner shell
echo "$work"
~~~

~~~sh
# Second terminal
work=/replace/with/printed/path
core="$PWD/target/debug/signet"
wallet="$work/wallet"
history="$work/history"
public_url=https://your-public-host.example
public_host=$(printf '%s' "$public_url" | cut -d/ -f3)
~~~

~~~sh
"$core" --dir "$wallet" wallet start \
  --listen 127.0.0.1:8090 \
  --owner 127.0.0.1:8091 \
  --public-url "$public_url" \
  --allowed-host "$public_host,127.0.0.1:8090" \
  --history-dir "$history"
~~~

Back in the owner shell, skip this block if you’re following a provider guide. For the tunnel exercise, review the local S3 fixture and connect dummy keys. They have no AWS authority.

~~~sh
owner_cli pack install tests/fixtures/packs/s3 --allow-unsigned
printf '%s\n' '{"type":"sigv4","provider":"s3","service":"s3","region":"us-east-1","endpoint":"https://s3.amazonaws.com","access_key":"dummy-field-guide","secret_key":"dummy-field-guide-secret"}' > "$work/dummy.json"
owner_cli account connect tunnel-demo --file "$work/dummy.json"
~~~

With standard HTTPS, use `wallet.example.org` in the allowlist without `:443`. A `403 disallowed Host header` means the proxy forwarded a different authority. Add a port only when you intend to require it on that authority.

With the root-domain DID used above, Signet serves its public history at `$public_url/.well-known/did.jsonl`. You can instead use a static HTTPS host you control as `wallet create --address` and publish the exact `$wallet/did.jsonl` there. Use `/.well-known/did.jsonl` at the root or `/your/did/path/did.jsonl` for a path-based DID. Keep `--service-url` at the public wallet `/a2a` URL. The DID history and signed Agent Card must agree on that URL. The caller needs public wallet identity history for the public exposure check.

The `--history-dir` mirror supplies peer histories to the wallet without network resolution. Obtain a caller's history over an authenticated channel and name it with `signet --dir . history-name "$agent_did"`. Only copy public `did.jsonl` files there.

## 3. Pair from a second machine

On the caller machine, build the same source, install the SDK, and create a disposable signing identity. The example labels identify a test CLI session. Set `wallet_did` and `public_url` using the values received from the owner.

~~~sh
cargo build --locked --bin signet
core="$PWD/target/debug/signet"
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./sdk/python
umask 077
peer=$(mktemp -d)
printf 'Agent passphrase (at least 15 characters): ' >&2
stty -echo
IFS= read -r agent_passphrase
stty echo
printf '\n' >&2
printf '%s\n' "$agent_passphrase" > "$peer/pass"
unset agent_passphrase
agent_did=$("$core" --dir "$peer/agent" --passphrase-file "$peer/pass" wallet create --unprotected \
  --address https://field-agent.example)
printf '%s\n' "$agent_did"
wallet_did='paste the trusted wallet DID'
public_url=https://your-public-host.example
public_host=$(printf '%s' "$public_url" | cut -d/ -f3)

field() {
  python scripts/field_call.py --core "$core" --wallet "$wallet_did" \
    --endpoint "$public_url/a2a" --agent "$agent_did" \
    --agent-dir "$peer/agent" --agent-pass "$peer/pass" "$@"
}

field connect-start \
  --app-origin https://field-agent.example \
  --account-label field-guide \
  --callback-url https://field-agent.example/connect/callback > "$peer/connect.json"
~~~

Share only the agent DID, `$peer/agent/did.jsonl` and `$peer/connect.json` with the wallet owner via a trusted private channel. Keep the two terminals at hand. The signed Connect request and the returned proof each expire within two minutes. A CLI session carries its confirmation back as a file for this exercise.

On the wallet machine, save the received files as `$work/agent.did.jsonl` and `$work/connect.json`, and set `agent_did`. Then run:

~~~sh
name=$("$core" --dir . history-name "$agent_did")
cp "$work/agent.did.jsonl" "$history/$name"
owner_api=http://127.0.0.1:8091/api/v1

owner() {
  curl --fail-with-body -sS \
    -H "Authorization: Bearer $(cat "$wallet/owner.token")" \
    -H 'Content-Type: application/json' "$@"
}

owner -X POST --data-binary @"$work/connect.json" "$owner_api/connect/inspect"
~~~

Check that the result shows the expected DID, origin and account label. Then confirm pairing and return `$work/confirmation.json` privately to the caller.

~~~sh
owner_cli agent pair --request "$work/connect.json" --out "$work/confirmation.json"
~~~

On the caller machine, save that file as `$peer/confirmation.json` and verify its session binding before invoking.

~~~sh
field connect-check --request "$peer/connect.json" --confirmation "$peer/confirmation.json"
rm "$peer/connect.json" "$peer/confirmation.json"
~~~

## 4. Verify the public route and approve one invocation

Switch to the caller machine. Test the public route from there so a working local connection on the owner’s machine can’t mask a routing problem.

~~~sh
"$core" --dir . inspect-discovery-peer --wallet "$wallet_did" --endpoint "$public_url/a2a" >/dev/null
python scripts/expose-check.py --core "$core" --wallet "$wallet_did" \
  --endpoint "$public_url/a2a" --agent "$agent_did" \
  --agent-dir "$peer/agent" --agent-pass "$peer/pass"
~~~

The script checks HTTPS reachability, validates the history and signed card against the selected endpoint with `inspect-discovery-peer`, and sends a signed `GetExtendedAgentCard`. An empty listing is valid for a newly paired agent. Also confirm that the public host has no owner route and that TCP 8091 is inaccessible on any directly reachable wallet host address. For a tunnel, check the wallet machine itself as well, since the public hostname belongs to the tunnel service.

~~~sh
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' \
  "$public_url/api/v1/wallet"
curl --connect-timeout 3 --max-time 5 "http://$public_host:8091/api/v1/wallet"
~~~

Expect no owner endpoint at the public origin and no HTTP response from port 8091. A timeout alone does not prove the owner listener is configured correctly. On the wallet machine, inspect listening sockets with `lsof -nP -iTCP:8091 -sTCP:LISTEN` or `ss -lnt 'sport = :8091'`. Expect only `127.0.0.1:8091`.

To test an approved invocation without a provider account, use the dummy S3 handle from step 2. Submit this from the caller:

~~~sh
field invoke --op s3.presign.get.v1 --request-id tunnel-demo-1 \
  --args '{"bucket":"field-guide-example","key":"hello.txt"}' \
  --jit '{"reason":"Verify remote approval","requested_budget_max":null,"requested_limit":1,"requested_ttl_secs":300}'
~~~

Expect `TASK_STATE_AUTH_REQUIRED`. On the owner machine, read the pending task and approve after checking the DID, bucket, key and expiry. Replace the task ID with the value from the caller.

~~~sh
owner "$owner_api/tasks?state=TASK_STATE_AUTH_REQUIRED"
task_id='paste the pending task ID'
# Match the task ID and select tunnel-demo after checking the requested limits.
owner_cli approval watch
~~~

On the caller machine run `field task "$task_id" | jq 'del(.artifact.presigned_url)'`. Expect `TASK_STATE_COMPLETED`, `method: GET` and a TTL no greater than 60 seconds. The URL demonstrates signing only. Continue with [GitHub](github-issues.md), [Linear](linear-issues.md), or [Stripe Test Mode](stripe-refunds.md) to exercise a provider.

For a gateway in the caller’s path, run the gateway conformance harness (`scripts/gateway-check.py`) for the direct control, route configuration, and proof-authentication result.

## Teardown

Stop the wallet and Cloudflare or Caddy with Ctrl+C. For Tailscale, run `tailscale funnel 8090 off` and check `tailscale funnel status`. Remove any test-only DNS or static history publication you created. Remove the disposable wallet and caller directories after you finish the exercises. Confirm Agent Card access fails from the caller machine.
