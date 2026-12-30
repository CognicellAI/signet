#!/bin/sh
# Launch a new root-domain wallet and expose it over public HTTPS.
# caddy: Caddy fronts TLS on this host. tailscale/cloudflared: the tunnel
# connects directly to the wallet listener (no reverse proxy).
set -eu
mode=new
exposure=caddy
host=
wallet=
pass=
usage() {
  echo "Usage: $0 [--existing | --owner-key FILE] --domain HOST --dir WALLET_DIR --passphrase-file FILE [--expose caddy|tailscale|cloudflared]" >&2
  exit 2
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --owner-key) [ "$#" -ge 2 ] || usage; owner_key=$2; shift 2 ;;
    --existing) mode=existing; shift ;;
    --domain) [ "$#" -ge 2 ] || usage; host=$2; shift 2 ;;
    --dir) [ "$#" -ge 2 ] || usage; wallet=$2; shift 2 ;;
    --passphrase-file) [ "$#" -ge 2 ] || usage; pass=$2; shift 2 ;;
    --expose) [ "$#" -ge 2 ] || usage; exposure=$2; shift 2 ;;
    --*) usage ;;
    *) [ "$#" -eq 3 ] && [ -z "$host$wallet$pass" ] || usage
       host=$1; wallet=$2; pass=$3; shift 3 ;;
  esac
done
[ -n "$host" ] && [ -n "$wallet" ] && [ -n "$pass" ] || usage
case "$exposure" in
  caddy) ;;
  tailscale) command -v tailscale >/dev/null || { echo 'Install and authenticate Tailscale first' >&2; exit 1; } ;;
  cloudflared) command -v cloudflared >/dev/null && [ -s "${TUNNEL_TOKEN_FILE:-}" ] || { echo 'Set TUNNEL_TOKEN_FILE to the named tunnel token file and install cloudflared' >&2; exit 1; } ;;
  *) usage ;;
esac
case "$host" in
  ''|*[!a-zA-Z0-9.-]*|.*|*..*|*.) echo 'Expected a public DNS hostname' >&2; exit 2 ;;
esac
case "$host" in *.*) ;; *) echo 'Expected a fully qualified DNS hostname' >&2; exit 2 ;; esac
for command in signet curl python3; do command -v "$command" >/dev/null || { echo "Missing $command" >&2; exit 1; }; done
curl --version | python3 -c 'import sys; v=sys.stdin.readline().split()[1].split("."); sys.exit(0 if tuple(map(int, v[:2])) >= (8, 4) else "curl 8.4 or later is required for streaming response limits")'
[ -f "$pass" ] || { echo 'Passphrase file not found' >&2; exit 1; }
if [ "$mode" = new ]; then
  [ ! -e "$wallet" ] || { echo 'Wallet directory already exists; use --existing to restart it' >&2; exit 1; }
else
  [ -f "$wallet/did.jsonl" ] || { echo 'Existing wallet history not found' >&2; exit 1; }
  python3 - "$wallet/did.jsonl" "$host" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as history:
        entries = [json.loads(line) for line in history if line.strip()]
    state = entries[-1]["state"]
    expected = "https://" + sys.argv[2] + "/a2a"
    did = state["id"].split(":")
    if len(did) != 4 or did[:2] != ["did", "webvh"] or did[3] != sys.argv[2] or not any(
        s.get("type") == "A2AAgent" and s.get("serviceEndpoint") == expected
        for s in state.get("service", [])
    ):
        raise ValueError("host mismatch")
except (OSError, ValueError, KeyError, IndexError, TypeError):
    sys.exit("Existing DID history does not match this host and A2A endpoint; use the migration runbook")
PY
fi
umask 077
state=$(mktemp -d)
wallet_pid=
edge_pid=
tunnel_pid=
cleanup() {
  [ -z "$tunnel_pid" ] || kill "$tunnel_pid" 2>/dev/null || :
  [ -z "$wallet_pid" ] || kill "$wallet_pid" 2>/dev/null || :
  [ -z "$edge_pid" ] || kill "$edge_pid" 2>/dev/null || :
  rm -rf "$state"
}
trap cleanup EXIT
trap 'exit 1' HUP TERM
trap 'exit 130' INT
if [ "$exposure" = caddy ]; then
  cat > "$state/Caddyfile" <<CADDY
{
    admin off
}
$host {
    @public path /a2a /.well-known/did.json /.well-known/did.jsonl /.well-known/agent-card.json
    handle @public {
        reverse_proxy 127.0.0.1:8090 {
            header_up Host $host
            flush_interval -1
        }
    }
    handle {
        respond 404
    }
}
CADDY
  caddy validate --config "$state/Caddyfile" --adapter caddyfile
fi
if [ "$mode" = new ]; then
  [ -n "${owner_key:-}" ] || usage
  signet --dir "$wallet" --passphrase-file "$pass" wallet create --owner-key "$owner_key" --address "https://$host" --service-url "https://$host/a2a"
fi
signet --dir "$wallet" --passphrase-file "$pass" wallet start --listen 127.0.0.1:8090 --owner 127.0.0.1:8091 --public-url "https://$host" --allowed-host "$host,127.0.0.1:8090" &
wallet_pid=$!
case "$exposure" in
  caddy)
    caddy run --config "$state/Caddyfile" --adapter caddyfile &
    edge_pid=$!
    ;;
  tailscale)
    tailscale funnel --yes --https=443 http://127.0.0.1:8090 & tunnel_pid=$!
    ;;
  cloudflared)
    cloudflared tunnel --no-autoupdate run --token-file "$TUNNEL_TOKEN_FILE" --url http://127.0.0.1:8090 & tunnel_pid=$!
    ;;
esac
healthy() {
  kill -0 "$wallet_pid" 2>/dev/null &&
    { [ -z "$edge_pid" ] || kill -0 "$edge_pid" 2>/dev/null; } &&
    { [ -z "$tunnel_pid" ] || kill -0 "$tunnel_pid" 2>/dev/null; }
}
echo 'Waiting for public HTTPS discovery...' >&2
attempt=0
until [ "$attempt" -ge 30 ]; do
  healthy || { echo 'A hosting process exited' >&2; exit 1; }
  status=$(curl --silent --max-filesize 262144 --max-time 5 -o "$state/card" -w '%{http_code}' "https://$host/.well-known/agent-card.json" || :)
  if [ "$status" = 200 ]; then break; fi
  attempt=$((attempt + 1))
  sleep 2
done
[ "$attempt" -lt 30 ] || { echo 'Public HTTPS did not become ready' >&2; exit 1; }
for path in /.well-known/did.json /.well-known/did.jsonl; do
  case "$path" in *.jsonl) output="$state/history" ;; *) output="$state/document" ;; esac
  status=$(curl --silent --show-error --max-filesize 262144 --max-time 10 -o "$output" -w '%{http_code}' "https://$host$path")
  [ "$status" = 200 ] || { echo "Public discovery check failed for $path" >&2; exit 1; }
done
status=$(curl --silent --show-error --max-filesize 262144 --max-time 10 -o /dev/null -w '%{http_code}' "https://$host/api/v1/wallet")
[ "$status" = 404 ] || { echo 'Public owner API check failed' >&2; exit 1; }
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python3 "$script_dir/verify-hosting.py" "$wallet/did.jsonl" "$state/history" "$state/card" "$host"
echo 'Public history and signed card verified; the owner API path returned 404.' >&2
echo 'Run scripts/expose-check.py and external firewall checks from a paired second machine.' >&2
echo 'Hosting is active in this terminal; Ctrl-C stops all processes.' >&2
while healthy; do
  sleep 2
done
echo 'A hosting process exited; stopping the other processes' >&2
exit 1
