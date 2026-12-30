#!/usr/bin/env bash
# Run only against a disposable test cluster. Each run owns a fresh namespace.
set -euo pipefail
image=${1:?Supply the image loaded into the disposable cluster}
ns="signet-test-$(date +%s)-$$"
tmp=$(mktemp -d)
forward=
cleanup() {
  if [[ -n $forward ]]; then kill "$forward" 2>/dev/null || :; fi
  kubectl delete namespace "$ns" --wait=false >/dev/null || :
  rm -rf "$tmp"
}
trap cleanup EXIT
kubectl create namespace "$ns"
openssl rand -base64 32 > "$tmp/passphrase"
# Generate a disposable signer outside the cluster. Export only its public enrollment.
docker run --rm --network none --entrypoint /bin/sh "$image" -ec '
  signet wallet generate-owner-key --private-out /tmp/signer.jwk --public-out /tmp/owner.json >/dev/null
  cat /tmp/owner.json
' > "$tmp/owner.json"
kubectl -n "$ns" create secret generic wallet-pass --from-file=passphrase="$tmp/passphrase" \
  --from-file=owner.json="$tmp/owner.json"
args=(--set publicHost=wallet.example.org --set passphraseSecret=wallet-pass --set-string "image=$image")
helm lint packaging/helm/signet "${args[@]}"
helm upgrade --install wallet packaging/helm/signet -n "$ns" "${args[@]}" --wait --timeout 5m
probe() {
  kubectl -n "$ns" port-forward --address 127.0.0.1 service/wallet :80 > "$tmp/forward" 2>&1 &
  forward=$!
  for i in {1..30}; do grep -q 'Forwarding from' "$tmp/forward" && break; sleep 1; done
  port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\).*/\1/p' "$tmp/forward" | head -1)
  test -n "$port"
  curl -fsS -H 'Host: wallet.example.org' "http://127.0.0.1:$port/.well-known/did.jsonl" > "$tmp/history"
  test -s "$tmp/history"
  curl -fsS -H 'Host: wallet.example.org' "http://127.0.0.1:$port/.well-known/agent-card.json" > "$tmp/card"
  test -s "$tmp/card"
  test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: other.example.org' "http://127.0.0.1:$port/.well-known/agent-card.json")" = 404
  test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: wallet.example.org' "http://127.0.0.1:$port/api/v1/wallet")" = 404
  kill "$forward"
  wait "$forward" || :
  forward=
}
probe
cp "$tmp/history" "$tmp/original"
kubectl -n "$ns" delete pod wallet-0 --wait=true
kubectl -n "$ns" rollout status statefulset/wallet --timeout=3m
probe
cmp "$tmp/history" "$tmp/original"
helm upgrade wallet packaging/helm/signet -n "$ns" "${args[@]}" --set proxyImage=docker.io/library/caddy:2.11.9-alpine --wait --timeout 5m
kubectl -n "$ns" rollout status statefulset/wallet --timeout=3m
probe
cmp "$tmp/history" "$tmp/original"
helm rollback wallet 1 -n "$ns" --wait --timeout 5m
kubectl -n "$ns" rollout status statefulset/wallet --timeout=3m
probe
cmp "$tmp/history" "$tmp/original"
