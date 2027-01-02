# Package and host a wallet

These packaging examples need a fresh check against your deployment. Rehearse with a disposable wallet before using owner data.

Use a stable HTTPS name for the wallet DID. Keep the wallet directory, passphrase, and owner session on an owner-controlled machine.

The public edge forwards only the A2A endpoint, Agent Card, DID document, and DID history. The recipes below support a root-domain wallet. See the [exposure guide](expose-wallet.md) for independent identity and firewall checks.

## First run (foreground)

Install Signet, curl 8.4 or newer, and Python 3, then create a private passphrase file and run the launcher in a foreground terminal. The wallet directory must be new. Keep an independent copy of the passphrase.

~~~sh
umask 077
openssl rand -base64 32 > wallet-passphrase
signet wallet generate-owner-key --private-out signer.jwk --public-out owner.json
scripts/first-run.sh --owner-key ./owner.json --domain wallet.example.org --expose caddy \
  --dir ./wallet-state --passphrase-file ./wallet-passphrase
~~~

`--expose caddy` needs DNS pointing at this host, inbound TCP 80 and 443, and Caddy installed.

For a named Cloudflare Tunnel, set its public hostname to the wallet host, route it to `http://127.0.0.1:8090`, preserve the public Host header, set `TUNNEL_TOKEN_FILE` to a private file, and use `--expose cloudflared`.

For Tailscale, authenticate the node, enable Funnel and HTTPS for it, then pass its exact stable Funnel hostname and `--expose tailscale`.

Both tunnel routes connect the tunnel directly to the wallet listener; no reverse proxy is required. An ephemeral tunnel name is unsuitable for a persistent wallet DID.

The launcher verifies that the public history matches local history, the wallet signature binds the card to the advertised endpoint, and the owner path returns 404. The wallet listener itself serves only the public routes (`/a2a` and the three discovery documents) and returns 404 for everything else, including `/api/v1/*`. Stop with Ctrl-C. Restart with the same arguments and `--existing`. From a paired second machine run the discovery check in the exposure guide and confirm port 8091 is unreachable. These checks establish different properties.

## Homebrew

Use the local tap instructions in `packaging/homebrew/README.md` and run `brew install --build-from-source signet/local/signet` plus `brew test signet/local/signet`. The formula installs a checksum-pinned upstream build and the launcher under `libexec`; keep this checkout for `signet-first-run` hosting runs.

## Containers

**Compose.** Set `PUBLIC_HOST`, `WALLET_DIR` (a stopped initialized wallet), `PASSPHRASE_FILE` and `SIGNET_IMAGE` (immutable reference for your CPU architecture). The wallet runs as UID 65532 and needs private read/write access to the wallet plus read access to the mode-0600 passphrase. For Tailscale supply `TS_HOSTNAME` and `TS_AUTHKEY_FILE`; for Cloudflare supply `TUNNEL_TOKEN_FILE`. Choose exactly one overlay.

~~~sh
docker compose -f packaging/sidecars/compose.yaml \
  -f packaging/sidecars/caddy/compose.yaml up
~~~

**Kubernetes.** Download the Helm chart from your chosen [Signet release](https://github.com/CognicellAI/signet/releases) and verify it against the release checksums. The release package pins the wallet image digest. If you use `packaging/helm/signet` from source instead, supply the immutable image reference with `--set-string image="$IMAGE"`.

The chart initializes one wallet on a persistent volume. It refuses to initialize over existing state. For a new wallet on the source chart, include the public enrollment document from the first-run example alongside the passphrase.

Keep `signer.jwk` on the trusted signing machine, outside the cluster. Changing the Secret does not rotate an existing owner. Use encrypted storage. Pod access grants local owner-plane access; restrict exec, sidecar injection, and Secret/PVC reads accordingly. The chart requests `fsGroupChangePolicy: OnRootMismatch` to preserve the wallet directory's owner-only permissions across restarts. Confirm your storage driver honors this policy and preserves mode 0700.

~~~sh
kubectl create secret generic wallet-pass --from-file=passphrase=./wallet-passphrase --from-file=owner.json=./owner.json
helm upgrade --install wallet packaging/helm/signet --set-string image="$IMAGE" \
  --set publicHost=wallet.example.org --set passphraseSecret=wallet-pass
~~~

For `exposure=ingress` (default) the ClusterIP Service exposes a filtered HTTP port to an HTTPS ingress that preserves Host and streams SSE; `exposure=caddy` instead publishes TCP 443 for automatic TLS via `tlsServiceType`.

For tunnels, choose a sidecar profile with `-f packaging/sidecars/<route>/helm-values.yaml`, create a separate Secret with a `token` key, set `tunnelSecret`, and point the named tunnel origin at `http://127.0.0.1:8090`.

The published default wallet image supports amd64; on other architectures build the repository Dockerfile and set `image` to the resulting immutable reference. Run the chart smoke check only in a disposable cluster.

## Backup, upgrade, and recovery

| Deployment | Stop and export |
|---|---|
| Foreground, brew | Stop the launcher or service. Run `signet --dir WALLET --passphrase-file PRIVATE_FILE export NEW_BACKUP`. |
| Compose | Stop the stack. Export its mounted wallet using the same binary version, owner UID, and private passphrase. |
| Helm | Scale the StatefulSet to zero and wait for the wallet pod to terminate. Mount the PVC and secret in a single offline maintenance pod, copy the passphrase into a private 0600 file, and export to a separate backup volume. Remove the maintenance pod before scaling back to one. |

Take a stopped-wallet export before changing the executable, chart, or image digest. Preserve the data volume and hostname. After upgrade repeat signed discovery and an allowed and denied invocation.

A Helm rollback restores manifests; it cannot reverse a state migration. If the previous binary cannot consume current state, stop the service and restore the compatible backup into a new directory that does not yet exist.

For an intentional handoff, use the wallet's explicit handoff workflow, rotate credentials where required, and verify that active and revoked grants have the expected behavior on the destination and that the source is retired. Do not run two copies of an authority-bearing wallet.
