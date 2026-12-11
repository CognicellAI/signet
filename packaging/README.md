# Packaging

First-class deployment artifacts for running a public Signet wallet. Everything
here consumes only the released `signet` CLI (`init`, `serve`, `export`,
`restore --handoff`) and the loopback listeners (`:8090` public, `:8091` owner);
none of it adds authority or dependencies to the binary itself.

| Path | Deliverable | Use it for |
|---|---|---|
| [`homebrew/`](homebrew/) | Local-tap formula + release formula generator | macOS install from a checksum-pinned upstream build |
| [`sidecars/`](sidecars/) | Compose base + Caddy / Tailscale / Cloudflare overlays | Any Linux server or VPS with Docker |
| [`helm/signet/`](helm/signet/) | Single-replica StatefulSet chart | Kubernetes pilots and VPC teams |
| [`tests/`](tests/) | Helm smoke (kind), host acceptance, Caddy smoke | CI and disposable-cluster verification |

`scripts/first-run.sh` + `scripts/verify-hosting.py` are the foreground
launcher used by the [hosting guide](../docs/manual/field-guides/hosting-packaged.md):
bring up a public wallet, then verify public history, signed card, and that the
owner API never leaks to the public origin.

Release tags (`v*`) build Linux and macOS tarballs containing the binaries, the
launcher scripts, and a generated Homebrew formula, with build-provenance
attestations. Verify with the published `SHA256SUMS` before distributing.
