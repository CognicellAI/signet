# Caddy public hosting

`scripts/first-run.sh HOST WALLET_DIR PASSPHRASE_FILE` initializes a new root-domain wallet and starts Signet and Caddy in the foreground. Install the `signet` binary, Caddy, curl 8.4 or later, and Python 3 first. Point the public DNS name at this machine and allow inbound TCP 80 and 443 for Caddy's HTTPS certificate. Keep the passphrase file private and back up the wallet using the documented export procedure. The script refuses to reuse an existing wallet directory unless `--existing` is specified. See the [exposure guide](../../docs/manual/field-guides/expose-wallet.md) for other deployment paths.

Both Signet listeners bind loopback; Caddy forwards only discovery and `/a2a`, preserving the Host and streaming responses. It does not expose the owner API. The script compares the fetched DID history byte-for-byte with the local wallet, verifies the signed card and its A2A endpoint with `signet verify-wallet`, and checks that the public owner path returns 404. These checks do **not** prove A2A streaming or test firewall reachability of port 8091 from another network. Complete the paired second-machine `scripts/expose-check.py` and negative port checks in the exposure guide before relying on the deployment. Live public-host acceptance remains pending. Caddy is an optional HTTPS sidecar, not a Signet dependency.

For a source installation pinned to this documented baseline (requires Rust/Cargo and git):

```sh
cargo install --locked --git https://github.com/CognicellAI/signet.git \
  --rev 4774e5830ab1dcfc4819e0dfe79018e49bf9ee23 --bin signet
```

To restart the same wallet and identity after stopping the foreground session, use the original hostname:

```sh
scripts/first-run.sh --existing wallet.example.org ~/.signet/wallet ~/.signet/passphrase
```

Do not use `--existing` to rename or move a wallet: use the migration commands and portability runbooks, then verify the DID history and signed card with a paired caller. The restart checks the last local history state for the original root-domain DID and A2A endpoint; it does not verify the history signatures.

Run the script from a checkout containing this packaging change. A local loopback-only check using Homebrew Caddy 2.11.9 with an internal TLS certificate returned 200 for all three discovery routes and 404 for `/api/v1/wallet`; public TLS, signed A2A, and external firewall checks remain pending.
