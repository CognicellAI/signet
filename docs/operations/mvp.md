# Run the Signet MVP

Signet runs as one process per wallet directory. The public listener serves MCP and the wallet's public DID history. The owner listener binds to loopback. The standalone signer uses a separate directory and retains its own authentication key.

## Start a wallet

Build the pinned application and run its tests. The CLI prompts for the passphrase on the terminal. For unattended use, pass `--passphrase-file` with an owner-only file. Store that passphrase separately from wallet backups.

```sh
cargo test --locked
cargo build --release --locked
SIGNET=./target/release/signet-core
"$SIGNET" --dir ./alice init --address https://wallet.example.org/alice
"$SIGNET" --dir ./alice serve --allowed-host wallet.example.org,localhost,127.0.0.1
```

Point the HTTPS reverse proxy for that hostname at port 8090. The history for this address is available at `/alice/did.jsonl`. Open the owner page at `http://127.0.0.1:8091/` and sign in with the local token in `alice/owner.token`. A restart creates a new token and session. For a remote installation, forward the loopback owner port over SSH.

## Enroll and call

1. Create a separate signer using `signet-core --dir ./agent init --address https://agent.example.org/worker --p256`. Serve its public `did.jsonl` at the corresponding HTTPS path. Keep `agent/wallet.age` with the agent host.
2. In the wallet owner page, enter the agent DID and create a challenge. Run `signet-core --dir ./agent enroll-proof --wallet "$WALLET_DID" --challenge "$CHALLENGE"`. Paste the proof into the enrollment form.
3. Connect a provider account. For S3, enter the storage endpoint, region and credentials. Under grants, choose the exact agent, account, bucket, key, lifetime, maximum calls, and approval mode. Copy the grant ID.
4. Initialize an MCP client and call `tools/list`. For an invocation, sign the same arguments that the client will send. Have the host put the resulting JWS in the `Signet-Intent` header on that single call.

```sh
printf '%s' '{"bucket":"my-bucket","key":"approved.txt"}' |
  "$SIGNET" --dir ./agent sign --wallet "$WALLET_DID" --grant "$GRANT_ID" --op s3.object.get.v1
```

A step-up call waits for owner approval until the intent expires. The owner can compare its arguments and grant, then approve that request. A successful S3 response contains a short-lived bearer URL. The authorized host redeems it directly. A GitHub response contains the provider’s comment ID. Keep JWS strings, credentials and bearer URLs out of application logs. See the [wire profile](../contracts/mvp-v1.md) for the precise bounds.

## Back up or move

For recovery, stop the process and run `signet-core --dir ./alice export ./backup.age`. Restore into a new directory with `signet-core --dir ./recovered restore ./backup.age`. Review the restored accounts and create fresh grants.

For a current, planned same-hostname transfer, stop the wallet, run `signet-core --dir ./alice export ./move.age --handoff`, then move the encrypted bundle to the destination. Run `signet-core --dir ./alice-new restore ./move.age --resume-handoff` and point the same TLS hostname at the destination. The source refuses to serve after the handoff. Safeguard old disk images and the original passphrase. For ambiguous freshness, use ordinary recovery.

## Repeat the independent acceptance checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/verify-wire.py
docker build -t signet-core:mvp-local .
python3 scripts/accept-s3.py --endpoint http://127.0.0.1:9000 --image signet-core:mvp-local
```

The S3 check needs the AWS CLI, a disposable S3-compatible account in `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and its endpoint. It creates and removes its own bucket and object. It tests the public MCP interface, endpoint-bound DID proof, target confinement, replay, revocation, disaster recovery, and a planned move from the native host to the Linux container. The optional Python signature check uses the `cryptography` package. See the [milestone evidence](acceptance.md) for live and deferred checks.
