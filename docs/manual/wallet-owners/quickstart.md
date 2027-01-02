---
title: Run the local download demo
---

An agent asks for three download links to one report. You’ll allow two. What happens if the agent tries to use one of those requests for the payroll file?

You can try this on your own machine with Python 3 and Signet. You don’t need an AWS or Signet Cloud account.

Want a zero-install preview first? Try the [browser playground](../playground-guide.md) to inspect a refund manifest, test a policy rule, and walk through an approval right in your browser.

## 1. Install `signet`

For the demo, [get the example files](../source-walkthroughs.md#get-the-example-files) even if you use a prebuilt binary. With Rust and Cargo installed, run these commands from the checkout. Keep this terminal open. The change to `PATH` lasts for this session.

```sh
cargo build --release --locked --bin signet
export PATH="$PWD/target/release:$PATH"
```

Or install a prebuilt release binary for Apple silicon Mac or Ubuntu 24.04 x86-64:

<details>
<summary>Download a prebuilt binary (Mac or Linux)</summary>

Choose a [Signet release](https://github.com/CognicellAI/signet/releases) that includes your platform archive and `SHA256SUMS`. In your terminal, set `export SIGNET_TAG=YOUR_TAG`, replacing `YOUR_TAG` with the exact tag, including its leading `v`. The installer fetches both files from that release.

```sh
(
  set -eu
  : "${SIGNET_TAG:?Set SIGNET_TAG to the full release tag first}"
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) asset=signet-macos-arm64.tar.gz ;;
    Linux-x86_64) asset=signet-linux-x86_64.tar.gz ;;
    *) echo "This release supports Apple silicon and Linux x86-64." >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  base=https://github.com/CognicellAI/signet/releases/download/$SIGNET_TAG
  curl -fsSLO "$base/$asset"
  curl -fsSLO "$base/SHA256SUMS"
  awk -v file="$asset" '$2 == file { print; found++ } END { exit found != 1 }' SHA256SUMS > selected.sha256
  shasum -a 256 -c selected.sha256
  tar -xzf "$asset" signet
  mkdir -p "$HOME/.local/bin"
  install -m 755 signet "$HOME/.local/bin/signet"
  "$HOME/.local/bin/signet" --version
)
```

Add `~/.local/bin` to your `PATH` if it isn’t already. The Mac build is not Apple-notarized.

</details>

## 2. Run the local demo

Run this from a Signet checkout. The script needs the reviewed S3 pack in `tests/fixtures/packs/s3`. If you keep that pack elsewhere, set `SIGNET_S3_PACK` to its directory.

The demo creates two temporary identities with `--unprotected`, uses a dummy S3 key and cleans up on exit. The warnings about session authority are expected. Never supply real credentials to this demo.

```sh
SIGNET_BIN="$(command -v signet)" python3 website/static/examples/one-file.py
```

If the script can’t find Signet, run `command -v signet` in this terminal. If it can’t find the pack, check that `tests/fixtures/packs/s3/pack.json` exists relative to your current directory.

Both denials below look the same to the caller. The owner can look up the reason in wallet activity. The example omits the full signed URL.

Type `y` when Signet asks whether to narrow the request from 3 links to 2. Watch what happens to the second link after the agent asks for the wrong file.

```text
Agent:  May I get 3 download links for demo-reports/report.csv?
Wallet: Paused — waiting for owner approval.
Narrow to 2 links for report.csv and allow the second without a prompt? [y/N] y

Wallet: Approved and narrowed (2 calls, report.csv only).
        Link 1 of 2 (60s SigV4): https://s3.amazonaws.com/demo-reports/report.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&…
        (AWS secret key stays sealed in the wallet.)

Agent:  What about demo-reports/payroll.csv?
Wallet: Denied (HTTP 403) — policy_denied.

Agent:  Second link for report.csv?
Wallet: Link 2 of 2 issued (no prompt needed — within standing grant).

Agent:  One more link for report.csv?
Wallet: Denied (HTTP 403) — policy_denied (2-call grant spent).
```

The agent still got its second 60-second link for `report.csv`. Asking for `payroll.csv` failed because the file was outside the grant. The final request for the right file failed for a different reason. The agent had used both links.

The agent received signed links. The storage key stayed in the wallet.

## 3. Set up your real wallet

To keep a wallet and connect your own account, follow the [setup guide](setup.md).
