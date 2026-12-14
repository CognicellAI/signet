---
title: Quickstart
sidebar_label: Quickstart
---

See Signet enforce bounded delegation in a couple of short steps — no cloud account required.

Want a zero-install preview first? Try the [browser playground](../playground-guide.md) to inspect a refund manifest, test a policy rule, and walk through an approval right in your browser.

## 1. Install `signet`

If you have Rust installed, build the single binary from a checkout and put it on your `PATH`:

```sh
cargo build --release --locked --bin signet
export PATH="$PWD/target/release:$PATH"
```

**RC2 requires a fresh test directory for wallets created with incompatible schemas.** Keep the old wallet intact.

Alternatively, install a prebuilt release binary for Apple silicon Mac or Ubuntu 24.04 x86-64:

<details>
<summary>Download prebuilt v0.3.0-rc.2 binary (Mac or Linux)</summary>

```sh
(
  set -eu
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) asset=signet-macos-arm64.tar.gz ;;
    Linux-x86_64) asset=signet-linux-x86_64.tar.gz ;;
    *) echo "This release supports Apple silicon and Linux x86-64." >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  base=https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.2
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

Add `~/.local/bin` to your `PATH` if it isn’t already. [Apple silicon](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.2/signet-macos-arm64.tar.gz) · [Linux x86-64](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.2/signet-linux-x86_64.tar.gz) · [Checksums](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.2/SHA256SUMS). The Mac build is not Apple-notarized.

</details>

## 2. Run the local demo

With Python 3 installed, download and run the self-contained demo script. It starts a temporary Signet wallet and a disposable agent with a test S3 key — no AWS account needed, and it cleans up on exit.

```sh
curl -fsSLO https://cognicellai.github.io/signet/examples/one-file.py
python3 one-file.py
```

*(Optional checksum check before running: `echo "df6b0e4304171c945a66c3fac641e52f3ad186f8b41e77e25cf0172eab1416ce  one-file.py" | shasum -a 256 -c -` · [Read the script](https://cognicellai.github.io/signet/examples/one-file.py))*

Type `y` when Signet asks whether to narrow the agent’s request from 3 links to 2. Watch four things happen in sequence:

```text
Agent:  May I get 3 download links for demo-reports/report.csv?
Wallet: Paused — waiting for owner approval.
Narrow to 2 links for report.csv only? [y/N] y

Wallet: Approved and narrowed (2 calls, report.csv only).
        Link 1 of 2 (60s SigV4): https://s3.amazonaws.com/demo-reports/report.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&…
        (AWS secret key stays sealed in the wallet.)

Agent:  What about demo-reports/payroll.csv?
Wallet: Denied (HTTP 403) — target outside grant.

Agent:  Second link for report.csv?
Wallet: Link 2 of 2 issued (no prompt needed — within standing grant).

Agent:  One more link for report.csv?
Wallet: Denied (HTTP 403) — grant_quota_exhausted (2-call grant spent).
```

Your storage secret never left the wallet: the agent received two 60-second signed links for `report.csv`, was blocked from touching `payroll.csv`, and was cut off the moment its quota ran out.

## 3. Set up your real wallet

Ready to seal a real credential and connect an agent you actually use? Continue to the **[Setup guide](setup.md)**.
