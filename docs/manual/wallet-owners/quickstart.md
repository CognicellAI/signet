---
title: Give an agent one download link
sidebar_label: Five-minute quickstart
---

An agent asks for two download links to `report.csv`. You approve **one**. Signet issues the first link and refuses the second. The agent never receives the storage account key.

## Install Signet

Use Terminal on a Mac with Apple silicon or Ubuntu 24.04 x86-64. Already have `~/.local/bin/signet`? Skip to the demo.

<details>
<summary>Copy the install command for Mac or Linux</summary>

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
  base=https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1
  curl -fsSLO "$base/$asset"
  curl -fsSLO "$base/SHA256SUMS"
  awk -v file="$asset" '$2 == file { print; found++ } END { exit found != 1 }' SHA256SUMS > selected.sha256
  shasum -a 256 -c selected.sha256
  tar -xzf "$asset" signet
  mkdir -p "$HOME/.local/bin"
  (umask 077 && mkdir -p "$HOME/.signet")
  install -m 755 signet "$HOME/.local/bin/signet"
  "$HOME/.local/bin/signet" --version
)
```

This installs v0.3.0-rc.1 under your account. [Apple silicon binary](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/signet-macos-arm64.tar.gz) · [Linux x86-64 binary](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/signet-linux-x86_64.tar.gz) · [Checksums](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/SHA256SUMS). The Mac build has no Apple notarization.

</details>

## Approve one link

With Python 3 installed, paste this into Terminal. The [demo script](https://cognicellai.github.io/signet/examples/one-file.py) runs the installed Signet binary with a temporary wallet and a test storage key. No AWS account is needed. The file and key are examples; the signed requests, approval and denial run locally in Signet.

```bash
demo=$(mktemp -d) && (
  cd "$demo" &&
  curl -fsSLO https://cognicellai.github.io/signet/examples/one-file.py &&
  echo "65d4eab8c324e2ce64924d37c5db541c5c1b40ed4c48ee99727f996508f4041f  one-file.py" | shasum -a 256 -c - &&
  python3 one-file.py
)
```

When the agent asks for two links, type **y** to allow one. Watch what happens when the same agent asks for the same file again:

```text
Wallet: First link issued.
Agent: One more for the same file?
Wallet: Denied (HTTP 403). Your one-call grant is spent.
```

You gave the agent permission to issue **one link**. It would need another grant to issue a second. The demo removes its temporary wallet when it exits.

## Keep your own wallet

Create your wallet once. Save the passphrase (at least 15 characters). The example address is for local use.

```sh
"$HOME/.local/bin/signet" --dir "$HOME/.signet/wallet" init \
  --address https://wallet.example.org \
  --service-url http://127.0.0.1:8090/a2a
```

Start it with the same passphrase:

```sh
"$HOME/.local/bin/signet" --dir "$HOME/.signet/wallet" serve \
  --public-url http://127.0.0.1:8090
```

Open the [local Agent Card](http://127.0.0.1:8090/.well-known/agent-card.json). Press Ctrl-C to stop. Next time, run only the start command. Your identity stays in `~/.signet/wallet`. [Give an agent access to a real account](first-grant.md).
