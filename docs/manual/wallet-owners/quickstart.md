---
title: Install and start your wallet
---

In this five-minute quickstart, you’ll install Signet, create a wallet on your computer, and reopen it with the same identity. You’ll need a terminal on a Mac with Apple silicon or on Ubuntu 24.04 x86-64. No repository checkout, Rust installation, or administrator access is required.

The commands below download the **v0.3.0-rc.1** release candidate for your machine. The individual downloads are [Mac with Apple silicon](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/signet-macos-arm64.tar.gz), [Linux x86-64](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/signet-linux-x86_64.tar.gz), and [SHA-256 checksums](https://github.com/CognicellAI/signet/releases/download/v0.3.0-rc.1/SHA256SUMS). The Mac build has no Apple notarization.

## 1. Download and verify

Paste this block into Terminal on either supported platform. It selects your archive, checks its digest, and installs the executable under your account. It requires curl, tar and shasum, and uses no administrator privileges.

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

## 2. Create the wallet once

Use a fresh wallet directory and save the passphrase (at least 15 characters) in your password manager. The example identity address is for local use. If you already own the domain you intend to publish this identity under, substitute its HTTPS address here.

```sh
"$HOME/.local/bin/signet" --dir "$HOME/.signet/wallet" init \
  --address https://wallet.example.org \
  --service-url http://127.0.0.1:8090/a2a
```

## 3. Start it and check the identity

```sh
"$HOME/.local/bin/signet" --dir "$HOME/.signet/wallet" serve \
  --public-url http://127.0.0.1:8090
```

Enter your passphrase, leave that terminal open, and open the [local Agent Card](http://127.0.0.1:8090/.well-known/agent-card.json). Both the agent interface and owner API bind to loopback. To check persistence, open the [DID history](http://127.0.0.1:8090/.well-known/did.jsonl), press Ctrl-C in Terminal, run **only step 3** again, and reload the history. The DID stays the same. Keep the wallet directory and its passphrase.

Once your wallet is running, see how to [give an agent limited access](first-grant.md).
