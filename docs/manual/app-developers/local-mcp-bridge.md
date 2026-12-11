---
title: Call a wallet from a local MCP client
---

The local Signet bridge exposes wallet-discovered operations to an MCP stdio client. It signs as the connected agent; the wallet holds provider credentials and decides every call.

Install the standalone bridge with `cargo install --locked --path bridges/mcp` and install the compatible `signet` binary. To use the optional Python bootstrap helper below, install the existing client with `python -m pip install ./sdk/python`. Create a private passphrase file and provision a fresh agent identity without writing the raw key to disk:

```sh
signet-mcp-init-agent --dir "$HOME/.signet/agents/coding" \
  --address https://agent.example.com --passphrase-file "$HOME/.signet/agent.pass" \
  --signet /path/to/signet
```

Publish the resulting `did.jsonl` at the agent DID's HTTPS address. Pair the agent with the selected wallet using [Connect](first-call.md), and ask the owner to make the intended operation discoverable. Pairing alone grants no operations.

Create a private config file with the paired DIDs, verified endpoint and identity paths:

```json
{
  "wallet_did": "did:webvh:SCID:wallet.example.com",
  "wallet_endpoint": "https://wallet.example.com/a2a",
  "agent_did": "did:webvh:SCID:agent.example.com",
  "identity": {"mode":"cli", "path":"/absolute/path/to/agent",
               "passphrase_file":"/absolute/path/to/agent.pass"},
  "signet": "/absolute/path/to/signet"
}
```

Configure the MCP client to launch `signet-mcp-bridge --config /absolute/path/to/config.json`; an example registration and task behavior are in the [bridge README](https://github.com/CognicellAI/signet/tree/main/bridges/mcp). The tools require a stable `request_id`; reuse the same ID and exact arguments, including `jit_grant`, for a retry. On an approval pause, the owner approves in the wallet and the client polls `signet.get_task` or uses negotiated MCP tasks. Use a fresh ID for a new operation.

The Rust crate has its own workspace and lockfile; it has not been published as a separate repository. Recorded Claude Code, Cursor and OpenCode sessions remain release gates.
