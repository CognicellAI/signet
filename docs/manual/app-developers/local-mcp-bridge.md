---
title: Call a wallet from a local MCP client
---

:::note[Experimental prototype]
Further development of this local bridge is deferred. For a new caller use [signed A2A](../build.md). A pack can still use MCP to reach a provider independently of this bridge.
:::

A desktop client that speaks MCP can use this bridge to list and request operations from a Signet Wallet. The client talks to the bridge over standard input and output (stdio). The bridge signs each request as the connected agent. The wallet keeps the provider credentials and decides whether the action may proceed.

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

## Diagnose missing tools

If a tool disappears from the client, check what the wallet is offering this particular agent before changing its permissions.

Run this with the agent's existing configuration in its trusted environment.

```sh
signet-mcp-bridge --config /absolute/path/to/bridge.json --doctor
```

The check verifies the peer and requests the signed catalog as the paired agent. It does not invoke an operation. Check the endpoint and wallet DID first. On authentication failure check the signer, clock and wallet history mirror. For a verified empty list check pairing, listings and disclosure eligibility.

After a client requests tools, the bridge checks the catalog every 15 seconds, using cached entries until their signed expiry. On failure it hides operation tools. It sends `notifications/tools/list_changed` when the available definitions change. A client must request the updated list. Reconnect clients that ignore notifications. Discovery never retries a provider action.
