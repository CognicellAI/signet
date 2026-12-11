# Local MCP clients calling Signet

**Experimental prototype · Support and further development deferred · 5 December 2026**

A desktop client that speaks MCP over stdio can launch a local process that signs and submits A2A requests to one wallet. The prototype uses an enrolled local agent identity, one installed manifest, and an existing grant. It exposes that operation and a task-status tool. The provider protocol is independent of this caller-side experiment. [Architecture decision](../decisions/0011-a2a-wallet-ingress-and-provider-transports.md)

## Exercise the prototype

From the repository root, supply the enrolled agent directory, its passphrase file, the wallet DID and endpoint verified during pairing, and a grant for the selected operation.

```sh
cargo build --locked --bin signet-mcp-bridge
target/debug/signet-mcp-bridge --dir "$agent_dir" --passphrase-file "$agent_pass_file" \
  --wallet "$wallet_did" --endpoint "$wallet_url/a2a" --grant "$grant_id" \
  --manifest tests/fixtures/packs/github/github.issue.read.v1.json
```

The client sends an MCP tool call with a stable business request ID and validated arguments. The bridge uses the agent’s signing key and sends a fresh proof with the A2A request. The wallet retains provider custody and evaluates the grant. The client can poll a pending wallet task with `signet.get_task`. [Prototype source](../../src/bin/signet-mcp-bridge.rs)

## Evidence and limits

The integration test launches the executable, sends a tool call over stdin, and checks the completed wallet task returned on stdout. It uses a local wallet and a mock provider. The GitHub and Linear staging runs exercised the normal A2A path. A decision to support the bridge would need a concrete client use case and evidence from that client. [Integration test](../../tests/support/manifests.rs)

```sh
cargo test --locked --all-features --test wallet manifests::signed_bridge_approval_budget_preflight_digest_and_transfer -- --exact
```

A newer standalone discovery-based Rust bridge is available in this checkout. See the [local MCP field guide](../manual/app-developers/local-mcp-bridge.md) for setup and current limitations; the original single-operation Rust prototype above remains experimental.
