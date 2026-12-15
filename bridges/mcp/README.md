# Signet MCP bridge

A standalone Rust stdio client for one verified Signet wallet. The crate has its own Cargo workspace and lockfile. Install with `cargo install --locked --path bridges/mcp`. Install the compatible `signet` verifier CLI alongside it. The bridge opens no listening port. Only the wallet holds provider credentials.

Claude Code and Cursor can use this MCP server entry. Point the command at the installed bridge and keep the private key, passphrase, and provider tokens out of the client registration.

~~~json
{"mcpServers":{"wallet":{"command":"signet-mcp-bridge","args":["--config","/absolute/path/wallet-bridge.json"]}}}
~~~

For OpenCode, add the following entry to `opencode.json`:

~~~json
{"mcp":{"wallet":{"type":"local","enabled":true,"command":["signet-mcp-bridge","--config","/absolute/path/wallet-bridge.json"]}}}
~~~

A bridge config for an enrolled CLI signer looks like this:

~~~json
{
  "wallet_did": "did:webvh:WALLET_SCID:wallet.example.org",
  "wallet_endpoint": "https://wallet.example.org/a2a",
  "agent_did": "did:webvh:AGENT_SCID:agent.example.org",
  "identity": {"mode":"cli","path":"/private/agent","passphrase_file":"/private/passphrase"},
  "verify":"https", "cache_dir":"/private/agent/cache", "tool_namespace":"wallet", "max_operations":32
}
~~~

The wallet verifies bearer proofs over the exact bytes transmitted. CLI mode unlocks only the local agent vault for signing. For in-process signing, choose `identity.mode=key-file` and provide the matching owner-readable-only Ed25519 or P-256 private JWK. For an external Unix signer, use mode `socket` with an absolute socket path. The local protocol exchanges one newline-delimited JSON request (`purpose`, `aud`, `content_sha256`, `body_base64url`) and response (`proof`). Configure signer access using operating-system permissions. Use `--allow-loopback` only for a numeric HTTP loopback fixture. The production transport requires HTTPS and disables proxies and redirects.

The verified operation catalog expires with the wallet's signed expiry. A failed refresh hides operation tools. Only public DID history is retained in the optional disk cache for rollback detection. Each tool takes `args`, a stable `request_id` and optional `jit_grant` or explicit `grant_id`. Reuse the same arguments for a business retry. Older MCP clients can poll `signet.get_task`. MCP 2025-11-25 clients can request task augmentation, receive status/progress notifications, retrieve task results, and cancel tasks. Pending tasks use SSE wakeups with polling recovery. An approval must be made by an owner.

The repository-level live fixture can exercise this executable by setting `SIGNET_MCP_BRIDGE` to its absolute path when running `tests/callers/test_interop.py`. It checks the bridge, real wallet, independent TS client, and counted provider together.

## Requesting authority

Use `jit_grant` with a reason and explicit `requested_limit`, `requested_ttl_secs` and `requested_budget_max`. Supply positive integers or null for each absent ceiling. An unmetered budget must be null. Requests confer no authority until owner review. An invocation fallback cannot replace an exhausted or denied grant. See the [wire contract](../../docs/contracts/a2a-v1.md).
