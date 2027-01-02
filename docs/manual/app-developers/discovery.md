---
title: Discover operations for this agent
---
If you open a wallet’s public Agent Card and see very little, that’s expected. The default `minimal` setting keeps unauthenticated callers from listing the owner’s connected accounts.

To find out which operations your paired caller can request, send an authenticated `GetExtendedAgentCard` request. The Python client does that in the discovery step below.

Continue with the [paired client](first-call.md) inside an open HTTP session. If your app closed the pairing session, create a new client with the saved binding and the same caller identity.

## 1. Discover and validate the catalog

```python
history = await client.verify_peer()
operations = await client.discover(history)
for entry in operations:
    print(entry["op"], entry["access_hint"], entry["input_schema"])
```

The client checks the catalog before your app can use it. Here’s what `client.discover(history)` does.
1. Sends a signed `GetExtendedAgentCard` JSON-RPC request with a fresh random `id`.
2. Delegates card verification to `RustCliVerifier` (`signet verify-discovery`), checking the wallet's DID signature, `wallet_did`, `agent_did`, exact `request_sha256`, and short-lived `expires_at` (`<= 60s`).
3. Rejects catalogs exceeding 32 operations, duplicate operation names, open schemas (`additionalProperties != false`), or unsafe descriptions (`> 256` chars or control characters).

Each returned entry includes:
- `op` — versioned operation ID (for example `github.issue.read.v1`)
- `description` — reviewed plain-text summary
- `input_schema` — closed JSON Schema Draft 2020-12 object
- `access_hint` — advisory `"grant_present"` or `"approval_required"`

An empty list (`[]`) can be a valid reply. Check whether the owner has listed any operations for this caller.

Discovery uses no grant calls and sends nothing to the provider. When you submit an action with `SendMessage`, Signet checks the current grant and policies again.

For the reporting app, look for `github.issue.read.v1`. If it’s absent, ask the owner to [check the listing for this DID](../wallet-owners/accounts-and-access.md#3-pair-an-agent-and-set-discovery-listings). Once you can see the read, [send a request for issue 42](continuation.md). You can skip the framework examples below if you use the Python client directly.

## 2. Expose discovered operations to your agent runtime

Keep the wallet choice in your application. Resolve the user’s verified `WalletBinding` from session or application state outside the model prompt. Never let the LLM supply `wallet_did` or `endpoint` as tool arguments. Expose only the discovered operations as typed tools.

### Google ADK (`signet-google-adk`)

`SignetToolset` wraps ADK's `BaseToolset` and `LongRunningFunctionTool` with zero modifications to `google-adk`:

```python
from signet_adk import SignetToolset, WalletBinding, result_for_tool

# Bind (user_id, session_id) -> WalletBinding(client, history) outside the LLM
toolset = SignetToolset(
    lambda user_id, session_id: bindings.get((user_id, session_id)),
    jit_limit=1,
)
agent = LlmAgent(name="assistant", model=model, tools=[toolset])
```

- `SignetToolset.get_tools` discovers eligible operations per turn, validates against `reserved_names` to prevent tool shadowing, and exposes `peer_<op_slug>` tools.
- When `access_hint == "approval_required"`, `WalletOperation` automatically attaches a bounded `jit_grant` (`requested_limit: jit_limit`).
- When Signet returns `TASK_STATE_AUTH_REQUIRED`, `LongRunningFunctionTool` pauses the ADK runner cleanly until you supply `FunctionResponse(response=result_for_tool(completed_outcome))`.

### LangChain (`signet-peer-discovery`)

`adapters/langchain/signet_peer` provides `WalletActions` (`AgentMiddleware`), caching the verified catalog up to `expires_at` (capped at 2 fetches per run), projecting `peer_*` tools via `request.override(tools=...)`, and routing calls through a generic `a2a_peer_send` tool.

### Official A2A Python SDK (`a2a-sdk >= 1.0`)

If you use `a2a-sdk`'s `ClientFactory` directly instead of `SignetClient`, inject `SignetHttpxAuth` into `httpx.AsyncClient`:

```python
import httpx
from a2a.client import ClientConfig, ClientFactory
from signet_client import SignetHttpxAuth

async with httpx.AsyncClient(
    auth=SignetHttpxAuth(signer, wallet_did, endpoint),
) as signed_http:
    a2a_client = ClientFactory(ClientConfig(httpx_client=signed_http, streaming=True)).create(public_card)
```

`SignetHttpxAuth` sets `requires_request_body = True` so it hashes the **exact serialized JSON-RPC bytes** after `a2a-sdk` builds the HTTP request. (Note: framework wrappers that send only `TextPart` messages—or pin `a2a-sdk 0.3.x`—cannot invoke Signet's structured `DataPart` operations; wrap `SignetClient` as a framework tool instead.)

Exercise signed discovery with a real provider in the [GitHub](../field-guides/github-issues.md) or [Linear](../field-guides/linear-issues.md) field guide.
