# @signet/client

Node 20+ caller for one paired Signet wallet. Install dependencies and build with `npm ci && npm run build`. The `signet` binary is required for authoritative wallet and discovery verification. The fixture and CLI verifier in this checkout were tested with Signet 0.2.0; install a matching version.

```ts
import { SignetClient, LocalKeySigner, DirectA2aTransport, RustCliVerifier } from '@signet/client';
const signer = new LocalKeySigner(agentDid, privateJwk);
const client = new SignetClient(endpoint, walletDid, agentDid,
  new DirectA2aTransport(signer), new RustCliVerifier('/path/to/signet'));
const history = await client.verifyPeer(); // verifyLocalPeer() opts into numeric HTTP loopback
const operations = await client.discover(history);
const options = { jitGrant: { reason: "Run the bounded operation", requested_limit: 1, requested_ttl_secs: 900, requested_budget_max: null } };
const task = await client.invoke(operations[0].op, args, stableRequestId, options);
// If task.status.state is TASK_STATE_AUTH_REQUIRED, obtain owner approval,
// then await client.getTask(task.id). Reuse stableRequestId only for a retry.
```

Every transmission signs its exact serialized bytes with a fresh proof nonce. The wallet enforces all grants. This initial package provides RFC 9421 proofs, verified discovery, invoke, get and cancel. It also provides Connect helpers, task subscriptions and a fixed-route gateway transport. It does not yet provide core-client argument validation; applications using the core client must validate discovered schemas before exposing tools. The [cross-caller integration test](../../tests/callers/test_interop.py) runs this client against a local Rust wallet alongside the MCP bridge. Browser WebCrypto signing has been exercised in headless Chrome. The runtime report records which integrations also passed a local wallet invocation. [Runtime checks](../../docs/operations/caller-runtime-interop.md)

### Vercel AI SDK 5

Install `ai` version 5 alongside this package and use the optional `@signet/client/vercel` entry point. After verifying the wallet, create tools from its authenticated catalog:

```ts
import { createSignetTools } from '@signet/client/vercel';
const tools = await createSignetTools(client, history, async ({ operation, toolCallId }) => {
  // Persist the mapping in your application session. Return the same request
  // ID and grant options whenever this tool call is retried.
  return await session.lookupOrCreateInvocation(operation, toolCallId);
});
// Pass tools to generateText or streamText from the AI SDK.
```

The adapter re-verifies discovery and validates arguments against the current schema before each invocation. A returned `TASK_STATE_AUTH_REQUIRED` includes the task ID; surface it to the user and resume by polling `client.getTask(id)` after owner approval. Persist the invocation mapping and its JIT grant options across process restarts to prevent duplicate executions. Tool names are derived from operation IDs; collisions and names over 64 characters fail closed.

### OpenAI Agents SDK

Install `@openai/agents` 0.23 alongside this package. Use `createSignetAgentTools` from `@signet/client/openai` with the same verified client, history and durable invocation mapping shown above. It returns function tools for the SDK. Each tool returns the wallet task as JSON; a paused task must be resumed through the wallet and `client.getTask` or `client.subscribe`.

### Mastra and Claude Agent SDK

Mastra users can install `@mastra/core` 1.89 and call `createSignetMastraTools` from `@signet/client/mastra` with the same verified client, history and durable invocation mapping. Mastra 1.89 requires Node 22.13 or later. The adapter uses the agent tool-call ID, re-verifies the catalog, and validates the current input schema.

For Claude Agent SDK 0.3, use the local MCP bridge so the SDK obtains tool schemas from verified wallet discovery:

```ts
import { createSignetClaudeServer } from '@signet/client/claude';
const mcpServers = { signet: createSignetClaudeServer('/path/to/signet-mcp-bridge', '/path/to/signet-bridge.json') };
// Pass mcpServers to the Claude Agent SDK query options.
```

The bridge tool requires the caller to preserve its `request_id` and JIT parameters on retries. The Claude helper configures stdio only; an end-to-end Claude Agent SDK session has not yet been verified.

### Disposable fixture quickstart

Build the wallet fixture (`cargo build --locked --bin signet --example sdk_fixture`), install `sdk/python` and its dependencies, then run `npm ci && npm run build` in `sdk/typescript`. From the repository root, run `sdk/typescript/node_modules/.bin/tsx sdk/typescript/examples/quickstart.ts`. This creates disposable identities and automatically pairs and approves two test reads; it prints the discovered operation and both fixture results.

### Native A2A JS probe

Run `node sdk/typescript/examples/native-a2a-probe.mjs` from the repository root after building. The offline probe uses `@a2a-js/sdk` 1.3.0 and signs the JSON-RPC body produced by its custom fetch hook. The stock client does not verify Signet DID history, signed discovery bindings, or a gateway's final digest. `node sdk/typescript/examples/native-a2a-live.mjs` also verifies a local fixture with the Signet client and uses the native JSON-RPC transport with a signed fetch hook to retrieve a paused task.

### Gateway simulator

Run `node sdk/typescript/examples/gateway-probe.mjs` from the repository root after building the fixture and client. It simulates a fixed-destination signing gateway that reserializes requests, reports the final authenticated digest, and exercises discovery, approval and revoked denial. This does not replace a run against an independently configured gateway.

### WebCrypto and exact integers

`@signet/client/webcrypto` exports `WebCryptoSigner.fromJwk` without Node imports. It produces bearer and RFC 9421 proofs using a non-extractable WebCrypto key; callers provide their own browser custody and verify the wallet through an appropriate trusted verifier. Ed25519 and P-256 were tested in Node WebCrypto and Headless Chrome 158 for bearer and RFC 9421 signatures; other browser engines remain untested.

For signed 64-bit request values outside JavaScript's safe integer range, pass a `bigint` to the core client. It serializes as an exact JSON integer. Unsafe numeric `number` values and bigint values outside signed 64-bit range are rejected. Framework JSON Schema validators accept ordinary JSON numbers and cannot safely represent large integer tool arguments; use the core client with explicit bigint values for those operations.

For no-model runtime integration checks, run `node sdk/typescript/examples/runtime-probe.mjs vercel`, `openai`, or `mastra` from the repository root. Each uses a disposable wallet and provider fixture, replays the same task after approval and confirms two total reads. These tests do not call a model.

`node sdk/typescript/examples/discovery-security-probe.mjs` exercises tampered-card, wrong-digest and genuine expiry rejection against the Rust verifier and a disposable fixture. The expiry check waits up to 60 seconds.

## Requesting authority

Use `requestGrant` with a reason and explicit `requested_limit`, `requested_ttl_secs` and `requested_budget_max`. Supply positive integers or null for each absent ceiling. An unmetered budget must be null. Requests confer no authority until owner review. An invocation fallback cannot replace an exhausted or denied grant. See the [wire contract](../../docs/contracts/a2a-v1.md).
