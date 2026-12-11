# Caller integration proposal audit

This audit records implementation and evidence in this checkout. The two local proposals remain proposed; unchecked gates are not release claims.

## MCP bridge

| Requirement | Status and evidence |
| --- | --- |
| Independent out-of-tree Rust executable and independent release | Implemented as the independent `bridges/mcp` Rust workspace and lockfile, using the installed Rust verifier/CLI; a separate repository and release artifacts are not yet published. |
| Config, CLI identity, key file, loopback opt-in | Implemented in the Rust bridge: CLI/config, Signet CLI signing directory, private JWK key file, Unix socket signer, and optional history cache. |
| Authenticated discovery and closed schemas | Implemented by the Rust bridge using the Rust CLI verifier and signed TTL cache. Failure hides operation tools. |
| Stable request ID and argument validation | Implemented; caller supplies the durable ID and optional JIT parameters. Local schema validation precedes transmission. |
| Approval lifecycle | Implemented MCP 2025-11-25 optional task augmentation, status/progress notifications, task get/result/cancel, SSE wakeups and polling fallback. |
| Fixture interoperability | `tests/callers/test_interop.py` passes against the Rust fixture, including shared task replay, approval, bounds and revocation. A live fixture also covers task-augmented approval and result retrieval. |
| MCP Inspector and desktop clients | MCP Inspector 2.18.0 completed discovery, approval and same-result retry via `tests/callers/inspector_session.py`. OpenCode 1.14.30 connected to the configured stdio bridge. Recorded Claude Code and Cursor sessions and an OpenCode approval flow remain outstanding. |
| Expired/tampered catalog, mutation, port scan, budget exhaustion, no secrets, restricted egress gates | The real-wallet tests check mutated retries, exhausted and revoked grants, listener absence and private markers on the wire and stderr. The macOS job restricts network access to the wallet fixture. The signed-card tamper and expiry probe separately exercises the shared verifier. |
| Independent documentation and identity bootstrap helper | Package README has config and registration example; the `signet-mcp-init-agent` helper and field guide are implemented. A new standalone repository is not delivered. |

## TypeScript client

| Requirement | Status and evidence |
| --- | --- |
| Direct transport, bearer and RFC 9421 proofs, verifier seam | Implemented Node and browser-safe WebCrypto signers, CLI verifier, ES256/Ed25519, request-body binding and explicit local peer verification. Both WebCrypto algorithms passed proof and HTTP-signature verification in Node and Headless Chrome 158, and WebCrypto signing passed the real-wallet quickstart. Other browser engines remain untested. |
| Authenticated discovery and schema hygiene | Implemented using Rust verification and Ajv. Rust verifier checks expiry and bindings. The core client serializes signed i64 `bigint` exactly and rejects unsafe `number` values and out-of-range bigint. Framework tool validators do not support bigint input. |
| Invoke, task lookup, cancellation, streaming | Implemented; SSE parser and event envelope checks have unit coverage. |
| Connect | Node Connect helper and browser-safe WebConnectAttempt create challenges and bind callback claims. Browser callback verification is an injected trusted verifier; durable multi-worker challenge storage remains the application's responsibility. |
| Remote signing and gateway | HTTP signer and fixed-destination gateway transport with final request digest implemented and unit tested. `gateway-probe.mjs` verifies reserialization, final digest, approved execution and revoked denial against an in-process gateway simulator and live fixture. A separately configured real-gateway parity run remains outstanding. |
| Vercel adapter | Implemented as optional `@signet/client/vercel`, tested against `ai` 5.0.222 with unit tests and the live disposable wallet probe. |
| OpenAI Agents adapter | Implemented as optional `@signet/client/openai`, tested against `@openai/agents` 0.23.2 with unit tests and the live disposable wallet probe. |
| Mastra adapter | Implemented against `@mastra/core` 1.89.0 with unit tests and the live disposable wallet probe; Node 22.13+ required. |
| Claude Agent SDK adapter | Typed stdio bridge registration helper and a no-model live MCP fixture test cover discovery, approval, result and idempotent retry through the standalone bridge. No Claude model session has been run. |
| TS quickstart fixture | `sdk/typescript/examples/quickstart.ts` and its local Python fixture host pair, discover, approve, resume and make a second call against the Rust fixture. Pairing is automated in the disposable fixture; browser onboarding is not demonstrated. |
| Test gates | `npm test` uses Node's built-in test runner rather than Vitest and covers signatures, discovery hygiene, exact i64 request serialization, idempotency, Connect, SSE, gateway validation and runtime projections. The Rust wallet conformance test `manifests::authenticated_catalog_is_wallet_caller_and_request_bound` passes signed tampering, expiry and skew cases. `discovery-security-probe.mjs` also passed tampered-card, wrong-digest, and actual signed-card expiry rejection using the CLI verifier. Full verifier decision parity and Claude model-session testing remain. The `native-a2a-probe.mjs` and `native-a2a-live.mjs` use `@a2a-js/sdk` 1.3.0 to sign its final serialized request; the latter retrieved a paused task from the Rust fixture. Stock client verification remains outside its scope. |
| Runtime matrix and distribution | `docs/operations/caller-runtime-interop.md` records pinned fixture results. The package is not published and requires a separately installed `signet` binary for default verification. |
