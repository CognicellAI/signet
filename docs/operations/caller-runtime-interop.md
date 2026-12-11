# TypeScript caller runtime checks

The following checks use a disposable Rust wallet, local fixture provider and a paired agent. They do not call a live model. Runtime package versions are pinned in `sdk/typescript/package-lock.json`.

| Caller/runtime | Version | Evidence and boundary |
| --- | --- | --- |
| Vercel AI SDK | `ai` 5.0.222 | `node sdk/typescript/examples/runtime-probe.mjs vercel`: verified catalog, approval pause, same-task retry and two counted reads. |
| OpenAI Agents SDK | `@openai/agents` 0.23.2 | `node sdk/typescript/examples/runtime-probe.mjs openai`: same sequence using its function-tool invocation API. |
| Mastra | `@mastra/core` 1.89.0 | `node sdk/typescript/examples/runtime-probe.mjs mastra`: same sequence using its tool execution API; requires Node 22.13+. |
| Claude Agent SDK | `@anthropic-ai/claude-agent-sdk` 0.3.341 | `tests/callers/test_interop.py::test_claude_registration_config_drives_real_mcp_call`: generated stdio config, bridge discovery, approval and same-task retry. No Claude SDK model session was run. |
| Native A2A JS | `@a2a-js/sdk` 1.3.0 | `node sdk/typescript/examples/native-a2a-live.mjs`: after Signet verifies peer and discovery, native JSON-RPC `GetTask` signs final bytes and retrieves a paused task. The native client alone does not verify Signet's signed catalog. |

The fixture requires the Signet CLI and `sdk_fixture` example built, the Python client installed, and the TypeScript package built. See the [TypeScript client README](https://github.com/CognicellAI/signet/tree/main/sdk/typescript) for setup. Actual hosted services, model APIs and independently configured gateways remain separate verification gates.
