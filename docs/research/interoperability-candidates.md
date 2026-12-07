# Signet interoperability candidates

Research snapshot for 2026-12-05. These are integration candidates identified from published interfaces. Live compatibility remains to be tested for each candidate.

Signet’s current contract combines A2A 1.0 JSON-RPC, a signed Agent Card, and a connected `did:webvh` identity. Each wallet call needs a fresh proof bound to the wallet DID and the exact serialized body. The client also needs to handle owner approval and retain the Signet task ID. Signet supports RFC 9421 + RFC 9530 headers as well as `request-proof+jwt` / `ags-request-proof+jwt` Bearer credentials. Use the exact authentication profile advertised and supported by the wallet under test. [Signet wire contract](../contracts/a2a-v1.md)

## Candidates

| Candidate | Documented integration point | Signet experiment |
| --- | --- | --- |
| Microsoft Agent Framework | Remote `A2AAgent` supports an injected Python HTTP client and documents auth interceptors. Examples include different discovery conventions, so check the pinned SDK and protocol version. [Microsoft Learn](https://learn.microsoft.com/en-us/agent-framework/integrations/by-component/agent-services/a2a) | **First new runtime candidate.** Check that its transport hook can sign final bytes, preserve structured parts, and surface approval-required tasks. Use a custom function tool with the same signer if the wrapper hides those details. |
| CrewAI | Its A2A client supports agent delegation. Documented auth examples cover bearer tokens, API keys, OAuth and Basic. [CrewAI source docs](https://github.com/crewAIInc/crewAI/blob/main/docs/v1.13.0/en/learn/a2a-agent-delegation.mdx) | Check the client hooks for per-transmission signing and approval handling. A fixed bearer token does not supply freshness or bind the request body. |
| LangGraph / LangSmith Agent Server | LangSmith documents an A2A endpoint for deployed agents and LangGraph provides workflow execution. [LangChain docs](https://docs.langchain.com/langsmith/server-a2a) | Add a workflow node that calls Signet with the shared client. Persist the wallet task ID across an approval pause and process restart. The documented inbound endpoint alone does not establish outbound compatibility. |
| OpenAI Agents SDK | Python function tools provide a programmable integration surface. [SDK tools](https://openai.github.io/openai-agents-python/tools/) | Wrap the same Signet client as a function tool. Keep the wallet binding and signing key in application code. This tests portability to a framework through its tool interface. |
| Official A2A Python SDK | The A2A project maintains a standalone protocol SDK. [A2A Python source](https://github.com/a2aproject/a2a-python) | Build an independent protocol test without an LLM. Pin a release that supports the wallet's A2A version and verify the signing hook runs after serialization. |
| DIF Universal Resolver driver and other `did:webvh` implementations | The method project lists multiple implementations, an independent TypeScript-based driver, and a cross-implementation test suite. [Implementations](https://didwebvh.info/latest/implementations/) · [Test suite](https://didwebvh.info/latest/implementations/test-suite/) | Verify Signet-generated histories through an independent resolver, including rotation and domain move. Then submit a proof from a DID created by another implementation. DID resolution and request signing are separate checks. |
| Google ADK and Affinidi Agent Gateway | ADK documents remote A2A clients and customization. Affinidi documents managed DID injection and A2A enrichment. [ADK](https://adk.dev/a2a/quickstart-consuming/) · [Affinidi A2A](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/protocols/a2a/) · [Affinidi DID injection](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/surfaces/surface-reference/) | Direct ADK fixture passed signed discovery, SSE approval and revocation. The Affinidi 1.0.11 Docker route reached Signet, which rejected discovery with HTTP 401 / JSON-RPC `-32001`. Exact-byte proof issuance and signed-card preservation remain open. [Test configuration and results](affinidi-gateway-interop.md) |

## What counts as interoperable

1. The client resolves the wallet history, verifies the signed card, and completes browser Connect using an independently managed agent identity.
2. The agent requests a narrowly scoped grant and receives the approval-required state. After approval, the client follows the same pending wallet task and retrieves the result.
3. The next scheduled invocation uses a fresh proof under the same grant. A later invocation is denied after revocation. A host cutover preserves the grant when it retains the same agent DID and authorized key material.
4. Record pinned versions, the signing boundary, and any custom code. Repeat against the same Signet build and grant policy. Exercise the DID, protocol, and gateway paths independently so a passing result identifies what actually interoperated.

Start with the official SDK as a protocol baseline, then Microsoft Agent Framework as a second runtime. Use the same client and test cases for both where possible. That produces a reusable integration contract before adding gateway-specific behavior.

## Local probe results · 6 December 2026

The probes used the same local Signet wallet fixture and Python signer. The tool adapters take operation schemas from Signet's signed extended card.

| Client | Version | Result |
| --- | --- | --- |
| Native A2A Python SDK | `a2a-sdk 1.4.0` | `ClientFactory` accepted the signed wallet's public card, discovered the private catalog, sent a structured invocation through `SignetHttpxAuth`, received the approval-required task and closed the send stream. `GetTask` retrieved the approved result. The probe captures the original extended card JSON and the final request digest for Rust verification. |
| Google ADK | `google-adk 2.16.0` | The Signet toolset projected wallet-supplied schemas. The stock runner paused, accepted the matching function response, ran a second read, and kept two wallet sessions separate. The model was scripted and all HTTP calls used the local fixture. |
| Microsoft Agent Framework | `agent-framework-a2a 1.0.0b261112` | `A2AAgent` accepted the injected HTTP client. The signed natural-language call reached Signet and returned `-32602` because the wrapper sent a text part. Use the SDK as a framework tool to send Signet's structured operation. [Wrapper documentation](https://learn.microsoft.com/en-us/agent-framework/user-guide/agents/agent-types/a2a-agent) |
| AWS Strands | `strands-agents 1.69.0` | The installed `A2AAgent` could not import with A2A SDK 1.4.0. Its package metadata requires A2A SDK 0.3.x for the A2A extra, and the wrapper imports the 0.3 `DataPart` type. [Wrapper documentation](https://strandsagents.com/docs/api/python/strands.agent.a2a_agent/index) |

The [native probe](../../sdk/python/examples/native_probe.py), [ADK probe](../../sdk/python/examples/adk_probe.py), and [Microsoft and Strands probe](../../sdk/python/examples/framework_probe.py) are runnable against the bundled fixture. Use an isolated Python environment for the wrapper probe with `agent-framework-a2a==1.0.0b261112`, `strands-agents==1.69.0`, and `a2a-sdk==1.4.0`.
