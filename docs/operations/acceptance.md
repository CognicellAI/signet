# Signet Acceptance Evidence

## Connector packs · 6 December 2026

The local CLI run imported the GitHub OpenAPI fixture, reviewed the issue-read manifest, compared a second inventory, and signed the pack with a disposable publisher wallet. A second wallet verified the publisher against a local DID history mirror. Installing the same pack twice returned the same receipt. The checked-in unsigned Linear pack installed through explicit local acceptance. [Reproducible CLI commands](connector-packs.md)

The MCP test used an authenticated two-page Streamable HTTP fixture. Changing the catalog yielded one addition, one contract change and one removal. A failed second page produced an incomplete inventory and the importer refused the diff. Changed review inputs blocked publication. [Importer tests](../../src/bin/import/tests.rs)

During a signed A2A read against a loopback provider, the running owner API installed a new pack version. The read finished against its original grant. The new operation appeared in the caller’s catalog only after the owner listed it. A loopback OTLP collector received the installation event with the same trace ID, pack ID, publisher and digest as the owner receipt and event. After a rejected install and restart, the wallet retained the original grant digest and the new conflicting operation was absent. Backup restore retained the pack receipt and revoked the restored grants. [Wallet tests](../../tests/support/packs.rs)

### Live model checks

Tested implementation `c9fe352` on 6 December 2026. Both apps supplied a question and a wallet binding. Each runtime obtained the operation and its argument schema from the caller’s authenticated wallet catalog.

| Client | Pack and owner setup | Observed result |
| --- | --- | --- |
| Google ADK 2.16.0 | A fresh wallet installed a publisher-signed resource-status pack. The new operation was absent before installation, and installation created zero grants. The owner listed the operation and authorized one read of resource 7. | GLM 5.3 Flash selected the discovered tool with `{"id":7}`. The local provider returned `{"status":"available","reads":1}`, and the model answered that resource 7 was available. The grant consumed one call against the pack member digest. OpenRouter response IDs were `gen-1796605525-dhGqFmWiLyynsPIG0vQ6` and `gen-1796605529-1cp0EFaWQkGRkntH0vUw`. |
| FinBrief question client and Bob’s KennelAMS staging agent | Alice explicitly accepted the unsigned [Linear reference pack](../../connectors/linear/pack.json). Both member manifests were already present. Reinstall returned the same pack digest and preserved grants and listings. The owner supplied a one-use grant for HER-7. | Cognition logged two successful chat completions on Bob’s OpenRouter GLM 5.3 Flash route and an `a2a_peer_send` in the FinBrief session. Bob discovered the read, supplied `{"id":"HER-7"}`, and FinBrief received the title “Signet OAuth verification” and the URL from Linear. The grant used one call against the pack’s read digest and was then revoked. |

The staging agent task was `c644a653-76ec-50bb-a5ca-9edaf1fe5d20`. The wallet discovery trace was `b416a2bba49ad66f353eb947e92ae8f5`, and the completed Linear read trace was `ecdbd9026b1683ed548aa8c45efe3759`. The create operation was installed alongside the read and was not exercised in this run.

An initial ADK run with interactive approval stopped at the probe’s single-function-call assertion when the model emitted multiple calls. The passing ADK result above covers the standing one-read grant path. This run supplies no new acceptance evidence for interactive approval.

## Policy decision engine

[ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md) covers embedded Rego and an optional remote AuthZEN endpoint. The signed A2A wallet tests used local real wallets and an HTTP AuthZEN fixture to control response timing and count requests.

| Check | Observed outcome |
| --- | --- |
| Context and owner authority | The same standing grant was denied without the required labels and reached owner approval with the matching verified app origin and labels. A policy installed while the request was pending blocked approval. Restoring the eligible policy allowed approval and issued an artifact with the capped lifetime. Owner-required approval persisted under an allow overlay. |
| Bounds and failure behavior | A two-call race against an effective one-call limit returned one artifact and used one call. An AuthZEN amount ceiling rejected a refund without consuming calls or spend. Timeouts, unknown obligations, missing request-ID echo, a mismatched Rego digest and an exceeded Rego execution limit failed closed. |
| AuthZEN contract | The wallet discovered the same-origin evaluation endpoint, sent the standard evaluation envelope, and used an origin-bound bearer credential. A positive decision after owner approval completed the same task. The test fixture saw typed facts and no raw provider arguments. |
| Locking and discovery | While AuthZEN was deliberately held, the owner installed a deny policy. The wallet discarded the stale allow and reserved zero calls. Extended-card discovery made zero AuthZEN requests. |
| Portability and audit | A policy pinned to the wallet SCID retained its digest across backup restore, planned handoff, and portable domain rename. Evaluation emitted policy provenance and bounded metrics. |

All 31 Rust tests and both live-wallet Python SDK tests passed. Clippy and the independent signing fixtures passed. The stripped macOS arm64 release increased from 9,954,368 to 11,344,320 bytes (+1,389,952 bytes). Regorus builds without its optional YAML and JSON Schema features.

Reproduce with `cargo test --locked --all-features`, `cargo clippy --locked --all-features --all-targets -- -D warnings`, and `python3 scripts/verify-wire.py`. [Policy tests](../../tests/support/policies.rs) · [Restore and rename test](../../tests/wallet.rs) · [Goal prompt](../goals/pluggable-policy-engine.md)

## SDK and runtime interoperability

The local walkthrough completed in 9 seconds with dependencies and binaries already available and prompt inputs supplied immediately. It used a provider-neutral demo resource. The plain-Python caller learned the operation ID and argument from the wallet, retrieved the original task after the owner approved two reads, and sent a fresh unattended request. The provider returned counts of 1 and 2.

| Check | Observed outcome |
| --- | --- |
| Rust wallet | 25 tests passed with all features, including discovery skew, replay, revocation and provider dispatch. All-target Clippy passed with warnings denied. |
| Python client | The live fixture tested a gateway that reserialized and signed the final request, whole-number ProtoJSON normalization, fractional and unsafe float rejection, SSE subscription across approval, idempotent retry and HTTP 409 conflict. A second test verified ambiguous provider outcome and expired-artifact redaction. |
| Stock Google ADK | The 2.16.0 runner discovered wallet operations, resumed the original invocation after approval and ran a second read. Revocation interrupted the next call and a second wallet session remained isolated. The model was scripted. |
| Cognition | Three adapter tests passed against the governed outbound integration at `18dc6911e63066966043de59c2e0bb134c083f89`, covering concurrent isolation on one worker with memory and SQLite and rejection of a projected name collision. |
| Native A2A and runtime wrappers | The `a2a-sdk 1.4.0` probe passed signed discovery, structured streaming invocation and retrieval after approval. Microsoft Agent Framework sent authenticated text and received a structured-input error. Strands 1.69.0's wrapper imports A2A 0.3 types. |

The [quickstart and test commands](../../sdk/python/README.md) reproduce the local acceptance. The [compatibility matrix](../research/interoperability-candidates.md#local-probe-results--6-december-2026) records the tested versions and wrapper limits.

### Live Google ADK model run

On 6 December 2026, Google ADK 2.16.0 used OpenRouter's `z-ai/glm-5.3-flash` through LiteLLM 1.112.2. The app passed “What is the current status of resource 7?” and bound the selected local test wallet to the session. The app supplied zero operation names or schemas. The Signet toolset fetched and verified the caller-specific extended Agent Card, then exposed its operation to GLM through ADK's tool declaration.

| Step | Observed result |
| --- | --- |
| Discover and choose | The first signed wallet request was `GetExtendedAgentCard`. GLM chose `peer_demo_resource_status_v1` and supplied `{"id":7}`. The SDK sent a signed `SendMessage` for `demo.resource.status.v1`. OpenRouter response `gen-1796585309-28F9DyscKNnhDosgszHR`. |
| Approve and return | The wallet paused the first task at `TASK_STATE_AUTH_REQUIRED`. The test harness played the owner and approved exactly two reads. The app retrieved the original task through signed `GetTask` and passed its result back to ADK. The provider count was 1. GLM answered “Resource 7 is currently **available**.” OpenRouter response `gen-1796585312-GK6DeFI6fIkBAEV8NnD2`. |
| Read again | Asked “Can you check the current status of resource 7 again?”, GLM chose the same tool again. A separate signed invocation used a new request ID and ran without another owner prompt. The provider count reached 2. GLM answered “I checked again — resource 7 is still **available**.” OpenRouter response `gen-1796585314-NobUl5RaoOs6TcLMUoEU`. |

The model ran live. The wallet and provider were local disposable fixtures. [Live probe](../../sdk/python/examples/adk_live_probe.py) · [Run instructions](../../sdk/python/README.md#run-the-adk-probe-with-a-live-model) · [OpenRouter model](https://openrouter.ai/z-ai/glm-5.3-flash)

The review follow-up reran the live probe with a fresh wallet binding on each lookup. Both signed reads completed, and the provider count reached 2. OpenRouter response IDs for the model's first and second tool choices were `gen-1796585784-xRnQy8mvsbXH5o0iNx2x` and `gen-1796585789-KZEpG8yyGGVLLMAfZbkE`. GLM reported the correct status and read counts but also inferred there were no pending operations. The fixture only establishes availability and read count.

The SDK tests disconnected the agent and verified that Signet's early HTTP 403 with a null JSON-RPC ID reached the caller as `RpcError(403, -32001)`. ADK tests passed with an equivalent reloaded binding and rejected changes to the wallet DID, endpoint, signing agent DID, or user.

## Authenticated operation discovery

Accepted on 6 December 2026. FinBrief sent a natural-language request and the selected wallet destination to the staging agent. Its submission contained no operation name or input schema. Cognition bound the destination to the task, the Signet adapter verified the caller-specific catalog, and the wallet enforced the grant. The following IDs identify staging traces in the test collector for as long as its retention allows.

| Check | Observed outcome | Evidence |
| --- | --- | --- |
| Live Linear read | Bob discovered and read HER-7. Alice approved the first run. A fresh task with an up-front one-use grant completed unattended. | Unattended discovery `abc5d5c9730b6152eb3430fe3c865ac0`, read `026bee865fd0790d59958a7529b2a989` |
| Live Linear create and read | Bob discovered both operations, created one issue, and used the returned HER-8 key for a signed read. Owner approval released the read. The provider results and final FinBrief response agreed. | Discovery `6d748ef77d0ccd36b285cd9f12f5189e`, create `0a83a2ca8f4fa9b1a7e8dc3c00de44dc`, read request `bc5e3f53488f49ed039b13a47f97c1c1`, approval and execution `8939be89864a626a37cc5d0d2ab6b78a` |
| Revocation with a current card | A staging workload probe used Bob's governed Cognition transport to fetch and verify a card showing an available HER-7 read. After owner revocation, it sent the advertised operation before card expiry. Signet returned HTTP 403 and “no matching active grant”. The grant had zero used calls and the wallet emitted zero provider execution spans in the probe window. | Discovery `e68e839116d45d5e49901dba43958a96`, revoke `cffd9751b13eb53b998d48e2535b3040`, denied send `434190ff6b4a6ddb5ef533a7b20edd82` |
| AGS outbound block | Bob's existing recipient and method allowlist included the wallet and extended-card method. Changing only his outbound block flag at revision 28 produced HTTP 403 with `outbound_a2a_blocked`. Revision 29 restored the full policy contents from revision 27. A fresh signed discovery returned HTTP 200. | Restored discovery AGS trace `98caf1f311994c80b1633efe3c3b3c0d` |
| Concurrent wallet isolation | Two requests entered the same local Cognition worker for the same agent and API client. A barrier forced both discoveries to overlap. Alice and Carol received distinct catalogs, request IDs and results even with the same model tool-call ID. A projected operation colliding with a registered tool failed before model dispatch. | [Worker test](../../adapters/cognition/tests/test_worker_isolation.py) using deterministic model and HTTP wallet fixtures on memory and SQLite. The [separate Rust integration](../../tests/support/connectors.rs) exercises concurrent discovery against two real wallets, signed cards, caller and request binding, and a counted provider. |

To repeat the worker test, install the [Cognition integration](https://github.com/CognicellAI/Cognition/pull/245) and its test dependencies. From Signet, make the Cognition checkout and `adapters/cognition` importable and run `python -m pytest adapters/cognition/tests`. Run the real-wallet suite with `cargo test --locked --all-features`.

## Declarative connectors on main

**Accepted · 5 December 2026.** The GitHub run verified a bounded REST read and comment write using bearer custody. The Linear run verified an OAuth-backed MCP create and read. Both used signed A2A calls from Bob’s real KennelAMS staging agent. [GitHub acceptance record](../../connectors/README.md#acceptance-evidence) · [Linear connectors merged to main](https://github.com/CognicellAI/signet/pull/3)

| Linear checkpoint | Verification |
|---|---|
| Create | With an existing pairing and a one-use grant, Bob created one issue. Signet returned the provider’s native ID, title, and URL. |
| Read and approval | Bob signed a new read using that returned ID. The wallet paused for Alice for 50.5 seconds and completed the read 1.3 seconds after her approval. Both wallet task receipts contain identical ID, title, and URL. |
| Return to FinBrief | The app resumed the original agent task in its original context. Its completed job stored the exact text of the agent’s final artifact. The agent’s prose incorrectly said approval was unnecessary. The wallet recorded the approval before execution. |

The staging test reused Alice’s existing OAuth connection. The regression suite verifies the same field contract against a controlled MCP fixture, including rejection of a missing required field. At acceptance, all 24 Rust tests passed with all features and all-target Clippy passed with warnings denied. The local caller bridge has independent prototype evidence. [Connector tests](../../tests/support/connectors.rs) · [Experimental bridge](../experimental/local-mcp-bridge.md)

## 1. Signet v3 · A2A 1.0 Deterministic Wallet Agent (`v3-a2a` · 4 December 2026)

Verifies [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) and [`docs/v3-a2a-wallet-agent-proposal.md`](../v3-a2a-wallet-agent-proposal.md) on `signet` branch **`v3-a2a`** (`56b4917`) and `AgentGovernanceSystem` branch **`feat/request-integrity-proof`** (`d5c52ee`), with **zero changes to KennelAMS**. [A2A Wire Contract](../contracts/a2a-v1.md) · [Runbook](mvp.md)

| Check | Observed evidence |
|---|---|
| Single-binary footprint & lint | `cargo build --release --locked` produced an **`8.7 MB`** stripped macOS arm64 binary (`rmcp` removed; zero LLMs). `cargo clippy --locked --all-targets -- -D warnings` passed with `0` warnings. |
| Strict A2A `v1.0.0` & `a2a` CLI interop | Official external `/Users/dubh3124/.local/bin/a2a` (`v0.3.1`) executed `a2a card get`, `a2a send`, `a2a task get`, and `a2a task cancel` against `POST /a2a` and `/.well-known/agent-card.json` (`supportedInterfaces`, `httpAuthSecurityScheme`, `securityRequirements`, `typ: "JOSE"`). `SubscribeToTask` and `SendStreamingMessage` SSE verified emitting initial `StreamResponse.task`, live `artifactUpdate` + `TASK_STATE_COMPLETED`, `-32004` on terminal subscribe, and `-32009` on unsupported `A2A-Version: 0.9` (`tests/wallet.rs`). |
| `EdDSA` + `ES256` & generic proof interop | `request-proof+jwt` and `ags-request-proof+jwt` (`purpose: "request-integrity"`, `content_sha256` over raw request bytes) verified for both Ed25519 (`#authentication`, path-based `did:webvh`) and P-256 keys; raw-body tamper rejected, `jti` replay rejected, forward key rotation succeeded, and `did.jsonl` rollback rejected. Independent Python verification (`scripts/verify-wire.py`) passed all 3 v3 fixtures (`tests/fixtures/requests-v3.json`). |
| Browser Connect CSRF & spam defense | Simultaneous Alice (`alice@acme.com`) vs. Mallory (`mallory@evil.com`) Connect requests proved distinct verified `account_label` / `account_id_hash` binding and single-use challenge consumption; unconnected callers hitting public `/a2a` failed `403` with zero pending tasks created. |
| Business idempotency, cumulative budget & PII stripping | Retrying a lost Stripe response with a fresh `jti` and identical `request_id` recovered the original task with `refund_posts == 1`; mutated retry under same `request_id` failed `409 Conflict` (`-32010`); cumulative `budget_max` blocked over-budget split refunds; Stripe PII (`receipt_email`, `metadata`) stripped by output projection (`tests/wallet.rs`). |
| `TargetEnforced` S3 expiry redaction | After a 2-second grant/URL TTL expired, both `GetTask` and identical `request_id` retries returned `{ "expired": true }` with `presigned_url` omitted and zero silent re-minting. |
| Two-case `did:webvh` portability | Backup restore revoked all grants; `--resume-handoff` preserved active & revoked grants and fenced source. Case 5A (Service Host Move, same DID + rotated key) and Case 5B (Portable Domain Rename `old-host.example` → `new-home.example`, immutable `wallet_scid`, `validate_rename_continuity`, old DID `aud` rejected `401`, active grant succeeded & revoked grant rejected under new DID) all passed. |
| Multi-owner concurrency isolation | Concurrent Alice and Carol S3 invocations against Bob’s shared AGS-style `did:webvh` agent DID succeeded independently while cross-wallet misrouting failed `401`. |
| AGS zero-coupling + live cross-process E2E | `AgentGovernanceSystem` (`feat/request-integrity-proof`, `d5c52ee`) passed `cargo fmt --check`, `cargo clippy -D warnings`, and **178/178** workspace tests with zero Signet code (`purpose: "request-integrity"` + `did:webvh:*` policy grant + `identity_proof_audit`). Live cross-process test booted `ags-management` HTTP API + `target/release/signet-core`, obtained real `ags-request-proof+jwt` over HTTP for a previously unseen wallet, rejected a 1-byte tampered body with `401`, approved via Owner API, and retrieved a SigV4 S3 URL via signed `GetTask`. |
| Live split-screen A2A GUI demo | Automated E2E run against `scripts/demo-gui.py --binary target/release/signet-core` verified browser Connect (`201`) → A2A `request_grant` (`TASK_STATE_AUTH_REQUIRED`) → narrow (`2 -> 1`) & approve (`TASK_STATE_COMPLETED`) → A2A `invoke` + live SigV4 S3 download → prompt injection (`403`) → tampered S3 URL (`403`) → `SignetProof` replay (`401`). |

### FinBrief two-customer live run · December 4, 2026

FinBrief used one [Pilot Lab agent](https://app-dev.kennelams.com/organizations/22222222-2222-4222-8222-222222222222/agents/c412680a-fef3-42d9-8404-0a302f5248bb) created under `pilot-builder`. Cognition received a new A2A message containing only the current customer’s CSV for each review. The scoped dev model route used a real DeepSeek model through OpenRouter. Shared dev AGS management ran the generic signer from `d5c52ee` applied to the existing dev revision `9a55b7e`.

| Browser acceptance checkpoint | Observed result |
|---|---|
| Connect and first approval | Two separate browser sessions, two wallets, one agent DID. Each owner approved four issuances over 30 days with automatic background runs. The pending invocation supplied link 1/4. |
| Independent reviews | FinBrief retrieved each CSV from the local SigV4-verifying S3-compatible fixture. Kennel returned Acme Receivables at −$18,400 and Beta Inventory at +$7,300. |
| Signed-out runs and revocation | Both wallets reached 2/4 after FinBrief sign-out. Alice revoked. Her next request yielded zero fresh links. Carol’s wallet independently reached 3/4. |
| Generic Connect proof | A separate fresh-wallet test obtained a real AGS HTTP proof, rejected modified bytes, allowed repeated inspection, verified the signed callback, rejected a re-signed challenge, and observed zero grants after Connect. |

The portable local-signer/analyzer mode also passed the two-customer browser test. The [FinBrief guide](../../examples/finbrief/README.md) includes commands for both paths and the independent Connect test.

### v3 Revisions

| Repository | Branch | Commit | Verification |
|---|---|---|---|
| Signet | `v3-a2a` | `56b4917` | `cargo test --locked` (10/10), `cargo clippy -D warnings`, `8.7 MB` release build, `verify-wire.py`, live `demo-gui.py` |
| Agent Governance System | `feat/request-integrity-proof` | `d5c52ee` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace --locked` (178/178), live cross-process Signet E2E |
| KennelAMS | *(unchanged)* | *(0 changes required)* | App-Orchestrated Outbound uses KennelAMS’s existing A2A 1.0 interface unmodified |

---

## 2. Historical v2 MVP Acceptance · 2 December 2026 (`main`)

*Preserved for historical traceability of the earlier v2 MCP + ADR-0005/0006 milestone on `main` (`df9d943` / `8d3b6e9`).*

| Check | Observed evidence (v2 · `main`) |
|---|---|
| Standalone host (v2 MCP) | P-256 CLI signer enrolled via challenge, invoked S3 GET over MCP, redeemed SigV4 URL against disposable MinIO, and failed on altered key, replay, and revoked grant. |
| Portability (v2) | Same software-wallet identity moved from native macOS to arm64 Linux OCI image (`33.6 MB` binary prior to dropping `aws-sdk-s3` and `askama`); source fenced after handoff. |
| Shared-dev KennelAMS + AGS + Agentgateway 1.4.0 | Real KennelAMS A2A caller invoked Cognition → Agentgateway 1.4.0 → AGS managed signing → Signet v2 MCP → disposable MinIO; post-revocation A2A request returned wallet denial and zero additional capabilities. |
| Historical integration revisions | KennelAMS `codex/signet-mvp` (`8789c629`), AGS `codex/signet-mvp` (`a407ed19`), Cognition `v0.17.3`. |
