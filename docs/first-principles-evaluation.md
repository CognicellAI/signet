# First-Principles Evaluation of Signet

> **Historical note (`v3-a2a`):** This 1 December 2026 review evaluated the archived v1 proposal and led to v2’s hybrid execution proxy and subsequently to **Signet v3** ([v3 A2A Wallet Agent Proposal](v3-a2a-wallet-agent-proposal.md) · [ADR-0007](decisions/0007-a2a-wallet-agent-architecture.md)), which replaced opaque Mode A/B labels with the universal `CapabilityAdapter` seam (`WalletExecuted` / `TargetEnforced`) and moved the primary wire protocol to strict A2A 1.0 JSON-RPC.

**Architecture and product review · 1 December 2026 · Evaluation of the archived v1 proposal and contract, incorporating `did:webvh`, OpenVTC VTA tradeoffs, and hardware/BYOW constraints.** [Archived v1 proposal](../archive/v1/README.md) · [Archived v1 contract](../archive/v1/delegated-use.md) · [Current Signet README](../README.md)

## Executive summary

The initial Signet proposal ([`archive/v1`](../archive/v1/README.md)) was a disciplined early architecture draft—unusually honest about trust boundaries, revocation races, and provider enforcement limits. Its core separation of concerns (wallet custody/policy vs. execution vs. agent host identity) and its use of end-to-end signed intent rather than hop-by-hop HTTP auth are cryptographically sound.

However, evaluated from first principles, **v1 contained a foundational structural contradiction**: it was architected around an **untrusted third-party connector** receiving **single-operation, provider-enforced capabilities**, yet ~95% of real-world APIs (SaaS OAuth, API keys, databases) cannot mint single-operation attenuated capabilities. It also incurred an unnecessary per-call wallet challenge round-trip, lacked a prompt-injection threat model, and coupled the baseline deployment tightly to a server-side multi-container stack that conflicts with a long-term **hardware, embedded, and Bring-Your-Own-Wallet (BYOW)** trajectory.

Two subsequent architectural clarifications sharpen the path forward:
1. **Agents (and wallets) use `did:webvh` specifically**, which cleanly solves third-party cross-owner delegation, verifiable key rotation, and host portability without ledger infrastructure or generic DID fragmentation.
2. **OpenVTC VTA** should be treated as a first-class pluggable custody backend—not rebuilt from scratch where it excels (`did:webvh` custody, VC presentations, S3 presigning), while a lightweight Rust core (`signet-core`) with a **Secret-Injecting Egress Proxy (Mode A)** solves the 95% SaaS case and enables single-binary, mobile, embedded, and hardware BYOW wallets.

## First-principles constraints

Stripped of specific technologies, delegated credential use is governed by five hard constraints:

1. **Authority is only enforced where a secret is held or verified.** Either the *provider* natively enforces fine-grained attenuation (e.g., S3 SigV4 presigned URLs, VC verifier policies), or the *owner’s trusted boundary* holds the broad secret and executes/proxies the provider call itself. No cryptographic envelope between agent, connector, and wallet can make a coarse provider token fine-grained.
2. **The data plane is a trust boundary.** Any intermediary that relays tool arguments and provider responses sees confidential data and controls the agent’s observation stream (creating a direct indirect-prompt-injection vector).
3. **Online authorization trades latency and availability for immediate revocation.** Checking a central wallet on every invocation provides strong revocation and central auditability at the cost of synchronous network hops and availability coupling.
4. **The dominant failure mode in agentic systems is a hijacked authorized agent, not a forged signature.** Prompt injection causes an *authentic* agent to legitimately sign an *in-grant* request with malicious intent.
5. **Hardware and BYOW wallets live behind NAT and in constrained silicon.** A phone, home box, or hardware secure element cannot require PostgreSQL + a multi-container daemon stack, often supports **P-256 (`ES256`)** in silicon rather than Ed25519, and cannot assume a permanently reachable public inbound HTTPS endpoint.

## What v1 got right

- **Honesty about broad credentials:** [`archive/v1/delegated-use.md`](../archive/v1/delegated-use.md) explicitly refused to release broad static secrets or broad bearer tokens to independent connectors when the grant is narrower.
- **End-to-end signed intent over hop-by-hop HTTP auth:** Signing an immutable envelope bound to wallet audience, executor principal, operation, arguments, and expiry is cryptographically sound—and makes the envelope naturally transport-agnostic (HTTPS, local IPC/USB/BLE, or untrusted outbound relay).
- **Dual-party authorization:** Authenticating the originating agent and executing connector independently closes intent-redirection and rogue-connector attacks where external connectors are used.
- **Distributed-systems rigor:** Separating *permission granted*, *authorization issued*, and *provider outcome*; serializing grant evaluation against revocation; persisting decisions before custody calls; and defining negative conformance tests.
- **Falsifiable decision gates:** Benchmarking custody backends against explicit acceptance criteria.

## Core architectural tensions identified in v1

### 1. The capability enforcement cliff (~95% SaaS vs. ~5% capability-native)

| Provider class | Examples | Can mint single-op, arg-bound capability? | Fits v1’s untrusted connector model? |
|---|---|---|---|
| Capability-native storage / protocols | S3 presigned URLs | Yes (method, object key, short TTL) | Yes |
| Verifiable credentials | Holder-bound VCs | Yes (verifier- and challenge-bound presentation) | Yes |
| Coarse OAuth SaaS APIs | Gmail, GitHub, Slack, Linear, Notion, Jira, Stripe | No (coarse scopes, long-lived bearer tokens) | No—violates broad-token rule or degrades grant precision |
| Static API keys / DB credentials | OpenAI, Postgres, internal REST APIs | No | No |

Under v1’s rules, independent connectors could not serve most SaaS APIs without either degrading grants to coarse OAuth scopes (turning per-call signed argument inspection into unenforceable ceremony) or moving execution inside the wallet boundary—which v1 relegated to a one-line footnote.

### 2. The connector trust paradox

Even when v1’s cryptography works flawlessly, a third-party connector still reads all tool arguments, reads all provider responses (PII, emails, documents), controls the response returned to the agent (indirect prompt-injection surface), and holds any issued bearer capability until expiry. Paying for connector registration, mTLS, manifest pinning, and extra network hops makes sense when an external service *must* consume a capability (Mode B), but collapses for the 95% SaaS case where a wallet-side **Secret-Injecting Egress Proxy** keeps secrets inside the owner’s boundary while supporting secret-blind sandboxed adapters.

### 3. The semantic validation bottleneck

Requiring the wallet to independently validate security-relevant arguments from signed operation schemas means the wallet must know both the schema semantics *and* the true enforcement granularity of the provider. In Mode A (wallet-executed egress proxy), the wallet enforces argument policies directly against the outbound HTTP request; in Mode B (capability minting), the wallet enforces only what the provider’s capability cryptographically restricts.

### 4. Identity (`did:webvh`) and OpenVTC VTA — nuanced assessment

#### Why `did:webvh` is the right identity choice for cross-party agents
An initial skepticism of generic "DIDs" does not apply evenly once the protocol commits specifically to **`did:webvh`** and targets **third-party / cross-owner delegation** (Alice granting her wallet credentials to Bob’s or Acme’s agent):

- **Raw pinned JWKs** fail when third-party agents need independent key rotation without re-enrolling with every wallet owner.
- **Plain `did:web` / HTTPS JWKS** trusts DNS + Web PKI and breaks if an agent migrates domains or is operated by an individual without stable domain control.
- **`did:webvh`** eliminates multi-method fragmentation and ledger nodes while giving **self-certifying cryptographic continuity (`SCID`)**, verifiable update history resistant to DNS/CA hijacking, clean key rotation and deactivation, and **domain portability (`portable: true`)**—which also solves wallet audience migration when a Signet wallet itself uses a `portable: true` `did:webvh`.

To be safe in production, Signet must enforce five concrete `did:webvh` rules:
1. **Pin monotonic log state in `PolicyStore`:** Store `(scid, last_version_id, last_entry_hash, active_auth_keys)` and reject rollbacks or forks from pinned history.
2. **Explicit SCID vs. full-DID grant binding policy:** Decide whether domain migration (`portable: true`) preserves grants automatically or pauses them pending owner re-confirmation (default: pause for third-party agents).
3. **Cache-first resolution + `kid`-miss refresh:** Never resolve `did.jsonl` synchronously on every tool call; refresh on cache TTL expiry, unknown `kid`, or signed deactivation webhook, and bound deactivation staleness explicitly.
4. **SSRF and DoS hardening:** Block private/loopback/link-local/metadata IPs *after* DNS resolution, enforce strict timeouts, and cap `did.jsonl` byte size and entry count.
5. **Pre-rotation and trust attribution:** Require `preRotation` for third-party agents, and distinguish *continuity* (`did:webvh`) from *trustworthiness* (verified domain + third-party VC attestations shown on the owner grant screen).

#### Balanced assessment of OpenVTC VTA
Where an initial critique over-rotated against VTA:
- **Do not rebuild `did:webvh` custody or VC presentations from scratch.** OpenVTC VTA already implements audited Rust custody, holder-signed presentations, and S3 presigning.
- **Single-consumer VTA access is normal for private custody.** Because VTA sits inside the wallet boundary, having the Wallet app be VTA’s sole authenticated consumer mirrors an app holding one IAM role to AWS KMS.
- **Non-exportable VTA signing keys + `did:webvh` rotation is a security feature.** On wallet migration, rotating to fresh host-bound keys via the wallet’s `did:webvh` log avoids exporting raw private signing keys.

Where VTA Fig-R1’s real gaps remain:
- **No OAuth2 or static-secret external-account drivers** in Fig-R1—requiring either Signet’s Mode A Egress Proxy alongside VTA (zero VTA fork today) or upstream OAuth/static-secret/HTTP-execute drivers in OpenVTC.
- **Operational footprint** (App + DB + VTA daemon) is fine for organizations and hosted operators, but too heavy as the sole baseline for single-binary, mobile, embedded, and hardware BYOW wallets.

### 5. Unnecessary per-invocation challenge round-trip

v1 required fetching a wallet-issued challenge through the connector on every invocation (5–6 sequential hops plus a DB write and custody RPC). Because the wallet already enforces clock bounds, expiry, and replay storage, a **client-generated 128-bit `jti` + tight `iat`/`exp` window (<= 60s) + atomic replay table `(iss, jti)`** achieves equivalent anti-replay security in **one round-trip**. Explicit challenges remain for enrollment and external VC verifiers.

### 6. Portability vs. OAuth reality

OAuth refresh tokens are bound to a registered `client_id` / `client_secret`; a hosted operator cannot export multi-tenant OAuth client secrets to a self-hosting user. Portability must honestly separate:
- **Non-exportable identity/VC keys** (migrated via `did:webvh` rotation),
- **Owner-recoverable policy, audit, and static/self-owned secrets** (portable encrypted bundle), and
- **Multi-tenant OAuth bindings** (re-consent required on operator change).

### 7. Missing threat model for prompt-injected authorized agents

Cryptographic provenance prevents impersonation and replay, but does not stop an enrolled agent hijacked by prompt injection from abusing a valid grant. Signet must pair cryptographic delegation with **blast-radius controls** (call/rate limits, spend/size ceilings) and **first-class step-up human/hardware approval**—where a hardware or smartphone BYOW wallet provides a physical tap / biometric confirmation that no cloud LLM prompt injection can spoof.

## Resulting architectural direction (Signet v2)

All findings above are synthesized into the revised proposal ([`README.md`](../README.md)) and contract ([`delegated-use.md`](../delegated-use.md)):

1. **Lightweight, portable `signet-core` (Rust) with three swappable traits:** `PolicyStore` (SQLite / embedded KV / PostgreSQL), `CustodyBackend` (Secure Enclave / TPM / encrypted local vault / **OpenVTC VTA**), and `ExecutionMode` (**Mode A** Egress Proxy + **Mode B** Capability Minting).
2. **Hybrid Mode A + Mode B solving 100% of providers:** Mode A keeps OAuth tokens and static API keys inside the wallet boundary behind a secret-injecting egress proxy (with secret-blind WASM adapters or one-time proxy tickets); Mode B uses VTA/local custody for S3 presigning and VC presentations.
3. **`did:webvh` everywhere, `ES256` + `EdDSA` from Day 1:** Unlocks third-party agent rotation and portable wallet identities while supporting P-256 hardware silicon (Apple Secure Enclave, Android StrongBox, TPM 2.0, embedded secure elements).
4. **Transport-agnostic single-round-trip JWS intents:** Works over direct HTTPS (cloud), local IPC/USB/BLE (hardware), or an untrusted outbound relay (phone/home BYOW behind NAT) without per-call wallet challenges.
5. **Prove the hard case in Gate 2:** Ship S3 presigning (Mode B) and a coarse-scoped OAuth SaaS API like GitHub (Mode A) together in the first vertical slice.
