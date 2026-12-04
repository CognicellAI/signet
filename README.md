# Signet

[Executive summary](docs/executive-summary.md) · [Use cases](docs/use-cases.md) · [Run the MVP](docs/operations/mvp.md) · [Wire and transfer formats](docs/contracts/mvp-v1.md) · [ADRs](docs/decisions/README.md) · [Milestone evidence](docs/operations/acceptance.md)


**An owner-controlled MCP/API execution proxy fused with a portable, hardware-ready `did:webvh` credential wallet.**

**Open-source ecosystem proposal · 1 December 2026 · v2 draft for product and architecture review**

An owner should be able to say, “This agent—even one operated by someone else—may use this credential for these exact operations, within these rate limits, until this date, and ask my device before doing anything destructive.” The agent can run anywhere. The wallet can run in the cloud, on a home server, on a phone, or backed by dedicated hardware. The owner can revoke permission instantly or move the wallet to another host.

Signet proposes **one lightweight portable core (`signet-core`), two execution modes, and one transport-agnostic `did:webvh` contract**. The wallet holds policy, replay state, and custody seams. **Mode A** executes coarse-credential SaaS calls through an internal secret-injecting egress proxy so broad tokens never leave the wallet. **Mode B** mints provider-enforced capabilities (such as S3 presigned URLs and Verifiable Credential presentations) for capability-native services and external connectors.

> **Revision note:** This proposal supersedes the archived v1 draft ([`archive/v1`](archive/v1/README.md)) following the [first-principles architecture evaluation](docs/first-principles-evaluation.md).

## Architecture views

| View | Question it answers | Open |
|---|---|---|
| C4 system context | Who owns the wallet, requests credential use, approves step-up actions, and executes Mode A vs. Mode B operations? | [Diagram](docs/architecture/c4-context.html) · [Mermaid and explanation](docs/architecture/c4-context.md) |
| C4 containers | How does `signet-core` separate policy, `did:webvh` verification, Mode A egress proxying, and pluggable custody (hardware enclave or OpenVTC VTA)? | [Diagram](docs/architecture/c4-containers.html) · [Mermaid and explanation](docs/architecture/c4-containers.md) |
| C4 dynamic view | How does one single-round-trip `did:webvh` intent become an authorized Mode A proxy call or Mode B capability? | [Diagram](docs/architecture/c4-dynamic-credential-use.html) · [Mermaid and explanation](docs/architecture/c4-dynamic-credential-use.md) |

The [delegated-use contract](delegated-use.md) defines `did:webvh` verification rules, compact JWS intents, Mode A and Mode B execution, step-up approval, hardware/BYOW profiles, threat model, and conformance tests.

## What to build

| Deliverable | Responsibilities | Who operates or consumes it |
|---|---|---|
| **`signet-core` & portable wallet binary** | Single Rust core shipping policy engine, `did:webvh` verifier with monotonic log pinning, replay store, owner UI/API, MCP surface, and Mode A secret-injecting egress proxy. Compiles to cloud servers, laptops, Raspberry Pi/ARM, and mobile/embedded bindings. | Individuals self-host a single binary (SQLite + local enclave/TPM). Organizations or hosted operators run the same core with PostgreSQL and HSM or OpenVTC VTA custody. |
| **Secret-blind adapter SDK & Mode B connector kit** | Mode A: sandboxed WASM provider adapters with declared operation schemas and egress host allowlists—adapters build requests while the wallet runtime injects auth headers. Mode B: optional external connector SDK (e.g., remote MCP) for capability-native providers and one-time proxy tickets. | Independent developers author adapters without being trusted with owner secrets. Providers or third parties may operate Mode B connectors. |
| **Delegated-use specification & conformance suite** | Publish the transport-agnostic compact JWS intent (`EdDSA` + `ES256`), `did:webvh` verification profile, grant/quota/step-up rules, error semantics, and positive/negative test vectors. Version separately from any SDK. | Agent hosts, wallet implementers, hardware wallet builders, and connector authors. |
| **Signer & host integrations** | Adapt local keystores, hardware signers, and managed platforms (including KennelAMS) to emit `did:webvh`-backed Signet intents over HTTPS, local IPC/USB/BLE, or outbound relays. | Agent hosts protect signing keys and bind verified agent identities to intents. |

MCP is a first-class optional surface: the wallet itself can expose MCP tools directly for Mode A (eliminating unnecessary third-party hops), while external MCP servers can participate in Mode B capability minting or Mode A via one-time proxy tickets.

## Two execution modes, one contract

Real-world providers fall into two fundamentally different enforcement classes. Signet treats both as first-class under the exact same signed intent and grant model:

| Mode | Provider class | How authority is enforced | Secret exposure |
|---|---|---|---|
| **Mode A · Egress Proxy (PEP)** | Coarse OAuth2 SaaS APIs (GitHub, Gmail, Slack, Linear, Stripe), static API keys, internal REST APIs | Wallet verifies `did:webvh` intent and argument-level policy, runs the sandboxed adapter, **injects auth headers only to the allowlisted provider host**, and returns the stripped response. | Broad secrets **never leave the wallet boundary**—even when using community adapters or external MCP frontends. |
| **Mode B · Capability Minting** | S3-compatible presigning, holder-bound Verifiable Credentials, capability-native APIs | Wallet verifies `did:webvh` intent and mints a short-lived, operation- and target-bound capability (or verifier-bound presentation) for the agent host or registered connector. | Only the narrow, provider-enforced capability leaves custody; bulk data (e.g., S3 blobs) bypasses the wallet. |

## Authority and trust

| Party | Owns the decision |
|---|---|
| Owner or authorized administrator | Which credential may be used, by which `did:webvh` agent (own or third-party), through which mode/executor, under what argument rules, rate limits, expiry, and step-up approval requirements. |
| Agent host | Which enrolled `did:webvh` key signs an agent’s intent. May belong to the owner or to an independent third party (e.g., Bob’s personal agent or Acme’s SaaS agent). |
| Wallet (`signet-core`) | Whether the **specific intent** passes `did:webvh` cryptographic verification, replay checks, active grant policy, quotas, and any required owner/hardware step-up confirmation. |
| Custody backend | Protecting non-extractable keys and sealed secrets (via hardware Secure Enclave / TPM, local encrypted vault, cloud KMS, or OpenVTC VTA). |
| Provider or verifier | Enforcing its own permissions, OAuth scopes, S3 signatures, or VC verifier trust policies. |

Routine audit records capture identifiers (`did:webvh` SCID/version, grant ID/version), decision, operation, timing, and step-up approval evidence. Raw credentials, reusable tokens, provider payloads, and sensitive tool arguments stay out of routine audit logs.

## Modular core, OpenVTC VTA, and hardware BYOW

Signet separates its portable Rust core from storage and custody behind three traits:

1. **`PolicyStore`:** SQLite or encrypted KV (single-binary self-host, mobile, Raspberry Pi, embedded) or PostgreSQL (team/hosted deployments).
2. **`CustodyBackend`:**
   - **Local hardware & enclave backend:** Apple Secure Enclave, Android StrongBox, TPM 2.0, PKCS#11/HSM, or passphrase-derived encrypted vault. Supports **`ES256` (P-256)** alongside **`EdDSA` (Ed25519)** from Day 1 so silicon secure enclaves work natively.
   - **OpenVTC VTA backend:** Reuses Apache-2.0 OpenVTC VTA (`VTI-Fig-R1` and later) as a private custody backend for organizations and hosted operators—leveraging VTA’s audited Rust `did:webvh` custody, holder-bound VC presentations, and S3 presigning without rebuilding them from scratch. [Release](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/VTI-Fig-R1) · [License](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/VTI-Fig-R1/LICENSE)
3. **`ExecutionMode`:** Mode A (secret-injecting egress proxy + sandboxed WASM adapters) and Mode B (capability minting).

**How OpenVTC VTA pairs with Mode A:** Today, VTA Fig-R1 acts as private custody for `did:webvh` keys, VC presentations, S3 presigning, and master sealing keys while Signet’s wallet-side Egress Proxy handles OAuth2 refresh and single-request secret injection (no VTA fork required). Longer term, OAuth2/static-secret drivers or a constrained `external/http-execute` Trust Task can be contributed upstream to OpenVTC for even tighter process isolation.

**Two hardware BYOW tiers:**
- **Tier 1 (Smart edge — phone, laptop, Raspberry Pi, home appliance):** Runs the complete single-binary wallet (SQLite + Secure Enclave/TPM + Mode A Egress Proxy + Mode B minting) reachable over local IPC/BLE/USB, direct HTTPS, or an untrusted outbound encrm, ypted relay (NAT traversal without exposing keys).
- **Tier 2 (Constrained hardware signer — MCU / dongle):** Holds non-extractable silicon keys for pure cryptographic signing (Mode B capabilities, `did:webvh` updates, VC presentations) and serves as a physical button/screen step-up approver paired with a companion host running the Mode A proxy.

## Threat model and non-goals

| Threat | Signet mitigation | Residual limit / non-goal |
|---|---|---|
| Impersonation, tampering, replay, connector redirection | `did:webvh` signature over immutable JWS intent, monotonic log pinning, tight `exp` + `(iss, jti)` replay cache, Mode B dual-party auth. | Relies on the agent host protecting its own signing key. |
| Broad credential leakage to tool servers or adapters | Mode A keeps OAuth tokens and API keys inside the wallet behind host-allowlisted secret injection; Mode B releases only provider-enforced bounded capabilities. | Mode B bearer capabilities (e.g., S3 presigned URLs) remain copyable until short TTL expiry. |
| Prompt-injected authorized agent | Fine-grained argument policies, per-grant rate/quota ceilings, and **interactive / hardware physical-tap step-up approval** showing parsed intent on the owner’s trusted device. | Auto-approved grants cannot distinguish benign vs. prompt-injected calls that stay strictly inside scope and quota. |
| DNS / TLS CA hijacking of third-party agents | `did:webvh` SCID genesis binding, monotonic log pinning, and required `preRotation` prevent silent key takeover. | `did:webvh` proves continuity, not reputation; owner UI must surface domain verification and VC attestations. |
| Compromised external Mode B connector tampering with responses | Mode A removes third-party connectors from the data plane altogether. | When an external Mode B connector relays provider output, response integrity depends on provider/verifier receipts or Mode A direct execution. |

## Portability and operating model

An owner can **create** a hosted, self-hosted, or hardware-backed wallet, **restore** an encrypted export, or **connect** an existing custodian (such as OpenVTC VTA).

Signet classifies wallet state honestly into three portability tiers:
1. **Non-exportable identity and VC signing keys** (Secure Enclave, TPM, or VTA): Never exported as raw private key bytes. On migration to a new host or device, the wallet rotates to fresh host-bound keys via its `portable: true` `did:webvh` log—preserving cryptographic lineage and informing agents cleanly.
2. **Portable policy, audit, and owner-recoverable secrets:** Versioned, owner-encrypted bundle carrying `did:webvh` references, pinned agent log states, grants, revocations, quotas, static API keys, and self-owned OAuth clients.
3. **Multi-tenant hosted OAuth connections:** Provider refresh tokens bound to a hosted operator’s `client_id` cannot legally transfer to another operator; the export inventory marks them clearly as *re-consent required* on operator exit.

For planned migration: pause issuance, reconcile in-flight decisions, rotate the wallet’s `did:webvh` to the destination host, import policy and revocations, verify both an allowed and a revoked request, and disable the original host. After disaster recovery where freshness cannot be proven, restore grants as inactive pending owner re-confirmation.

## Implementation and decision gates

The [architecture decision log](docs/decisions/README.md) records implementation choices and links them to the relevant proposal gates and verification evidence.

1. **Contract first.** Publish the `did:webvh` verification profile, compact JWS intent (`EdDSA` + `ES256`), single-round-trip replay rules, Mode A egress-allowlist schema, migration bundle format, and negative test vectors.
2. **Smallest dual-mode vertical slice.** Ship a single-binary `signet-core` wallet (SQLite + local enclave/encrypted vault), `did:webvh` verifier with monotonic pinning, owner grant/step-up UI, and **two real adapters on Day 1**: **S3 presigning (Mode B)** and **GitHub Issues/PRs via OAuth/PAT (Mode A secret-injecting egress proxy)**. Integrate one standalone signer and KennelAMS.
3. **Sandbox, hardware & OpenVTC custody.** Add the secret-blind WASM adapter runtime for Mode A, plug in **OpenVTC VTA** as a `CustodyBackend` (proving VC presentations + S3 via VTA), and validate `ES256` hardware enclave signing + outbound relay transport for a BYOW phone/Pi wallet.
4. **Prove independent operation & portability.** Run with a third-party `did:webvh` agent (including live key rotation and deactivation), migrate hosted to self-hosted via `did:webvh` wallet rotation, verify revoked grants remain denied, and test cross-implementation export import.
5. **Finalize long-term custody strategy.** Compare operational footprint, recovery ergonomics, and isolation between local hardware/KMS custody and OpenVTC VTA (including whether to contribute Mode A OAuth/HTTP-execute drivers upstream to OpenVTC).

**Status:** The `did:webvh` specification, OpenVTC VTA `VTI-Fig-R1` baseline, and KennelAMS dev identity evidence have upstream records. The combined `signet-core` runtime, Mode A egress proxy, hardware BYOW relay profile, migration procedure, and conformance suite are proposed and unverified.
