# Delegated credential use

**Draft contract (v2) · For agent-host, wallet, adapter, and connector implementers.** These are semantic requirements for a portable, `did:webvh`-native, hardware-ready prototype. Wire schemas, error codes, and interoperability fixtures require a published v1 release. [Proposal](README.md) · [Runtime view](docs/architecture/c4-dynamic-credential-use.md) · [Evaluation](docs/first-principles-evaluation.md)

## Identity model (`did:webvh`)

All Signet agents identify themselves using **`did:webvh`** (`did:webvh:<SCID>:<domain>[:path]`). Wallets SHOULD also hold a `portable: true` `did:webvh` so wallet host migrations remain cryptographically verifiable to enrolled agents.

### Mandatory `did:webvh` verification rules

1. **Algorithms (hardware-ready):** Wallets and agent hosts MUST support both **`EdDSA` (Ed25519)** and **`ES256` (NIST P-256)** so software hosts, OpenVTC VTA, and silicon secure enclaves (Apple Secure Enclave, Android StrongBox, TPM 2.0, embedded secure elements) interoperate without key-type translation.
2. **Monotonic log pinning:** Upon enrolling an agent and on every verified refresh, the wallet MUST persist `(scid, did, last_version_id, last_entry_hash, active_auth_keys, deactivated)` in `PolicyStore`. Any fetched `did.jsonl` that rolls back, forks from `last_entry_hash`, or alters history MUST be rejected and flagged.
3. **Cache-first resolution & rotation:** Wallets MUST NOT fetch `did.jsonl` synchronously on every invocation. Verify intents offline against cached pinned keys while within cache TTL. Trigger a conditional refresh (`ETag` / `If-Modified-Since`) on cache expiry, on an **unknown `kid`** (seamless third-party key rotation), or upon receiving a signed deactivation notice. Bound maximum deactivation staleness explicitly in wallet policy.
4. **SSRF and DoS hardening:** The `did:webvh` HTTP fetcher MUST resolve DNS first and block loopback, RFC 1918, link-local, multicast, and cloud-metadata IP ranges before connecting; disallow unverified TLS; enforce strict connect/read timeouts; and cap `did.jsonl` response size and log-entry count.
5. **Pre-rotation & domain-migration policy:** Third-party agents SHOULD enable `preRotation` (`nextKeyHashes`); wallets MAY require `preRotation` for high-privilege grants. When a `portable: true` agent migrates domains (same `<SCID>`, new domain string), grants bound to third-party agents MUST pause pending owner re-confirmation by default unless the owner explicitly opted into SCID-lineage continuity.

## Enrollment and grant approval

1. **Wallet setup:** The owner initializes a wallet (cloud, single-binary self-hosted, or hardware/BYOW) or connects an existing custodian (such as OpenVTC VTA). Connecting a provider account records a local handle, execution mode (**Mode A** or **Mode B**), allowed provider egress hosts (Mode A), supported operations, and provider limits.
2. **Agent enrollment:** The owner selects an own or third-party `did:webvh` agent. The wallet resolves and pins its `did.jsonl` history, verifies `preRotation` policy, and verifies proof of key control over an enrollment challenge bound to the wallet DID and setup session. Display the verified domain and any trusted third-party Verifiable Credential attestations—**`did:webvh` proves continuity, not trustworthiness**. Enrollment alone authorizes nothing.
3. **Optional Mode B connector registration:** Only required when an external service principal executes Mode B capabilities (or submits Mode A one-time proxy tickets). Verify the connector’s distinct service identity (e.g., mTLS or `did:webvh` service key), register its manifest, and pin its identity separately from the agent.
4. **Grant approval:** The owner approves a grant specifying verified agent identity, credential handle, execution mode, allowed versioned operations, typed argument/resource constraints, blast-radius limits (rate/call/spend ceilings), validity window, and whether matching calls are `auto` or require **`step_up`** interactive/hardware confirmation.

| Record | Proposed minimum |
|---|---|
| Pinned agent state | `scid`, full `did:webvh`, `last_version_id`, `last_entry_hash`, active verification keys, `preRotation` status, cache expiry, trust attestations, status (`active`, `paused_migration`, `deactivated`). |
| Grant | Owner & wallet DID, grant ID & monotonic `grant_version`, agent `scid`/`did`, optional Mode B executor principal, credential handle, execution mode (`mode_a_proxy` or `mode_b_capability`), allowed versioned operations, argument/resource policy, rate/quota ceilings, `approval_mode` (`auto` \| `step_up`), validity interval, status. |
| Agent intent (Compact JWS) | Protected header: `alg` (`EdDSA` \| `ES256`), `typ: "signet-intent+jwt"`, `kid`. Payload: `ver`, `iss` (agent `did:webvh`), `aud` (wallet `did:webvh`), `sub` (credential or grant ref), optional `exec` (Mode B connector principal), `op` (versioned operation), `args` (typed JSON arguments), `iat`, `exp` (`exp - iat <= 60s`), `jti` (128-bit random nonce). |
| Authorization receipt | `jti`, verified agent `scid` & `version_id`, optional executor principal, matched `grant_version`, decision time, step-up approval evidence (if any), outcome (`executed`, `capability_issued`, `denied`, `pending_approval`, `uncertain`), and provider status code where executed in Mode A. |

### Transport-agnostic, single-round-trip envelope

The agent host signs a **Compact JWS (RFC 7515)** over the exact serialized payload bytes—eliminating JSON canonicalization bugs and avoiding hop-by-hop HTTP binding errors.

- **No per-call wallet challenge:** Anti-replay is enforced via tight validity windows (`exp - iat <= 60s`, bounded clock skew) and an atomic unique index on `(iss, jti)` retained until `exp + clock_skew`. Explicit server challenges are reserved for **enrollment** and **external VC verifiers** (kept strictly distinct from intent `jti` values).
- **Transport independence:** The same JWS envelope can be delivered over:
  1. **Direct HTTPS / MCP** (cloud or reachable self-hosted wallet),
  2. **Local IPC / loopback / USB-HID / BLE** (local host talking to a hardware/desktop wallet), or
  3. **Untrusted outbound encrypted relay** (a phone or home BYOW wallet behind NAT holding an outbound WebSocket/QUIC tunnel to a blind relay that cannot read plaintext or mint authority).

## One invocation

### Common verification boundary (Mode A and Mode B)

1. The wallet parses the JWS header and payload, validates `aud` matches this wallet’s `did:webvh` (or active SCID), checks `iat`/`exp` bounds, and resolves the signing key from pinned `did:webvh` state (refreshing on unknown `kid` or expired cache).
2. In a single serialized transaction on `PolicyStore`, the wallet atomically:
   - Inserts `(iss, jti)` into the replay table (failing closed on duplicate),
   - Evaluates the current active `grant_version` against `iss`, optional `exec`, `op`, and typed `args` (failing closed if revoked, expired, or paused on domain migration),
   - Checks and increments rate/quota counters, and
   - Persists the authorization decision (or `pending_approval` state for `step_up`) **before** touching custody or outbound network.
3. If `approval_mode == step_up`, the wallet pushes the parsed, human-readable intent (`agent`, `op`, `target`, key `args`) to the owner’s trusted UI or hardware device (physical tap / biometric confirmation) and proceeds only after explicit, non-spoofable confirmation before intent expiry (or within a bounded approval window).

### Mode A · Secret-Injecting Egress Proxy (~95% of APIs)

Used for coarse-scoped OAuth2 SaaS APIs, static API keys, and internal REST APIs where the provider cannot enforce single-operation attenuation:

1. **Secret-blind adapter execution (default):** A sandboxed WASM/declarative adapter inside the wallet maps `(op, validated_args)` to a relative HTTP request (`method`, `path`, `query`, `headers`, `body`). The adapter never receives raw credentials.
2. **Wallet runtime secret injection:** The wallet runtime verifies the target host against the account’s pinned **egress host allowlist** (disallowing cross-origin redirects carrying auth headers), obtains or refreshes the credential from `CustodyBackend` (local enclave/vault or OpenVTC VTA), injects the `Authorization` header/key, executes the single HTTP call, strips auth headers, records the provider status, and returns the sanitized response directly to the agent host (or through an MCP frontend).
3. **Optional One-Time Proxy Ticket (for external connectors):** Where an external connector must construct complex provider HTTP payloads, the wallet may issue a single-use, 30-second proxy ticket bound to `(method, host, path, body_sha256)`. The connector sends the HTTP request through the wallet’s Egress Proxy with that ticket; the proxy verifies exact byte match, injects credentials, forwards to the provider, and returns the response. The connector never sees the secret and cannot widen the call.

### Mode B · Bounded Capability Minting (~5% of APIs)

Used only when the provider or verifier natively enforces the grant’s attenuation (or the owner explicitly approves a provider-scoped capability):

1. If an external connector submits the intent, the wallet independently authenticates the connector principal and verifies it matches `exec` in the signed intent and the grant.
2. The wallet invokes `CustodyBackend` (local hardware/vault or private OpenVTC VTA consumer identity) to mint the bounded authorization—e.g., an S3 presigned URL (method, key, short TTL) or a holder-bound VC presentation (intended verifier, fresh verifier challenge, owner claim-disclosure policy).
3. The wallet returns only the bounded capability to the authenticated caller. The caller executes the operation against the provider/verifier directly. Issuance does not prove provider execution; only an authenticated provider receipt does.

### Failure, idempotency, and revocation

- An unavailable `PolicyStore` or `CustodyBackend` fails closed.
- Competing authorization and revocation mutations serialize on `grant_version`; revocation commits block all subsequent issuance/execution.
- On ambiguous custody or provider timeouts, re-verify current grant status before retry and propagate separate provider idempotency keys where supported.
- Revocation blocks all future calls immediately; in Mode A this takes effect before the next provider request, while in Mode B already-issued bearer capabilities remain valid until their short provider TTL expires.

## Credential classes and trust limits

| Credential class | Execution mode | Enforcement boundary | Rule |
|---|---|---|---|
| Coarse OAuth2 SaaS account (GitHub, Gmail, Slack, Stripe) | **Mode A (Egress Proxy)** | Wallet argument policy + egress host allowlist | Refresh/access tokens never leave the wallet boundary. |
| Static API key / DB / custom header secret | **Mode A (Egress Proxy)** | Wallet argument policy + egress host allowlist | Unsupported for release to external connectors; executed only through Mode A. |
| Provider capable of fine-grained presigning (e.g., S3 SigV4) | **Mode B (Capability Minting)** | Provider enforces method, key, and TTL | Lifetime capped at shorter of grant remainder and provider limit. |
| Holder-bound Verifiable Credential | **Mode B (Capability Minting)** | Verifier checks holder `did:webvh`, issuer, challenge, status | Apply owner claim-disclosure policy; keep verifier challenge distinct from intent `jti`. |

## Host, hardware BYOW, and KennelAMS integration

- **Standalone host:** Enrolls its `did:webvh`, signs Compact JWS intents in the tool/MCP transport layer using `EdDSA` or `ES256`, and calls the wallet directly (Mode A) or via a Mode B connector.
- **Hardware / BYOW wallets:**
  - *Tier 1 (phone, laptop, Raspberry Pi):* Runs `signet-core` + SQLite + Secure Enclave/TPM + Mode A Egress Proxy + Mode B minting over direct HTTPS, local IPC/USB/BLE, or an untrusted outbound relay.
  - *Tier 2 (constrained hardware signer):* Signs Mode B capabilities (`ES256`/`EdDSA`, SigV4, VCs) and provides physical button/screen step-up approval paired with a companion host running the Mode A proxy.
- **KennelAMS:** Cognition invokes the wallet’s MCP surface (Mode A) or an external connector (Mode B) through Agentgateway. After verifying trusted runtime context (Tenant, Agent, Connection, Binding, tool), the managed signer emits the `did:webvh`-backed Signet JWS intent bound to the wallet’s `did:webvh` (and `exec` if Mode B). Wallet ownership, policy, and custody remain independent of KennelAMS. [Dev identity evidence](https://github.com/CognicellAI/Kennel/blob/37f486f84e7f4a2ac0a91c7156f404c46a16cb3d/docs/operations/ags-agent-card-discovery-dev.md) · [KennelAMS runtime path](https://github.com/CognicellAI/Kennel/blob/493387ae5bda3c60752b170c56383fbf957cddfd/docs/architecture/18-self-service-mcp-connections.md#runtime-path)

## Conformance evidence required

| Test | Pass condition |
|---|---|
| Third-party `did:webvh` lifecycle | Valid enrollment, seamless rotation via unknown-`kid` refresh, deactivation rejection, and hard rejection of `did.jsonl` rollback or fork from pinned `last_entry_hash`. |
| `did:webvh` SSRF & migration | Fetcher blocks loopback/private/metadata IPs after DNS resolution; `portable: true` agent domain change pauses third-party grants by default. |
| Dual-algorithm hardware parity | Identical intent verification succeeds for both `EdDSA` (Ed25519) and `ES256` (P-256 hardware enclave) keys. |
| Mode A secret isolation | Sandboxed WASM adapter and external MCP/proxy-ticket caller never observe raw OAuth tokens or API keys; cross-origin redirects drop auth headers; disallowed hosts/args fail closed. |
| Mode B isolation & dual-party auth | Two agents / one connector and one agent / two connectors enforce exact bindings; a valid connector cannot mint directly at VTA or read another owner’s custody material. |
| Tampering, replay & race conditions | Mutated `aud`, `exec`, `op`, `args`, expired `exp`, or concurrent duplicate `(iss, jti)` all fail; at most one wins; concurrent revoke/use serializes cleanly on `grant_version`. |
| Blast-radius & step-up defense | Quota/rate limit exhaustion blocks further calls; `step_up` grants block execution until explicit owner/hardware confirmation is recorded. |
| Failure, recovery & wallet exit | Store/custody outages fail closed; after wallet migration via `portable: true` `did:webvh` rotation, active grants succeed, revoked principals fail, old host cannot issue, and multi-tenant OAuth items surface re-consent cleanly. |
