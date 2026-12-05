# Signet v3 Refactor Proposal: A2A 1.0 Deterministic Wallet Agent

**Current transport scope.** Agents invoke the wallet over A2A. Remote MCP is an implemented provider transport. The separate local MCP client bridge is an experimental prototype with further development deferred. [ADR-0011](decisions/0011-a2a-wallet-ingress-and-provider-transports.md)

> **Status:** Accepted direction for `v3-a2a` branch implementation (supersedes ADR-0006 and refines ADR-0005, `AGENTS.md`, `README.md`, and `delegated-use.md`)  
> **Date:** December 2026  
> **Scope:** Protocol, lifecycle, and `signet-core` refactor toward a strict A2A 1.0 deterministic Wallet Agent—preserving Layer-1 custody and the universal `CapabilityAdapter` execution engine, collapsing protocol/state-machine sprawl, and requiring **zero changes to KennelAMS** and **zero Signet-specific code in AGS**.

---

## 1. First-Principles Diagnosis

### 1.1 The Irreducible Problem

Signet exists to solve **Asymmetric Cross-Org Delegation**:

> An external AI agent (a vendor SaaS agent, partner automation, or third-party bot) needs to perform a bounded, high-stakes action on an account or datastore owned by someone who **does not trust the software, LLM, or cloud running that agent**.

Stripped to first principles, only **five primitives** are required to solve this problem:

1. **Owner-held custody & policy.** The owner holds the long-lived secrets, active grants, replay state, and kill switch inside their own boundary.
2. **Portable cryptographic identity (`did:webvh`).** Both the external agent and the owner’s wallet carry verifiable, key-rotatable, host-independent identities.
3. **Action-bound signed request proof.** Every delegated request is bound cryptographically to the caller’s `did:webvh`, the target `wallet_did`, the exact transmitted request bytes, a single-use `jti`, and a short `exp`.
4. **Deterministic enforcement & bounded execution (zero LLM in the trust path).** Exact code checks the signature, replay state, idempotency, and bounds, then delegates to a pluggable `CapabilityAdapter` that either **executes the bounded call inside the wallet** (`WalletExecuted`, injecting coarse credentials only at dispatch) or **issues a short-lived cryptographic artifact** (`TargetEnforced`, such as a 60s S3 presigned URL or signed attestation) enforced directly by the downstream provider or verifier.
5. **Async human-in-the-loop consent.** When an agent lacks a grant—or invokes an action requiring step-up confirmation—the owner can inspect the exact typed parameters, optionally narrow limits, and approve or deny asynchronously.

Neither MCP nor A2A is one of those five primitives. Both are wire envelopes around them.

### 1.2 Why Signet v2 Accumulated Accidental Complexity

Signet v2 started MCP-first, which implicitly gave Signet a **Composio-shaped tool-server posture**. Once real multi-party workflows (ADR-0006: onboarding, access requests, task continuation, multi-wallet selection) were layered on top, the mismatch showed up directly in the codebase:

- **MCP mismatches 1-to-many counterparties.** MCP was designed for *one agent host mounting a static set of tools*. When Bob’s shared SaaS agent serves Alice, Carol, and 10,000 other customers, registering every customer’s Signet wallet as an MCP server on Bob’s agent breaks operationally and actively invites prompt-injection cross-access (because the LLM can see multiple customers’ tools at once).
- **Custom async plumbing duplicated everything.** Because MCP has no native cross-org discovery + `AUTH_REQUIRED` consent state machine, v2 built bespoke HTTP endpoints and parallel lifecycles. `signet-core` grew from ~1,400 LOC to **6,349 Rust LOC + 78 SQL LOC (6,427 LOC total)**:
  - **4 JWS media types:** `signet-enroll+jwt`, `signet-intent+jwt`, `signet-attempt-query+jwt`, `signet-access-request+jwt`
  - **2 parallel approval lifecycles:** `attempts` (`PendingApproval`) and `access_requests` (`Pending`)
  - **2 caller authentication systems:** `did:webvh` signatures for invocations + static `HostRecord`/`host_secret` bearer tokens for access requests
  - **30-method `PolicyStore` trait** (`src/policy.rs`: 2,046 LOC) and **8 SQLite tables** (`migrations/001_wallet.sql`)
  - **Overlapping public routes:** `/mcp`, `/v1/invoke`, `/v1/attempts/{id}/result`, `/v1/hosts/*`, `/v1/access-requests*`

### 1.3 Why an A2A 1.0 Refactor Simplifies Signet *and* Decouples the Ecosystem

A2A 1.0 matches the actual topology of cross-org delegation (**Agent-to-Counterparty**) and is already the external protocol standardized across KennelAMS, Cognition, Agentgateway, and AGS (validated against the official A2A TCK). Exposing Alice’s Signet wallet as **Alice’s deterministic (non-LLM) Wallet Agent** on A2A 1.0 gives Signet one standard wire mechanism for:
- Signed capability discovery (`/.well-known/agent-card.json` anchored by `did:webvh`)
- Structured typed requests and results (`Part { data, mediaType }`, no free-form prose)
- Native async human consent (`TASK_STATE_AUTH_REQUIRED` → `TASK_STATE_WORKING` → `TASK_STATE_COMPLETED` / `TASK_STATE_REJECTED`)

Pairing strict A2A 1.0 JSON-RPC with **one generic, Signet-agnostic content-bound JWS (`request-proof+jwt`) carried in an HTTP header** eliminates v2’s dual lifecycles and proprietary JWT sprawl while requiring **zero changes to KennelAMS** and **zero Signet-specific code in AGS**.

---

## 2. New Technical Definition & Positioning

### 2.1 One-Line Technical Definition

> **Signet is an owner-controlled Wallet Agent: a portable, hardware-ready `did:webvh` credential vault fused with a bounded API execution proxy that external agents negotiate with over A2A 1.0.**

### 2.2 15-Second Pitch

> **Signet is a portable credential deadbolt for AI agents. Instead of handing your API keys to an outside AI vendor—or plugging your accounts directly into their agent—you give them the address of your deterministic Signet Wallet Agent. Their agent sends signed requests over A2A; your wallet enforces exact limits, asks your phone to approve sensitive actions, executes the bounded call itself, and moves with you to any server or hardware device.**

### 2.3 Category Shift: Leaving the "Composio-Shaped" Trap

| Dimension | Builder-Owned Tool Hubs (Composio, Arcade) | Signet v3 (Owner-Controlled Wallet Agent) |
|---|---|---|
| **Who owns the box** | Agent builder / SaaS vendor | Account or data owner (Alice, Carol, enterprise) |
| **Outer protocol shape** | Agent mounts 200 SaaS tools via MCP | External agent negotiates with owner’s Wallet Agent via A2A 1.0 |
| **Multi-tenant scaling** | 1 builder cloud vault holds all customer OAuth tokens | 1 external agent routes dynamically to N independent customer wallets |
| **LLM inside the proxy?** | N/A (tool wrapper) | **Strictly NO.** Zero LLM in verification, policy, or execution |
| **Inner execution engine** | Cloud OAuth vault + API caller | Portable `did:webvh` vault + universal `CapabilityAdapter` engine (`WalletExecuted` semantic proxy + `TargetEnforced` capability/attestation minter) |
| **Target workload** | Broad catalog of low-stakes SaaS tools | High-stakes, irreversible actions across trust boundaries (money, sensitive files, infra mutations) |

**What does *not* change:** Stripe, GitHub, Gmail, and AWS S3 do not speak A2A or understand `did:webvh`. Signet’s **inner execution engine**—executing bounded SaaS calls inside the wallet when keys are coarse (`WalletExecuted`) and minting provider-enforced cryptographic artifacts when the target can verify limits directly (`TargetEnforced`)—remains essential and unchanged.

---

## 3. Proposed New North Star (for `AGENTS.md` v3)

Replace the current North Star in `AGENTS.md` with four explicit, testable engineering invariants:

1. **Deterministic Owner Authority (Zero LLM in the Trust Path).**
   Signet is a cryptographic lock, never a probabilistic agent. Keep one signed authorization contract (`request-proof+jwt` over exact request bytes) across all transports. Never release more authority than the limits shown to the owner: `WalletExecuted` adapters construct upstream HTTP requests from scratch using only validated typed fields, inject credentials only at dispatch, and return strictly allowlisted outputs; `TargetEnforced` adapters issue cryptographic artifacts only when the downstream provider or verifier mathematically enforces every limit shown to the owner. Changing any security-relevant argument must change the authorization decision. Never run an LLM inside verification, policy evaluation, or upstream request assembly.
2. **Pluggability Behind Strict Seams (Zero Host Coupling).**
   Preserve four clean internal traits/boundaries: `PolicyStore`, `CustodyBackend`, `CapabilityAdapter`, and `InboundTransport`. Keep A2A JSON-RPC types, provider SDK types, and agent-host identifiers strictly inside their adapters—never inside Layer 1 or Layer 2. External agent platforms and DID custodians (such as KennelAMS and AGS) must interoperate with Signet using **open, Signet-agnostic primitives** (`A2A 1.0`, `did:webvh`, and generic `content_sha256` request proofs). **A2A 1.0 is the primary transport (future transports such as MCP plug into `InboundTransport` without modifying the core); KennelAMS is one agent host; OpenVTC VTA is one custody backend.**
3. **Lightweight Single-Binary Operation.**
   An owner must always be able to run Signet as **one <10 MB Rust binary with SQLite and local custody** (cloud VM, Raspberry Pi, laptop, or hardware companion) with zero extra daemons, zero LLMs, and zero heavy protocol SDKs. Implement only a minimal, hardened deterministic A2A 1.0 JSON-RPC subset on Axum; defer MCP (`rmcp`) out of v3 entirely so the core stays pure and minimal.
4. **True `did:webvh` Portability.**
   `did:webvh` (anchored by its immutable `SCID` with `portable: true` and `nextKeyHashes` pre-rotation) is the sole persistent root of trust—never a host domain, never a static shared secret. The A2A Agent Card is a DID-signed manifest generated dynamically from the wallet’s current `did:webvh` and endpoint. Support and test **both** service-host migration (same DID) and full domain rename (`did:webvh` rename with dead-host recovery) with active grants, revoked grants, and source invalidation.

---

## 4. Target 3-Layer Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ LAYER 3 · INBOUND TRANSPORTS & INTERFACES (Thin, Pluggable Adapters)       │
├──────────────────────────────────────────┬─────────────────────────────────┤
│ Public Agent Surface (:8090)             │ Owner Control Surface (:8091)   │
│  • GET  /.well-known/did.json (+ jsonl)  │  • Loopback Bearer /api/v1/*    │
│  • GET  /.well-known/agent-card.json     │  • GET /api/v1/events (SSE)     │
│  • POST /a2a (Strict A2A 1.0 JSON-RPC)   │  • Browser Connect UI (/connect)│
│    (MCP deferred; future adapter seam)   │  • Headless (any web UI, CLI,   │
│                                          │    mobile app, or hardware UI)  │
└───────────────────────┬──────────────────┴────────────────┬────────────────┘
                        │ translates into                   │ owner confirm /
                        │ VerifiedRequest / Task            │ narrow / revoke
                        ▼                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ LAYER 2 · DETERMINISTIC WALLET CORE (Transport-Agnostic Rust, ZERO LLM)    │
│  • Proof Verifier: did:webvh history + generic `request-proof+jwt`         │
│  • Unified Task Engine: SUBMITTED → AUTH_REQUIRED → WORKING → COMPLETED    │
│    (with strict `(iss, request_id)` business idempotency)                  │
│  • Policy Engine: grant match, bounds, quotas, expiry, revocation, replay  │
│  • CapabilityRegistry + Hardened EgressClient (HTTPS-only, SSRF-safe)      │
│     ├── WalletExecuted (stripe.refund.create.v1, github.comment.v1, ...)   │
│     └── TargetEnforced (s3.presign.get.v1, future VPs / mandates, ...)     │
└───────────────────────┬───────────────────────────────────┬────────────────┘
                        ▼                                   ▼
┌───────────────────────────────────────┐ ┌──────────────────────────────────┐
│ LAYER 1A · PolicyStore (14 methods)   │ │ LAYER 1B · CustodyBackend        │
│  • SQLite default (5 tables)          │ │  • LocalVault (age + zeroize)    │
│  • settings, agents, grants, tasks,   │ │  • Pluggable: OpenVTC VTA, HSM,  │
│    nonces                             │ │    KMS, hardware enclave         │
└───────────────────────────────────────┘ └──────────────────────────────────┘
```

### Layer Boundary Rules
- **Layer 1 (`PolicyStore`, `CustodyBackend`):** Zero HTTP, zero A2A types, zero provider SDK types. Pure persistence and pure cryptography.
- **Layer 2 (`WalletService`, `CapabilityRegistry`, `EgressClient`):** Transport-agnostic orchestration. Speaks only Signet domain types (`VerifiedRequest`, `Task`, `Grant`, `OperationSpec`, `ExecutionResult`).
- **Layer 3 (`a2a.rs`, `owner.rs`):** Thin wire translators. No authorization logic lives in Layer 3. Future transports (such as a local MCP bridge) plug in here without touching Layer 1 or Layer 2.

---

## 5. Identity, Discovery, Portability, and Browser-Mediated Connect

### 5.1 Trust Hierarchy: `did:webvh` Anchors the Agent Card

- **`did:webvh` is the persistent root of trust.** Alice’s wallet serves its `did:webvh` document and append-only `did.jsonl` log at `/.well-known/did.json` and `/.well-known/did.jsonl`. Genesis sets `parameters.portable: true` and enables `nextKeyHashes` pre-rotation.
- **The A2A 1.0 Agent Card is a DID-signed manifest.** Served at `/.well-known/agent-card.json` and signed with an active verification method from Alice’s `did:webvh` (`kid: "did:webvh:...#authentication"`).

### 5.2 First-Class `did:webvh` Interoperability Profile (Aligned with `didwebvh-rs = "=0.7.0"`)

To interoperate seamlessly with AGS-managed agent identities and standalone signers alike:
- **Algorithms & Verification Relationships:** Support **`EdDSA` (`Ed25519`, `Multikey`)** as a first-class algorithm alongside **`ES256` (`P-256`)**, and authorize signing keys listed under **`authentication`** (as AGS publishes at `{DID}#authentication`) or `assertionMethod`.
- **Path-based `did:webvh` resolution:** Support both root-domain DIDs (`did:webvh:<SCID>:wallet.example`) and path-scoped DIDs (`did:webvh:<SCID>:bob.example:identity:<agent_id>` → `https://bob.example/identity/<agent_id>/did.jsonl`).
- **Pre-rotation (`nextKeyHashes`):** Required for Signet’s own portable wallet genesis; for *calling agents*, record pre-rotation status as advisory metadata in Alice’s Owner UI rather than hard-rejecting valid `did:webvh` agents whose `nextKeyHashes` is empty.

### 5.3 Strict A2A 1.0 Signed Agent Card Profile

Follows the **A2A 1.0 specification** (`supportedInterfaces`, `capabilities.extensions`, `securitySchemes`, `security`):

```json
{
  "name": "Alice Signet Wallet",
  "description": "Deterministic owner-controlled Signet credential wallet.",
  "version": "1.0.0",
  "supportedInterfaces": [
    {
      "url": "https://alice-wallet.example/a2a",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "capabilities": {
    "streaming": true,
    "pushNotifications": false,
    "stateTransitionHistory": true,
    "extensions": [
      {
        "uri": "urn:signet:protocol:v1",
        "required": true,
        "params": {
          "wallet_did": "did:webvh:QmAlice...:alice-wallet.example",
          "wallet_scid": "QmAlice...",
          "proof_header": "Authorization",
          "proof_scheme": "SignetProof",
          "proof_profiles": ["request-proof+jwt", "ags-request-proof+jwt"],
          "supported_algs": ["EdDSA", "ES256"]
        }
      }
    ]
  },
  "securitySchemes": {
    "signetProof": {
      "type": "http",
      "scheme": "SignetProof",
      "bearerFormat": "request-proof+jwt"
    }
  },
  "security": [{ "signetProof": [] }],
  "defaultInputModes": ["application/json"],
  "defaultOutputModes": ["application/json"],
  "skills": [
    {
      "id": "signet.grant.request.v1",
      "name": "Request Standing Grant",
      "description": "Request owner approval for a bounded delegated grant."
    },
    {
      "id": "stripe.refund.create.v1",
      "name": "Stripe Bounded Refund",
      "description": "Execute a bounded Stripe refund under an approved Signet grant."
    },
    {
      "id": "s3.presign.get.v1",
      "name": "S3 Single-Object Presigned Read",
      "description": "Mint a short-lived SigV4 presigned GET URL for one approved S3 object."
    }
  ],
  "signatures": [
    {
      "protected": "<base64url({\"alg\":\"EdDSA\",\"kid\":\"did:webvh:QmAlice...:alice-wallet.example#authentication\"})>",
      "signature": "<base64url(signature over canonical Agent Card payload)>"
    }
  ]
}
```

> **Owner-configurable visibility (`agent_card_visibility`):** Stored in `settings` and toggleable via CLI or `/api/v1/settings`:
> - **`minimal` (privacy default):** Public Agent Card advertises only `signet.grant.request.v1`; enabled provider operations are disclosed only to connected agents so unauthenticated scanners cannot enumerate Alice’s accounts.
> - **`full` (convenience / dev mode):** Public Agent Card advertises all enabled provider operations (`stripe.refund.create.v1`, `s3.presign.get.v1`, etc.) directly.

### 5.4 Browser-Mediated, Account-Bound "Connect Signet" (Eliminating Login-CSRF, Spam & AGS Chicken-and-Egg)

Unlike v2’s static `host_secret` enrollment—and unlike pushing unauthenticated Connect requests into Alice’s public `/a2a` endpoint—**Connect is initiated through Alice’s authenticated browser session** (OAuth/SIOPv2-style):

1. **Alice initiates Connect in Bob’s web app.** Logged in as `alice@acme.com` on `https://app.bob.example`, Alice clicks **Connect Signet** and supplies her wallet URL/DID (or opens a deep-link / QR code).
2. **Bob’s backend verifies Alice’s public Agent Card & creates a session-bound Connect Request.**
   - Bob’s backend resolves Alice’s `did:webvh`, validates `did.jsonl`, and verifies her Agent Card signature (`wallet_did`, `wallet_scid`, `supportedInterfaces[0].url`).
   - Bob’s backend generates a one-time, short-lived `connect_request` bound to `(alice_session_id, app_origin = "https://app.bob.example", account_label = "alice@acme.com", account_id_hash, bob_agent_did, challenge, callback_url, exp)`, signed by Bob’s app/agent key.
   - *(Notice: Bob does **not** need an AGS signature addressed to Alice’s unseen wallet before Alice links it!)*
3. **Browser hands off directly to Alice’s authenticated Signet Wallet UI (`/connect`).**
   - Bob’s app redirects Alice’s browser (or presents a QR/copy code with a 6-character visual verification code) to Alice’s own authenticated Owner UI.
   - **Zero public spam:** Unconnected callers hitting Alice’s public `/a2a` endpoint are rejected immediately and **never** enter Alice’s approval queue.
4. **Alice inspects verified app + exact account and confirms.**
   - Alice’s Signet UI resolves and pins Bob’s `did:webvh` history and displays:
     - **Verified App & Agent:** `https://app.bob.example` (`did:webvh:QmBob...:bob.example:identity:agent-1`)
     - **Account Being Linked:** **`alice@acme.com`** (preventing Mallory from tricking Alice into linking her wallet to `mallory@evil.com` in Bob’s shared app!)
   - Alice taps **Confirm**. Signet marks Bob’s `agent_did` as connected (binding it to `(app_origin, account_label)` metadata) and signs a short-lived `connect_proof` JWS covering `(challenge, app_origin, account_id_hash, bob_agent_did, alice_wallet_did, alice_wallet_scid, card_sha256, exp)`.
5. **Callback completes inside Alice’s initiating browser session.**
   - Alice’s browser returns `connect_proof` to `https://app.bob.example/connect/callback`.
   - Bob’s backend verifies: (a) the callback arrived on the **exact initiating browser session** (session cookie + CSRF state match), (b) `connect_proof` verifies against Alice’s resolved `did:webvh`, and (c) `challenge` is single-use and unexpired.
   - Bob’s backend persists `(alice_account_id → alice_wallet_did, alice_wallet_scid, a2a_url)`.

### 5.5 Two Distinct Portability Acceptance Cases

Signet v3 explicitly specifies and tests **both** host-migration scenarios:

#### Case 5A — Service Host Move (Same DID Hosting Domain)
- Alice’s wallet DID string stays unchanged (`did:webvh:<SCID>:alice-id.example`), while the Signet binary moves from Server A (`https://old-box.example/a2a`) to Server B (`https://new-pi.tailnet/a2a`).
- **Flow:** Export encrypted bundle → stop & wipe Server A → restore on Server B → append signed `did.jsonl` update pointing `service` to Server B and rotating the authentication key → serve newly signed Agent Card on Server B.
- **Recovery:** Bob resolves Alice’s unchanged `did:webvh`, validates the new `did.jsonl` entry, picks up the new `supportedInterfaces[0].url` and rotated key, and continues automatically.

#### Case 5B — Full Domain Move (`did:webvh` Portable Rename, Including Dead/Hostile Old Host)
- Alice’s wallet DID *itself* moves domains (`did:webvh:<SCID>:old-provider.example` → `did:webvh:<SCID>:new-home.example`)—for example, when exiting a third-party BYOW provider or recovering after `old-provider.example` disappears.
- **Requirements:**
  1. Wallet genesis sets `parameters.portable: true` and enables `nextKeyHashes` pre-rotation so an old host cannot forge updates after Alice leaves.
  2. On domain move, the DID string changes while **`<SCID>` remains immutable**, and the new `did.jsonl` chains cryptographically from genesis with `alsoKnownAs: ["did:webvh:<SCID>:old-provider.example"]` and a pre-rotated key.
- **How Bob finds the new location if `old-provider.example` is gone:**
  - If the old host is still reachable, it may return a signed migration notice / redirect.
  - If the old host is **completely dead or hostile**, Alice supplies her new `did:webvh:<SCID>:new-home.example` via *"Update Wallet Location"* in Bob’s app (completing a fresh session-bound confirmation). Bob resolves the new `did.jsonl` **from genesis**, verifies the identical **`<SCID>`** and unbroken proof chain from `old-provider.example` → `new-home.example`, and updates Alice’s record without rebuilding trust from scratch.
- **How existing grants inside Signet recognize the renamed wallet:**
  - Signet’s `settings` and `grants` bind to the immutable **`wallet_scid`** alongside the current active `wallet_did`. On rename, Signet updates `settings.wallet_did` to the new DID; all active and revoked grants remain enforced automatically, and any incoming request with `aud` still addressed to the old DID is rejected.
- **How the old instance is prevented from issuing authority:**
  1. Rotating keys via `nextKeyHashes` invalidates the old wallet’s signing keys as soon as Bob validates the updated `did.jsonl`.
  2. Controlled migrations tombstone/wipe the old instance before bringing the new instance online.
  3. **Honest upstream-secret rule:** If migrating away from an *untrusted or compromised* host, DID rotation alone cannot stop a rogue host that still holds an unrotated Stripe `sk_live_...` or AWS IAM key—the portability runbook and UI checklist explicitly require rotating upstream provider credentials on untrusted-host exit.

---

## 6. One Generic, Header-Carried Proof Contract (`request-proof+jwt`)

### 6.1 Why Header-Carried Content-Bound JWS Works Across *Every* A2A 1.0 Method

Signet v3 collapses all four v2 JWS types into **one Signet-agnostic, content-bound compact JWS** carried in the HTTP `Authorization` header:

```http
POST /a2a HTTP/1.1
Host: alice-wallet.example
Content-Type: application/a2a+json
Authorization: SignetProof <compact_jws>
```

Why this is optimal from first principles:
1. **100% conformant A2A 1.0 on ALL methods (`SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`).** Because `GetTask`, `CancelTask`, and `SubscribeToTask` have their own A2A 1.0 JSON-RPC parameter schemas (`{ "id": "<task_id>" }`) and cannot carry a `Message` `Part`, carrying the proof in `Authorization: SignetProof <jws>` and hashing the **exact raw HTTP JSON-RPC request body bytes** binds `method` + `params.id` (for `GetTask`/`CancelTask`/`SubscribeToTask`) and `method` + `DataPart` (for `SendMessage`) without ever mutating A2A 1.0 schemas.
2. **Zero Signet coupling in AGS:** The signed JWT claims contain **no Signet-specific fields** (`iss`, `aud`, `purpose`, `content_sha256`, `jti`, `iat`, `exp`). AGS can ship it as a general-purpose `request-integrity` proof useful for every outbound partner API.
3. **Zero reverse-proxy fragility (unlike RFC 9421):** Cloudflare Tunnel, Tailscale Funnel, nginx, and Kubernetes Ingress rewrite `Host`/`@target-uri` headers, not POST JSON body bytes or the `Authorization` token.
4. **Zero cross-language JCS canonicalization bugs:** `content_sha256` hashes the exact transmitted UTF-8 HTTP request body bytes (`SHA-256(raw_body)`).

### 6.2 Proof Schema

**Protected Header:**
```json
{
  "alg": "EdDSA",
  "typ": "request-proof+jwt",
  "kid": "did:webvh:QmBob...:bob.example:identity:agent-1#authentication"
}
```
*(Signet accepts `typ` in `{"request-proof+jwt", "ags-request-proof+jwt"}` and `alg` in `{"EdDSA", "ES256"}`.)*

**Payload Claims (ZERO Signet-specific fields):**
```json
{
  "iss": "did:webvh:QmBob...:bob.example:identity:agent-1",
  "aud": "did:webvh:QmAlice...:alice-wallet.example",
  "purpose": "request-integrity",
  "content_sha256": "<lowercase hex SHA-256 of exact raw HTTP JSON-RPC request body bytes>",
  "jti": "01J...",
  "iat": 1796342400,
  "exp": 1796342460
}
```

### 6.3 Strict A2A 1.0 JSON-RPC Request Examples

**`SendMessage` (A2A 1.0 `Part` uses `data` + `mediaType`):**
```json
{
  "jsonrpc": "2.0",
  "id": "rpc-1",
  "method": "SendMessage",
  "params": {
    "message": {
      "messageId": "msg-01J...",
      "role": "ROLE_USER",
      "parts": [
        {
          "mediaType": "application/json",
          "data": {
            "wallet_did": "did:webvh:QmAlice...:alice-wallet.example",
            "request_id": "req-01J9Z...",
            "action": "invoke",
            "op": "stripe.refund.create.v1",
            "grant_id": "grt_01J...",
            "args": {
              "charge_id": "ch_3Qx99",
              "amount_cents": 2500,
              "reason": "duplicate"
            },
            "jit_grant": {
              "reason": "Refund duplicate charge ch_3Qx99 for ticket #4812",
              "requested_limit": 1,
              "requested_ttl_secs": 3600
            }
          }
        }
      ]
    }
  }
}
```

**`GetTask` / `CancelTask` / `SubscribeToTask` (pure A2A 1.0 params, bound via `content_sha256`):**
```json
{
  "jsonrpc": "2.0",
  "id": "rpc-2",
  "method": "GetTask",
  "params": {
    "id": "tsk_01J..."
  }
}
```

### 6.4 Deterministic Verification Order
1. Read raw HTTP request body (capped at 64 KiB) and extract `Authorization: SignetProof <jws>`.
2. Parse JWS header: require `typ` in `{"request-proof+jwt", "ags-request-proof+jwt"}` and `alg` in `{"EdDSA", "ES256"}`.
3. Verify `aud == current_active_wallet_did`, `purpose == "request-integrity"`, and `iat`/`exp` within bounds (`exp - iat <= 120s`, clock skew `±30s`).
4. Compute `SHA-256(raw_http_body_bytes)` and verify constant-time equality with `content_sha256`.
5. Require `iss` to be a **connected** agent in `agents` (unconnected callers are rejected immediately with `403`, keeping public spam out of Alice’s queue).
6. Resolve/validate `iss` against pinned `did:webvh` history (refreshing history on unknown `kid` with strict chain validation; fail closed on revoked key, deactivation, or history fork) and verify JWS signature under `authentication` or `assertionMethod`.
7. Atomically insert `(iss, jti, exp)` into `nonces` (reject duplicate `jti` immediately as replay).
8. Parse the A2A 1.0 JSON-RPC method (`SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`):
   - For `SendMessage`: parse `DataPart` with `#[serde(deny_unknown_fields)]`, verify `data.wallet_did == aud == current_active_wallet_did`, and enforce `(iss, request_id)` business idempotency (§7.3).
   - For `GetTask` / `CancelTask` / `SubscribeToTask`: verify `task.iss == iss` (callers may only inspect/cancel their own tasks).

---

## 7. Minimal Deterministic A2A 1.0 Profile, Unified `Task` Engine & Business Idempotency

### 7.1 Minimal A2A 1.0 Surface (TCK-Aligned, Zero Bloat)

Signet v3 implements **only the narrow deterministic A2A 1.0 JSON-RPC subset** directly on `axum` + `serde_json` (~450 LOC), matching the exact methods and media types (`application/json`, `application/a2a+json`) used by KennelAMS, Agentgateway, and AGS:

| Endpoint / Method | Purpose | Auth |
|---|---|---|
| `GET /.well-known/did.json` & `did.jsonl` | Wallet `did:webvh` identity & verifiable history | Public |
| `GET /.well-known/agent-card.json` | DID-signed A2A 1.0 Agent Card | Public |
| `POST /a2a` — `SendMessage` | Submit `request_grant` or `invoke` request (`request_id` required) | `Authorization: SignetProof <jws>` over raw body |
| `POST /a2a` — `GetTask` | Inspect status/artifacts of caller’s task | `Authorization: SignetProof <jws>` over raw body |
| `POST /a2a` — `CancelTask` | Cancel caller’s pending `TASK_STATE_AUTH_REQUIRED` task | `Authorization: SignetProof <jws>` over raw body |
| `POST /a2a` — `SubscribeToTask` *(SSE)* | Stream task transition to terminal state without polling | `Authorization: SignetProof <jws>` over raw body |

**Explicitly excluded by default:**
- **No arbitrary `pushNotificationConfig` webhooks** (`capabilities.pushNotifications: false`) to avoid introducing an outbound LAN SSRF surface from self-hosted wallets.
- **No free-form text chat, no file uploads, no LLM artifacts.** Only typed `application/json` `Part` data payloads are accepted.

### 7.2 One Unified `Task` State Machine

Both v2’s `attempts` step-up flow and `access_requests` approval flow merge into **one A2A 1.0 `Task` lifecycle**:

```text
                                      ┌──► TASK_STATE_REJECTED  (policy violation / revoked / owner denied)
                                      │
  SendMessage ──► TASK_STATE_SUBMITTED┼──► TASK_STATE_WORKING ──► TASK_STATE_COMPLETED (standing grant matched)
                                      │          ▲                   └──► TASK_STATE_FAILED (upstream error)
                                      │          │
                                      └──► TASK_STATE_AUTH_REQUIRED (no grant yet or step-up required)
                                             ├── owner approves (optionally narrows limits) ──► WORKING
                                             ├── owner denies ──► REJECTED
                                             └── TTL expires / caller cancels ──► TASK_STATE_CANCELED
```

### 7.3 Business Idempotency (`request_id`) vs. Wire Nonce (`jti`) & Expired Target-Enforced Artifacts

A fresh wire signature (`jti`) does **not** make a network retry a new business action:

1. **Two distinct identifiers:**
   - `jti` (in `request-proof+jwt`): unique per HTTP transmission; prevents wire replay.
   - `request_id` (required in `SendMessage` `DataPart`, unique index on `(iss, request_id)` in `tasks`): stable across retries of the same logical business action.
2. **Exact `(iss, request_id)` retry & crash-window semantics (reserve-before-dispatch):**
   - **First sighting:** Atomically reserve quota (`used += 1`, plus optional cumulative `spent += amount`), persist `(iss, request_id, canonical_request_digest)` in `tasks`, and transition to `TASK_STATE_WORKING` **before** dispatching any network call. For `WalletExecuted` adapters that support idempotency (e.g., Stripe), derive the upstream `Idempotency-Key` deterministically from `SHA-256(wallet_scid || iss || request_id)`—guaranteeing zero TOCTOU quota races and zero double-refunds even if the response is lost and Bob retries with a fresh `jti`.
   - **Retry with IDENTICAL request content (`canonical_request_digest` matches):** Return the existing `Task` in its current state (`AUTH_REQUIRED`, `WORKING`, `COMPLETED`, `REJECTED`, etc.) without creating a new task, without re-executing, and without incrementing `grant.used` again.
   - **Retry with DIFFERENT content under the same `request_id`:** Fail closed immediately with a conflict error (`409` / JSON-RPC `-32009` conflict).
3. **Expired `TargetEnforced` artifacts (e.g., 60-second presigned S3 links):**
   - **Before `artifact_expires_at`:** `GetTask` or identical `request_id` retry returns the completed `Task` containing the active artifact and remaining expiry timestamp.
   - **After `artifact_expires_at`:** Signet returns the completed `Task` with `artifact.expired: true` and **omits the stale artifact/URL**. Signet **never** silently re-mints a fresh artifact on `GetTask` or retry (which would bypass `grant.limit` and revocation). To obtain a new link, Bob must submit a **new logical `request_id`**, which runs full grant, quota, and revocation evaluation.

### 7.4 End-to-End Wire Flows

- **Flow A (Single-Round-Trip JIT Grant + First Execution):** Bob sends `SendMessage` (`action: "invoke"`, `op: "s3.presign.get.v1"`, `request_id: "req-1"`, `jit_grant: { requested_limit: 2, requested_ttl_secs: 3600 }`). Signet returns `TASK_STATE_AUTH_REQUIRED` (`tsk_01`). Alice narrows `limit: 2 → 1` and taps **Approve** → Signet atomically creates the grant, runs `S3Adapter`, increments `used = 1`, and completes `tsk_01` with `{ grant, result: { presigned_url, expires_at } }`.
- **Flow B (Recurring Headless Monday Run):** Next Monday, Bob sends `SendMessage` (`request_id: "req-2"`, `grant_id: "grt_weekly"`). Signet validates proof + grant bounds, executes `S3Adapter`, and returns `TASK_STATE_COMPLETED` in **< 50 ms** with zero human interruption.
- **Flow C (Standing Grant Step-Up, e.g., Stripe Refund):** Bob sends `SendMessage` (`request_id: "req-3"`, `stripe.refund.create.v1`, `amount_cents: 4500`). Signet returns `TASK_STATE_AUTH_REQUIRED`; Alice taps **Approve**; `StripeAdapter` builds `POST https://api.stripe.com/v1/refunds` from scratch with `Idempotency-Key: sha256(wallet_scid || iss || "req-3")`, injects `sk_live_...` at dispatch, wipes the secret from memory, and completes `tsk_03`.
- **Flow D (Tampered, Out-of-Bounds, or Revoked):** Prompt-injected request for `payroll-2026.txt` or `amount_cents: 9000` returns `TASK_STATE_REJECTED` synchronously—zero owner alert, zero upstream call.

---

## 8. Universal `CapabilityAdapter` Model & LLM-to-Adapter Bridge (No AI Inside Signet)

### 8.1 Replacing Opaque "Mode A / Mode B" With One Extensible `CapabilityAdapter` Seam

Instead of hardcoding opaque letters (`ModeA` / `ModeB`) into `signet-core`, every delegated operation implements one universal **`CapabilityAdapter`** trait declaring concrete, self-describing enforcement metadata:

```rust
pub enum EnforcementBoundary {
    /// Signet executes the bounded upstream call itself; secrets never leave the wallet.
    WalletExecuted,
    /// Signet issues a short-lived cryptographic artifact (signed URL, scoped token,
    /// verifiable presentation, or payment mandate) enforced by the target/verifier.
    TargetEnforced { max_ttl_secs: u64 },
}

pub struct AdapterMeta {
    pub boundary: EnforcementBoundary,
    pub supports_idempotency_key: bool,
    pub budget_field: Option<&'static str>, // e.g. Some("amount_cents") for cumulative spend caps
}
```

`TaskEngine` never branches on mode letters; it enforces five uniform invariants across **all** current and future capabilities (Stripe, GitHub, S3, future SD-JWT Verifiable Presentations, payment mandates, targeted re-encryption, or attenuated sub-delegation):
1. **Strict input & output allowlisting:** Every adapter validates input against a strict JSON Schema (`additionalProperties: false`, `#[serde(deny_unknown_fields)]`) and projects **only allowlisted output fields** (e.g., `stripe.refund.create.v1` returns only `{ refund_id, status, amount_cents, currency, created }`, stripping customer PII and upstream headers).
2. **Atomic cumulative budgets:** When `budget_field` is declared, `grants` tracks cumulative `spent <= max_total` atomically alongside `used_calls <= limit`.
3. **Reserve-before-dispatch crash safety:** Quota and budget are reserved inside SQLite before network dispatch, paired with deterministic `Idempotency-Key` derivation when `supports_idempotency_key == true`.
4. **Honest `TargetEnforced` TTL semantics:** For `TargetEnforced { max_ttl_secs }` (such as 60s S3 SigV4 links), Alice’s UI explicitly states *"active until expiry (cannot be revoked mid-TTL)"*, and `TaskEngine` redacts expired artifacts after `artifact_expires_at`.
5. **Two-tier scaling without monolith bloat:** Flagship adapters and cryptographic signers (`Stripe`, `GitHub`, `S3`) ship in reviewed Rust; future REST APIs can plug into a single **declarative JSON contract engine** (~300 LOC, reusing `EgressClient` allowlists + input/output schemas) without recompiling Rust for every SaaS provider.

### 8.2 How Bob’s Fuzzy LLM Bridges to Deterministic Adapters

1. **Versioned Operation Contracts (`OperationSpec`).**
   Every `CapabilityAdapter` declares a static, versioned operation ID and strict JSON Schema:
   - `stripe.refund.create.v1` (`WalletExecuted`, `budget_field: Some("amount_cents")`) → `{ charge_id: "^ch_[A-Za-z0-9]+$", amount_cents: integer >= 1, reason?: enum }`
   - `github.issue.comment.v1` (`WalletExecuted`) → `{ repo: "owner/name", issue_number: integer >= 1, body: string <= 4000 }`
   - `s3.presign.get.v1` (`TargetEnforced { max_ttl_secs: 300 }`) → `{ bucket: string, key: string }`
2. **LLM Tool Calling happens solely on Bob’s side.**
   Bob’s agent receives the trusted local JSON Schema for `stripe.refund.create.v1` as a standard function/tool schema, reads messy customer input, and emits structured JSON (`{ charge_id: "ch_3Qx99", amount_cents: 2500, reason: "duplicate" }`).
3. **Deterministic execution inside Signet.**
   Signet deserializes `args`, verifies Alice’s grant limits, and either constructs the upstream HTTP request **from scratch** against a hardcoded allowlisted host (`WalletExecuted`) or runs pure local cryptography to mint the bounded artifact (`TargetEnforced`). Bob never supplies raw URLs, paths, or HTTP headers.

> **Defense against Agent Card Prompt Injection:** Bob’s agent bundles standard versioned operation schemas (`stripe.refund.create.v1`) locally rather than feeding untrusted free-text `description` fields from external Agent Cards into Bob’s LLM prompt.

---

## 9. Zero-Change KennelAMS Integration, Minimal Generic AGS Addition & Multi-Owner Isolation

### 9.1 Clean Responsibility Split

| Repository / Component | Changes Required | Owns | Knows about Signet? |
|---|---|---|---|
| **KennelAMS + Cognition + Agentgateway** (`coginition-multi-tenant-platform`) | **Zero changes (0 LOC)** | Bob’s Agent lifecycle, LLM sandbox, inbound A2A 1.0 serving | **No (0%)** |
| **AGS** (`AgentGovernanceSystem`) | **Small generic addition (~40–60 LOC)** | Bob’s `did:webvh` (`/identity/{agent_id}/did.jsonl`), Ed25519 custody, generic `request-integrity` JWS (`content_sha256`), policy-scoped recipient authorization, `identity_proof_audit` | **No (0%)** |
| **Bob’s SaaS App Backend** (`signet-client` SDK) | App integration | Customer account ↔ wallet binding, browser-mediated Connect, deterministic job-to-wallet resolution, calling AGS for proof, sending A2A 1.0 to Alice’s Signet | Thin client SDK only |
| **Signet** (`signet-core`) | v3 refactor (`v3-a2a` branch) | Alice’s portable `did:webvh` wallet, DID-signed A2A 1.0 Agent Card, verification of `request-proof+jwt`, grants & `AUTH_REQUIRED` consent, `CapabilityAdapter` execution (`WalletExecuted` / `TargetEnforced`) | **Yes (100%)** |

### 9.2 Today’s Outbound Architecture: App-Orchestrated Outbound (0 Changes to KennelAMS)

KennelAMS’s Agentgateway forwarding contract (`docs/architecture/15-mcp-registry-runtime-and-dynamic-flows.md:68`) intentionally strips trusted runtime context before forwarding to backends. Rather than altering KennelAMS or Agentgateway, Bob’s SaaS application uses **App-Orchestrated Outbound**:

```text
1. Bob's App Backend starts Alice's Monday job in Cognition via KennelAMS's existing A2A 1.0 endpoint
   (isolated A2A context per customer job — Bob's app knows definitively this task belongs to Alice).

2. Bob's Cognition Agent reasons and pauses (A2A INPUT_REQUIRED / structured DataPart):
   "I need s3.presign.get.v1 for weekly-close.csv."
   (Cognition never sees Alice's or Carol's wallet URLs, DIDs, or grants.)

3. Bob's App Backend handles the external wallet call deterministically:
   ├── Looks up ONLY Alice's bound (alice_wallet_did, a2a_url, grant_id) from Bob's DB.
   ├── Constructs the exact A2A 1.0 JSON-RPC request body (with stable `request_id`).
   ├── Calls AGS POST /v1/operator/agents/{id}/identity-proofs
   │   (generic `request-integrity` JWS over SHA-256(raw_body) for `aud = alice_wallet_did`).
   └── Sends A2A 1.0 SendMessage (Authorization: SignetProof <jws>) ──► Alice's Signet (:8090/a2a).

4. Bob's App Backend receives the bounded result (or handles AUTH_REQUIRED) and sends the
   retrieved data back into Alice's paused Cognition A2A task to finish the summary.
```

*(Future exploration for direct mid-run Cognition-to-A2A calls through Agentgateway—without bouncing back to Bob’s app—is captured separately in [`docs/experimental/kennelams-direct-outbound-a2a.md`](experimental/kennelams-direct-outbound-a2a.md).)*

### 9.3 Minimal Generic Extension in AGS (Zero Signet Concepts)

Because AGS has no production usage yet, we implement two clean, general-purpose additions directly in `crates/ags-management`:
1. **Generic `request-integrity` proof profile (`did_history.rs`):** Accepts `content_sha256` (strict 64-char lowercase hex) and emits `typ: "ags-request-proof+jwt"`, `alg: "EdDSA"`, `kid: "{did}#authentication"`, claims `{ iss, aud, purpose: "request-integrity", content_sha256, jti, iat, exp }`. Never exposes arbitrary raw signing; reuses existing Ed25519 custody and `identity_proof_audit`.
2. **Policy-scoped dynamic recipient authorization (`identity_settings.rs`):** In addition to exact per-recipient rows in `identity_proof_grants`, allow an Organization Identity Administrator to authorize an agent’s designated workload once for a recipient class (e.g., `RecipientPolicy::AnyDidWebvh` or dynamic registration by Bob’s Connect provisioning service), eliminating the per-customer operator bottleneck for previously unseen wallets while still recording the exact `recipient` and `content_sha256` on every audit row.

### 9.4 Multi-Owner Isolation (The Alice vs. Carol Confused-Deputy Problem)

If Bob’s shared agent holds valid grants from **both Alice and Carol**, Carol’s wallet sees a cryptographically valid signature from Bob’s agent either way:
- **AGS’s recipient policy** prevents Bob’s workload from signing for unauthorized external classes, but does **not** by itself distinguish Alice’s job from Carol’s job.
- **Bob’s App Backend enforces the two mandatory boundaries:**
  1. **Job-to-Wallet Binding Outside the LLM:** Bob’s backend tracks `cognition_task_id → customer_id → (wallet_did, a2a_url, grant_id)` and refuses to request an AGS proof or send A2A to any `aud != job.wallet_did`.
  2. **Per-Customer Cognition Context & Output Isolation:** Separate A2A context IDs, memory, files, and result delivery per customer account.
- **Optional Signet Defense-in-Depth (`pinned_kid`):** For non-AGS hosts supporting multiple verification keys per agent DID, Signet’s `grants` table supports an optional `pinned_kid` column (`NULL` by default for AGS’s single `#authentication` key).

---

## 10. MCP Strategy: Deferred Out of v3 Core

All MCP server features (`src/mcp.rs` and the `rmcp` dependency in `Cargo.toml`) are **explicitly deferred out of v3**.

- **Why:** v3 optimizes for a single, clean, minimal **A2A 1.0** wallet binary with zero dual-protocol maintenance overhead and a smaller release footprint.
- **Future path preserved:** Because Layer 2 (`WalletService`) is transport-agnostic, local MCP support for personal tools (Claude Desktop, Cursor, OpenCode) can be added later as an optional Layer-3 adapter or a standalone `signet-mcp-bridge` stdio CLI translating local MCP calls into signed A2A 1.0 requests—with zero changes to `signet-core`.

---

## 11. Concrete Codebase & Schema Refactor Blueprint (v2 → v3)

### 11.1 File-by-File Refactor Map

| File | Current LOC | v3 Action | Target LOC (est.) |
|---|---:|---|---:|
| `src/custody.rs` | 302 | **Keep unchanged** (add generic `sign_jws` helper for Agent Card + `connect_proof`) | ~320 |
| `src/vault.rs` | 207 | **Keep unchanged** | ~210 |
| `src/providers/*` (`mod`, `stripe`, `github`, `s3`) | 979 | **Refine trait** (`ProviderAdapter` → universal `CapabilityAdapter` with `EnforcementBoundary`, `AdapterMeta`, output allowlist projection, `input_schema()`, deterministic `idempotency_key`) | ~1,050 |
| `src/transfer.rs` | 228 | **Enhance** (drop `hosts`; support both Service Move and `did:webvh` Portable Domain Rename preserving `wallet_scid`) | ~230 |
| `src/identity.rs` | 498 | **Simplify** (4 JWS parsers → 1 header `request-proof+jwt` with `EdDSA`/`#authentication` + `ES256`, path-based `did:webvh`, A2A 1.0 Agent Card signer/verifier, `did:webvh` rename continuity verification) | ~340 |
| `src/policy.rs` | 2,046 | **Major cutdown** (30 trait methods → 14; merge `attempts` + `access_requests` into `tasks` with unique `(iss, request_id)`; bind state to `wallet_scid`; add optional cumulative `budget` tracking on `grants`; drop `hosts`) | ~870 |
| `src/runtime.rs` | 823 | **Major cutdown** (unified `TaskEngine` with reserve-before-dispatch idempotency, `TargetEnforced` artifact expiry redaction, browser Connect confirmation) | ~500 |
| `src/a2a.rs` *(new, replaces `src/mcp.rs`)* | — | **New** (DID-signed A2A 1.0 Agent Card with `minimal`/`full` visibility, strict A2A 1.0 JSON-RPC router for `SendMessage`/`GetTask`/`CancelTask`/`SubscribeToTask`, `Authorization: SignetProof` verification over raw body, rate/concurrency limits) | ~460 |
| `src/mcp.rs` *(+ `rmcp` crate)* | 559 | **Remove (deferred)** — pure A2A 1.0 binary with zero `rmcp` dependency | 0 |
| `src/owner.rs` | 338 | **Simplify** (unified `/api/v1/tasks`, `/api/v1/grants`, `/api/v1/agents`, `/api/v1/settings`, `/api/v1/connect/confirm`, `/api/v1/events` SSE) | ~290 |
| `src/main.rs` | 359 | **Update CLI & startup wiring** | ~280 |
| `migrations/001_wallet.sql` | 78 | **Replace with clean 5-table v3 schema** | ~70 |
| **Total** | **6,427** | **~30% smaller, strict A2A 1.0 spine, zero `rmcp`, zero dual state machines** | **~4,590** |

### 11.2 SQLite Schema Cutdown (8 Tables → 5 Tables)

| v2 Table | v3 Disposition |
|---|---|
| `settings` | **Keep** (`wallet_scid`, active `wallet_did`, `public_base_url`, `agent_card_visibility`, transfer state) |
| `agents` | **Keep** (pinned `did:webvh` log, domain, pre-rotation advisory flag, connected app origin & account label, denial cooldown) |
| `grants` | **Keep** (bound to `wallet_scid`, optional cumulative `budget_spent`/`budget_max`, optional `pinned_kid` `NULL` by default) |
| `challenges` | **Drop** (replaced by browser Connect confirmation + `nonces`) |
| `hosts` | **Drop** (replaced by browser-mediated `did:webvh` Connect) |
| `attempts` + `attempt_evidence` + `access_requests` | **Merge into `tasks`** (unified A2A 1.0 task table with `UNIQUE(iss, request_id)`, `canonical_request_digest`, `state`, `action`, `op`, `payload_json`, `jit_grant_json`, `grant_id`, `artifact_json`, `artifact_expires_at`, `error`, `expires_at`, `created_at`, `updated_at`) |
| *(implicit in `attempts`)* | **Explicit `nonces`** (`(iss, jti)` primary key + `expires_at` for fast atomic wire-replay checks + periodic sweep) |

### 11.3 `PolicyStore` Trait Cutdown (30 Methods → 14 Methods)

```rust
#[async_trait]
pub trait PolicyStore: Send + Sync {
    // Identity & Connections
    async fn upsert_agent(&self, did: &str, raw_history: &str, connection: Option<AgentConnection>) -> Result<AgentProjection>;
    async fn get_agent(&self, did: &str) -> Result<Option<AgentProjection>>;
    async fn list_agents(&self) -> Result<Vec<AgentSummary>>;
    async fn disconnect_agent(&self, did: &str) -> Result<()>;

    // Wire Replay Protection
    async fn record_nonce(&self, iss: &str, jti: &str, expires_at: i64) -> Result<bool>;

    // Grants (scoped to immutable wallet_scid)
    async fn create_grant(&self, grant: &NewGrant) -> Result<GrantSummary>;
    async fn list_grants(&self) -> Result<Vec<GrantSummary>>;
    async fn revoke_grant(&self, grant_id: &str) -> Result<()>;
    async fn revoke_grants_for_credential(&self, credential_handle: &str) -> Result<u64>;

    // Unified Task Engine (RequestGrant, JIT Invoke, Step-Up, Immediate Invoke + (iss, request_id) idempotency)
    async fn create_or_get_task(&self, task: &NewTask) -> Result<IdempotentTaskResult>;
    async fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>>;
    async fn list_tasks(&self, filter: TaskFilter) -> Result<Vec<TaskRecord>>;
    async fn transition_task(&self, transition: TaskTransition) -> Result<TaskRecord>;
    async fn sweep_expired(&self, now: i64) -> Result<u64>;
}
```

---

## 12. Security & Threat Model Checklist

| Threat | v3 Mitigation |
|---|---|
| **Prompt injection in Bob’s LLM** | Zero LLM in Signet. Strict JSON Schema + `#[serde(deny_unknown_fields)]` + `WalletExecuted` request reconstruction from scratch + strict output allowlist projection + deterministic grant & cumulative budget bounds. |
| **Agent Card description poisoning** | Bob’s agent bundles standard versioned operation schemas (`stripe.refund.create.v1`) locally; never injects untrusted external Agent Card prose into LLM prompts. |
| **Account-linking CSRF / Connect spam** | Browser-mediated Connect through Alice’s authenticated Wallet UI displays verified `app_origin`, `bob_agent_did`, and exact `account_label` (`alice@acme.com`); callback verifies initiating browser session; unconnected callers on public `/a2a` are rejected before creating any notification. |
| **Double refund / retry duplication** | Reserve-before-dispatch quota/budget + stable `(iss, request_id)` business idempotency separate from wire `jti`; Stripe `Idempotency-Key` derived from `SHA-256(wallet_scid || iss || request_id)`; mutated retry under same `request_id` fails closed (`409`). |
| **Stale `TargetEnforced` artifact abuse** | After `artifact_expires_at`, Signet marks `artifact.expired: true` and omits the stale URL/artifact; never silently re-mints on `GetTask` or retry; UI honestly declares non-revocable TTL window. |
| **Alice vs. Carol cross-access** | Bob’s App Backend owns `cognition_task_id → customer_id → wallet_did` outside the LLM and enforces `aud == job.wallet_did` before calling AGS; Signet verifies `aud == payload.wallet_did == current_active_wallet_did`. |
| **Rogue / dead old host on migration** | `did:webvh` genesis uses `portable: true` + `nextKeyHashes` pre-rotation; domain rename rotates keys and preserves immutable `wallet_scid`; old DID `aud` rejected after rename; runbook requires upstream SaaS/IAM secret rotation on untrusted-host exit. |
| **Reverse-proxy / tunnel rewriting** | Header-carried JWS hashes exact raw JSON-RPC POST body bytes + `aud = wallet_did`; unaffected by Cloudflare Tunnel, Tailscale, nginx, or Ingress rewrites. |
| **SSRF & DoS / approval fatigue** | `WalletExecuted` adapters use hardened `EgressClient` (HTTPS-only, private-IP/DNS-rebinding block, host allowlist). A2A `pushNotifications` webhooks disabled. Per-IP rate limits, `ConcurrencyLimitLayer`, max 5 pending `AUTH_REQUIRED` tasks per connected `iss`, 64 KiB body cap. |

---

## 13. Phased Implementation Plan & Delivery Gates

### Phase 0 — Governance & Contract Freeze (`v3-a2a` branch)
- Create the `v3-a2a` branch from `main`.
- Record this proposal as **ADR-0007** (marking ADR-0006 superseded).
- Update `AGENTS.md` (new North Star), `README.md` (new technical definition), `delegated-use.md`, and `docs/contracts/a2a-v1.md`.

### Phase 1 — Core, Idempotency, Portability & Storage Simplification
- Replace `migrations/001_wallet.sql` with the 5-table v3 schema (`wallet_scid`, `UNIQUE(iss, request_id)`).
- Refactor `src/identity.rs` to header `request-proof+jwt` (`EdDSA`/`#authentication` + `ES256`, path-based `did:webvh`, A2A 1.0 Agent Card signer/verifier, `did:webvh` rename continuity verification).
- Cut `src/policy.rs` to the 14-method `PolicyStore` (with cumulative `budget` tracking) and `src/runtime.rs` to the unified `TaskEngine` with reserve-before-dispatch idempotency and `TargetEnforced` artifact expiry handling.
- **Gate 1:** Unit & integration tests pass for `EdDSA` and `ES256` verification, raw-body `content_sha256` tamper rejection, wire replay rejection (`jti`), business idempotency (`request_id` identical recovery + mutated conflict + zero Stripe double-refund), cumulative budget enforcement, output projection PII stripping, `TargetEnforced` expired-link handling, **both** portability cases (Case 5A Service Move + Case 5B `did:webvh` Portable Domain Rename with active + revoked grants and dead-host recovery), and `WalletExecuted` (Stripe/GitHub) + `TargetEnforced` (S3) enforcement.

### Phase 2 — Strict A2A 1.0 Adapter & Owner Control Surface
- Implement `src/a2a.rs` (`/.well-known/did.json`, `/.well-known/agent-card.json` with `minimal`/`full` visibility, `POST /a2a` with strict A2A 1.0 `SendMessage`, `GetTask`, `CancelTask`, `SubscribeToTask`).
- Simplify `src/owner.rs` to `/api/v1/tasks`, `/api/v1/grants`, `/api/v1/agents`, `/api/v1/settings`, `/api/v1/connect/confirm`, and `/api/v1/events` SSE.
- Remove `src/mcp.rs` and `rmcp` from `Cargo.toml`.
- **Gate 2:** Single release binary (`cargo build --release`) remains **< 10 MB**, `cargo clippy --locked --all-targets -- -D warnings` is clean, **independent A2A 1.0 client** (e.g., official `a2a` CLI) verifies signed Agent Card, `SendMessage`, `GetTask`, and `CancelTask`, and **two simultaneous Connect attempts** prove account-binding CSRF resistance and zero unsolicited `/a2a` spam.

### Phase 3 — End-to-End Multi-Owner & Zero-Change KennelAMS + AGS Proof
- Add the generic `purpose: "request-integrity"` (`content_sha256`) profile and policy-scoped recipient option to AGS (`crates/ags-management`)—with zero Signet dependencies in AGS.
- Update the split-screen Bob ↔ Alice GUI demo (`scripts/demo-gui.py`) to run browser-mediated Connect + strict A2A 1.0 (`TASK_STATE_AUTH_REQUIRED` → narrow & approve → `TASK_STATE_COMPLETED` + retry idempotency + prompt-injection/tamper rejection).
- Implement the **Previously Unseen Wallet + Hard Alice & Carol Concurrency Test** using **App-Orchestrated Outbound** (0 KennelAMS changes): start from a previously unseen Alice wallet, prove Connect + AGS signing authorization, run concurrent Alice and Carol jobs against Bob’s single AGS-managed agent DID, verify cross-wallet attempts are blocked before calling AGS, and confirm each customer receives only their own data.
- **Gate 3:** Live demo + automated conformance suite passes end-to-end with zero KennelAMS changes and zero Signet code in AGS.

---

## 14. Locked Implementation Decisions

1. **Dedicated branch (`v3-a2a`):** Preserves existing v2 history untouched on `main`.
2. **Defer all MCP features:** Remove `src/mcp.rs` and `rmcp` from v3 completely; keep Layer 2 transport-agnostic so a future MCP adapter or external `signet-mcp-bridge` can plug in without modifying `signet-core`.
3. **Configurable Agent Card visibility:** Owner-selectable `agent_card_visibility: "minimal" | "full"` in `settings` (default `"minimal"` for privacy, switchable to `"full"` via CLI / `/api/v1/settings`).
4. **Clean AGS integration (no legacy shim):** Implement generic `purpose: "request-integrity"` (`content_sha256`) + policy-scoped recipient authorization directly in AGS; zero KennelAMS changes required (direct mid-run outbound A2A in KennelAMS deferred to [`docs/experimental/kennelams-direct-outbound-a2a.md`](experimental/kennelams-direct-outbound-a2a.md)).
5. **Universal `CapabilityAdapter` model (retiring "Mode A / Mode B"):** Replace opaque mode letters with one extensible `CapabilityAdapter` trait declaring `EnforcementBoundary::WalletExecuted` vs. `EnforcementBoundary::TargetEnforced { max_ttl_secs }`, `supports_idempotency_key`, and optional `budget_field`—supporting Stripe, GitHub, S3, and future capabilities (verifiable presentations, payment mandates, declarative JSON REST contracts) with zero core changes.
