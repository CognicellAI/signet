# Signet × Affinidi Agent Gateway Interoperability Report

> **Date:** 7 December 2026  
> **Topic:** Public Interoperability Testing with Affinidi Agent Gateway `v1.0.11`  
> **Tested Versions:** Affinidi Agent Gateway `v1.0.11` (`ghcr.io/affinidi-ai/agent-gateway@sha256:281e686948ac5ca77de9c261f2be31fb69a9cd36125d6ea90b94550a8b26be7c`, tag `v1.0.11`, commit `bccd37db21c7c062bedf9bcfd7f69baff4ae1cbe`) · Signet `425d9a2` for the bearer tests and `f93a7fc` plus the RFC 9421 canonicalization fix for the retest (A2A `v1.0.0` JSON-RPC) · Google ADK `2.16.0` · `a2a-sdk 1.4.0`

---

## 1. Executive Summary

We tested connecting an external AI agent (Google ADK `2.16.0`) through **Affinidi Agent Gateway `v1.0.11`** to a **Signet** wallet speaking **A2A `v1.0.0` JSON-RPC** with `did:webvh` identities and DID-signed A2A Agent Cards. We ran the published Affinidi Docker image and cross-checked our observations against [`affinidi-ai/agent-gateway`](https://github.com/affinidi-ai/agent-gateway) source documentation (`docs/PROTOCOLS.md`, `ARCHITECTURE.md`, `docs/CREDENTIAL_DELEGATION.md`, `Cargo.toml`).

Our target architecture is **Gateway-Signed Outbound Egress on a Transit Point**: the agent runtime holds **zero** `did:webvh` private keys, Affinidi enforces outbound policy and signs the **final serialized HTTP request bytes** with the agent’s managed `did:webvh` key, and Signet verifies the caller proof and enforces the wallet owner’s grant.

**What already works in `v1.0.11`:**
- Affinidi matched A2A `v1.0.0` routes cleanly and preserved `GetExtendedAgentCard` JSON-RPC request bodies **byte-for-byte intact**.
- Signet accepted both the caller-signed RFC 9421 proof through a Transit Point and the bearer proof through an Access Point with token forwarding enabled. Both returned **HTTP 200**.
- Per Affinidi’s `v1.0.2` release notes and `ARCHITECTURE.md`, Transit Points already pass A2A `text/event-stream` (`SubscribeToTask`) responses through whole (bounded by `networking.timeout.idle_secs` and overall request timeout).

**Two standards gaps confirmed in `v1.0.11` (both verified in source and live tests):**
1. **No post-serialization HTTP body-signing on Transit Points:** Affinidi has no **IETF RFC 9421 (`Signature` / `Signature-Input`) + RFC 9530 (`Content-Digest`)** or egress body-hash JWS signer on Transit Points (automatic outbound identity binding emits a W3C Verifiable Presentation in A2A `metadata`, the standalone `/agents-api/v1/sign-jwt` endpoint is decoupled from forwarding and hard-codes `"typ": "JWT"`, and Transit Points drop caller credential headers on every leg).
2. **Unconditional URL rewriting breaks signed A2A `v1.0.0` Agent Cards on Transit Points too:** Per `docs/PROTOCOLS.md` (*"Generated agent cards"*), Affinidi rewrites `supportedInterfaces[].url` on `GetExtendedAgentCard` responses across **inbound, fabric, and outbound (Transit Point)** paths (failing closed with `502` if it cannot rewrite). That rewrite invalidates A2A `v1.0.0` JWS `signatures[]` for *any* signed A2A peer.

Section 6 frames two concrete, standards-based roadmap questions for your team (requiring **zero Signet-specific code**).

---

## 2. Brief Overview of Signet

**Signet** is an open-source, owner-controlled **A2A `v1.0.0` Wallet Agent**: a portable `did:webvh` credential vault fused with a deterministic, bounded API execution proxy (zero LLM in the trust path).

- **Problem it solves (Asymmetric Cross-Org Delegation):** An external AI agent operated by one party needs to perform a bounded action on an account or datastore owned by another party who does **not** trust the software, LLM, or cloud running that agent—and refuses to surrender raw API keys or OAuth refresh tokens.
- **How Signet works on the wire:**
  - The owner runs a Signet wallet (`did:webvh` with `portable: true` and `nextKeyHashes` pre-rotation) holding sealed provider credentials (`age` local vault) and declarative connector packs (REST or outbound MCP) or local cryptographic capability minters (e.g., 60s S3 SigV4 presigned URLs).
  - External agents communicate solely over **A2A `v1.0.0` JSON-RPC** (`POST /a2a`: `GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, and `SubscribeToTask`).
  - Every `/a2a` request must carry a short-lived, single-use, **content-bound proof** signed by the paired agent’s `did:webvh` key over the exact raw HTTP POST body bytes—preventing replay (`nonce`/`jti`) and argument tampering (`content_sha256` / `Content-Digest`).
  - Public `/.well-known/agent-card.json` stays `minimal` by default; paired agents discover caller-specific operations via **DID-signed `GetExtendedAgentCard`** (`urn:signet:operation-discovery:v1`, signed per A2A `v1.0.0` `signatures[]` over RFC 8785 JCS and bound to `wallet_did`, `agent_did`, `request_sha256`, and `<= 60s` TTL).
  - Signet enforces exact target/budget/quota limits, evaluates local OPA Rego (`RegorusPdp`) or remote OpenID AuthZEN policies, and pauses at **`TASK_STATE_AUTH_REQUIRED`** whenever owner approval is needed.

---

## 3. Target Architecture: Gateway-Signed Outbound Egress

In an enterprise/multi-tenant deployment, the agent runtime should hold zero private signing keys. Affinidi Agent Gateway serves as the **cryptographic egress chokepoint** on a **Transit Point**:

```text
  Agent Runtime (Google ADK + signet-client · holds ZERO did:webvh private keys)
       │  Workload-authenticated A2A 1.0 JSON-RPC
       ▼
  Affinidi Agent Gateway (Transit Point: Policy · Audit · Managed did:webvh Key)
       │  1. Evaluates outbound Rego policy & destination binding
       │  2. Computes SHA-256 over the exact final serialized HTTP POST body
       │  3. Attaches a standards-based request-integrity signature (RFC 9421 + RFC 9530
       │     Content-Digest, or explicit-typ JWS) signed by the agent's did:webvh key
       │  4. Preserves DID-signed GetExtendedAgentCard responses for client verification
       ▼
  Owner's Signet Wallet (:8090 /a2a)
       │  Verifies did:webvh + raw body digest -> Enforces owner grant & Rego policy
       ▼
  Downstream Provider (REST / MCP / S3)
```

### Wire Requirements (Open Standards)

1. **Request integrity over exact HTTP body bytes (without proxy-fragile `@authority`):**
   - **Primary Signet proof profile:** **RFC 9421 (HTTP Message Signatures) + RFC 9530 (`Content-Digest: sha-256=:...:`)** signing `"content-digest"` + a target-DID header (`A2A-Target-DID` / audience), with `keyid="<agent_did>#<fragment>"`, `alg="ed25519"` or `"ecdsa-p256-sha256"`, `created`, `expires` (`<= 120s`), and `nonce`—avoiding `Authorization` header collisions entirely.
   - **Current Signet v3 format (also supported):** Compact JWS in `Authorization: Bearer <compact_jws>` with RFC 8725 §3.11 explicit typing (`"typ": "request-proof+jwt"`) and claims `{iss, aud, purpose: "request-integrity", content_sha256, jti, iat, exp}`.
2. **Signed A2A `v1.0.0` `GetExtendedAgentCard` preservation:**
   - Signet signs the RFC 8785 JCS canonical JSON of the returned `AgentCard` (minus `signatures`) under the wallet’s `did:webvh` key (`signatures[0]`) and binds `request_sha256` to the exact POST body Signet received.
   - Any mutation to `supportedInterfaces[0].url` invalidates `signatures[0]`.

---

## 4. Empirical Test Results (`Affinidi Agent Gateway v1.0.11`)

The three bearer tests used the same local Signet wallet fixture (`demo.resource.status.v1`), paired `did:webvh` agent, and Google ADK `2.16.0` runtime (`scripts/gateway-check.py`). Both products ran unmodified for those three tests.

| Test Case | Topology & Config | Request Body Fidelity | Request Proof | Wallet Response | Client Card Verification | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| **1. Direct Control** | ADK (`LocalKeySigner`) → Signet | Intact | Valid `Bearer <jws>` | `200 OK` | **Pass** | **PASS** — Discovery, `AUTH_REQUIRED` pause, owner approval, `SubscribeToTask` SSE resume, follow-up read, and post-revocation `403` all passed. |
| **2. Affinidi Transit Point** | ADK → Affinidi `1.0.11` Transit Point → Signet | **Intact** (byte-for-byte) | **Missing** (no egress signer; Transit Point drops `Authorization`) | `401 / -32001` | Not reached | **Blocked at auth.** Confirmed in `ARCHITECTURE.md` / `Cargo.toml` / `docs/CREDENTIAL_DELEGATION.md`: no RFC 9421 or raw-body JWS egress signer on Transit Points, and caller credential headers are dropped on every leg. |
| **3. Affinidi Access Point (Diagnostic)** | ADK (`LocalKeySigner`) → Affinidi `1.0.11` Access Point (*"Forward token header to managed agent"* enabled) → Signet | **Intact** (byte-for-byte) | **Forwarded unchanged** | **`200 OK`** (proof verified) | **Fail** (JWS signature invalid) | **Blocked at card verification.** Affinidi rewrote `supportedInterfaces[0].url` on `GetExtendedAgentCard`, breaking `signatures[0]`. Confirmed in `docs/PROTOCOLS.md` that Transit Points perform the same URL rewrite. |

### RFC 9421 retest on 7 December 2026

We ran Google ADK 2.16.0 with its offline test model, the stock Signet SDK signer, and two fresh local wallets. The direct control passed signed discovery, approval, SSE continuation, a follow-up read, and revocation. The routed run used the same Affinidi 1.0.11 image identified above, on the outbound A2A Transit Point at `/outbound/smoke/wallet`. The client owned its signing key. The Transit Point allowed local unauthenticated callers and had no credential injection or identity enrichment. A diagnostic relay compared the incoming body and headers with the caller’s originals, forwarded the request to the wallet, and captured the wallet reply before the gateway processed it. [ADK test driver](https://github.com/CognicellAI/signet/blob/de90db0/scripts/gateway-check.py)

| Observation | Result |
| --- | --- |
| Signed request at the wallet | The JSON-RPC body and all four fields (`Signature-Input`, `Signature`, `Content-Digest`, `A2A-Target-DID`) matched the caller’s originals exactly. Neither hop carried `Authorization`. A second run added legal whitespace and a leading zero to the signed `created` integer on the wire. Signet accepted both forms. |
| Wallet reply | `GetExtendedAgentCard` returned HTTP 200. The wallet’s signed card verified against its DID history and the request digest. |
| Reply delivered to ADK | HTTP 200. Affinidi changed `supportedInterfaces[0].url` from the wallet’s `/a2a` endpoint to the Transit Point URL and retained the original `signatures`. The same verifier rejected the returned card with `Verification equation was not satisfied`. ADK stopped before approval, streaming, or revocation. |
| Unsigned control on the same route | The wallet received the original body with all four proof fields absent. It returned HTTP 401 and JSON-RPC `-32001`. |

The Transit Point passed the client-signed request. Signed discovery and gateway-owned proof issuance remain open. [Gateway issue #17](https://github.com/CognicellAI/signet/issues/17)

### Mode A with an authenticated workload on 7 December 2026

**Gate 2 stopped at request authentication.** We used Signet `c99c964`, Google ADK 2.16.0 and the stock Affinidi 1.0.11 Docker image pinned above. ADK ran in a separate process with only a disposable gateway workload credential, public DIDs, endpoint information and the public verifier. The local wallet fixture received the managed agent’s public DID history. This test exercised discovery before Connect enrollment or grant checks.

The A2A Transit Point used per-point `source_auth.type=api_key_provider` with the `X-API-Key` header, `managed_identity.type=from_api_key`, and `identity_injection.inject_vp=true`. Anonymous access was disabled. The API key authenticated the workload to the gateway. Affinidi held the private signing material. [Affinidi 1.0.11 caller-identity configuration](https://github.com/affinidi-ai/agent-gateway/blob/bccd37db21c7c062bedf9bcfd7f69baff4ae1cbe/tests/features/surface/transit_point_caller_identity.feature)

| Check | Observation |
| --- | --- |
| Gateway authentication and identity control | Without a workload credential, the Transit Point returned 401 before reaching the diagnostic receiver. With the credential, it forwarded a separate `SendMessage` carrying an identity VP with an `eddsa-rdfc-2022` proof and a gateway-managed `did:webvh` holder. The public DID history returned HTTP 200 and named that holder. |
| Keyless ADK discovery | ADK verified the public wallet card and sent an unsigned `GetExtendedAgentCard` through the authenticated Transit Point. At wallet ingress the body SHA-256 matched the caller’s value. All four proof fields and `Authorization` were absent. |
| Wallet decision and downstream checks | Signet returned HTTP 401 / JSON-RPC `-32001` and recorded `missing_authorization`. ADK received that denial. The wallet returned no extended card, so this run did not exercise return-card verification, approval, task streaming or revocation. The earlier caller-signed run independently observed the card URL rewrite. |


---

## 5. Source-Verified Findings from `affinidi-ai/agent-gateway`

1. **Request body bytes are preserved:** Both Access Point and Transit Point forwarded the exact `GetExtendedAgentCard` JSON-RPC body untouched.
2. **Transit Point outbound signing gap (`ARCHITECTURE.md`, `Cargo.toml`, `src/agents_api/`):** Affinidi already manages `did:webvh` keys (using `didwebvh-rs`, the same crate Signet uses) and signs JWTs via `/agents-api/v1/sign-jwt` (currently hard-coding `"typ": "JWT"`), while Transit Point egress uses W3C Verifiable Presentations (`eddsa-jcs-2022`) or OAuth/STS tokens (`RFC 7523` / `RFC 8693`) rather than HTTP body-integrity signatures (`RFC 9421` + `RFC 9530` or explicit-`typ` JWS).
3. **Transit Point extended-card URL rewriting (`docs/PROTOCOLS.md` §"Generated agent cards"):** Affinidi intentionally rewrites `supportedInterfaces[].url` on `GetExtendedAgentCard` across inbound, fabric, and outbound (Transit Point) paths—and fails closed with `502` if it cannot rewrite—so callers route follow-up requests through the Transit Point. Today there is no option to preserve A2A `v1.0.0` `signatures[]` on signed cards.
4. **SSE pass-through on Transit Points (`Releases v1.0.2`, `ARCHITECTURE.md`):** Transit Points return A2A `text/event-stream` responses whole without per-event buffering, which aligns well with `SubscribeToTask` once discovery and auth succeed.

---

## 6. Open Interoperability Questions

1. **Standards-based HTTP body-integrity signing on Transit Points (IETF RFC 9421 + RFC 9530):**
   - Do you have plans to support **RFC 9421 (`Signature` / `Signature-Input`) + RFC 9530 (`Content-Digest`)**—or a generic post-serialization egress signing hook (WASM / HTTP callout / configurable explicit-`typ` JWS)—on **Transit Points** using the managed agent’s `did:webvh` key?
   - Signet already verifies this profile and the Python SDK emits it by default.
   - If a Transit Point ever re-serializes JSON-RPC before signing, would it be feasible to echo the final `SHA-256` digest in a response header so callers can verify `GetExtendedAgentCard`’s `request_sha256` binding?

2. **Supporting DID-signed A2A `v1.0.0` `AgentCard` / `GetExtendedAgentCard` responses on Transit Points:**
   - Given that `docs/PROTOCOLS.md` rewrites `supportedInterfaces[].url` on Transit Point `GetExtendedAgentCard` responses (invalidating `signatures[]`), how do you envision supporting signed A2A `v1.0.0` cards through Transit Points?
   - For example: an opt-in *"preserve signed card verbatim"* setting when the calling client is already pinned to the Transit Point URL (as our `GatewayTransport` does), or wrapping/forwarding the original signed card alongside the gateway’s routing URL?

---

## 7. Next Steps

Signet has since adopted **RFC 9421 + RFC 9530** as its primary `/a2a` proof profile ([ADR-0015](../decisions/0015-rfc9421-http-message-signatures.md)): `signet-core` verifies `Signature`/`Signature-Input` over `content-digest` + `a2a-target-did` with no `Authorization` header involved, and `signet-client` signs the same headers by default. A Transit Point that attaches standards-based RFC 9421 signatures at egress — or preserves caller-signed RFC 9421 headers verbatim along with the DID-signed `GetExtendedAgentCard` response — can therefore front Signet callers today with zero Signet-specific code.

Our Docker-based gateway conformance harness (the same `GetExtendedAgentCard` → approval → revocation matrix used for the tests in §4) is ready to run against any Affinidi release or branch supporting Transit Point egress request-integrity signing and A2A `v1.0.0` signed-card preservation, and we would be glad to align profiles and publish verified interoperability guidance.
