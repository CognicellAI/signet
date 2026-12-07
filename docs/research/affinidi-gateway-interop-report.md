# Signet × Affinidi Agent Gateway Interoperability Report

> **Date:** 6 December 2026  
> **Prepared for:** Affinidi Agent Gateway Engineering Team  
> **Tested Versions:** Affinidi Agent Gateway `v1.0.11` (`ghcr.io/affinidi-ai/agent-gateway@sha256:281e686948ac5ca77de9c261f2be31fb69a9cd36125d6ea90b94550a8b26be7c`, commit `bccd37db21c7c062bedf9bcfd7f69baff4ae1cbe`) · Signet `main` (`425d9a2`, A2A `v1.0.0` JSON-RPC) · Google ADK `2.16.0` · `a2a-sdk 1.4.0`

---

## 1. Executive Summary

We tested connecting an external AI agent (Google ADK `2.16.0`) through **Affinidi Agent Gateway `v1.0.11`** to a **Signet** wallet speaking **A2A `v1.0.0` JSON-RPC** with `did:webvh` identities and DID-signed A2A Agent Cards. Both products ran unmodified.

Our target architecture is **Gateway-Signed Outbound Egress on a Transit Point**: the agent runtime holds **zero** `did:webvh` private keys, Affinidi enforces outbound policy and signs the **final serialized HTTP request bytes** with the agent’s managed `did:webvh` key (`Authorization: Bearer <request-proof+jwt>`), and Signet verifies the proof and enforces the wallet owner’s grant.

**What already worked in `v1.0.11`:**
- Affinidi matched A2A `v1.0.0` routes cleanly and preserved `GetExtendedAgentCard` JSON-RPC request bodies **byte-for-byte intact**.
- When a valid `Authorization: Bearer <request-proof+jwt>` reached Signet (verified via an Access Point token-forwarding diagnostic), Signet accepted the proof and returned **`HTTP 200`**.

**Where `v1.0.11` blocked Gateway-Signed Egress:**
1. **No egress request-integrity JWS signing in the Transit Point forwarding pipeline:** Affinidi’s managed-agent Signing API is separate from the forwarding pipeline (and hard-codes `"typ": "JWT"` rather than RFC 8725 §3.11 explicit typing `"typ": "request-proof+jwt"`), while automatic outbound identity binding emits a Verifiable Presentation rather than a raw-body `content_sha256` JWS.
2. **Signed A2A `v1.0.0` Agent Card mutation on response:** On the Access Point response path, Affinidi rewrote `supportedInterfaces[0].url` inside Signet’s DID-signed `GetExtendedAgentCard` response, invalidating the A2A v1.0 JWS `signatures[0]` so the client verifier rejected the card.

Section 6 lists three focused technical questions for your engineering team.

---

## 2. Brief Overview of Signet

**Signet** is an open-source, owner-controlled **A2A `v1.0.0` Wallet Agent**: a portable `did:webvh` credential vault fused with a deterministic, bounded API execution proxy (zero LLM in the trust path).

- **Problem it solves (Asymmetric Cross-Org Delegation):** An external AI agent operated by one party needs to perform a bounded action on an account or datastore owned by another party who does **not** trust the software, LLM, or cloud running that agent—and refuses to surrender raw API keys or OAuth refresh tokens.
- **How Signet works on the wire:**
  - The owner runs a Signet wallet (`did:webvh` with `portable: true` and `nextKeyHashes` pre-rotation) holding sealed provider credentials (`age` local vault) and declarative connector packs (REST or outbound MCP) or local cryptographic capability minters (e.g., 60s S3 SigV4 presigned URLs).
  - External agents communicate solely over **A2A `v1.0.0` JSON-RPC** (`POST /a2a`: `GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, and `SubscribeToTask`).
  - Every `/a2a` call carries a short-lived, single-use, content-bound JWS in `Authorization: Bearer <compact_jws>` signed by the paired agent’s `did:webvh` key over `SHA-256(exact_raw_http_body_bytes)`—preventing replay (`jti`) and argument tampering (`content_sha256`).
  - Public `/.well-known/agent-card.json` stays `minimal` by default; paired agents discover caller-specific operations via **DID-signed `GetExtendedAgentCard`** (`urn:signet:operation-discovery:v1`, bound to `wallet_did`, `agent_did`, `request_sha256`, and `<= 60s` TTL).
  - Signet enforces exact target/budget/quota limits, evaluates local OPA Rego or remote AuthZEN policies, and pauses at **`TASK_STATE_AUTH_REQUIRED`** whenever owner approval is needed.

Signet requires **zero Signet-specific code** inside external agent runtimes or gateways—only open standards (`A2A 1.0`, `did:webvh`, signed A2A Agent Cards, and generic `content_sha256` request-integrity JWS proofs).

---

## 3. Target Architecture: Gateway-Signed Outbound Egress

In an enterprise/multi-tenant deployment, the agent runtime should never hold private signing keys. Instead, Affinidi Agent Gateway acts as the **cryptographic egress chokepoint** on a **Transit Point** (outbound A2A from the managed agent to an external owner’s Signet wallet):

```text
  Agent Runtime (Google ADK + signet-client · holds ZERO did:webvh private keys)
       │  Workload-authenticated A2A 1.0 JSON-RPC
       ▼
  Affinidi Agent Gateway (Transit Point: Policy · Audit · Managed did:webvh Key)
       │  1. Evaluates outbound Rego policy & destination binding
       │  2. Computes content_sha256 = SHA-256(final_serialized_http_body)
       │  3. Signs Authorization: Bearer <request-proof+jwt> with agent's did:webvh key
       │  4. Forwards exact bytes to Signet and returns signed responses verbatim
       ▼
  Owner's Signet Wallet (:8090 /a2a)
       │  Verifies did:webvh + content_sha256 -> Enforces owner grant & Rego policy
       ▼
  Downstream Provider (REST / MCP / S3)
```

### Wire Contract Expectations

1. **Request proof (`Authorization: Bearer <compact_jws>`):**
   - Protected header: `{"alg": "EdDSA" | "ES256", "typ": "request-proof+jwt", "kid": "<agent_did>#<fragment>"}` *(explicit JWT typing per RFC 8725 §3.11 prevents generic session/OIDC `"typ": "JWT"` tokens from being confused with request-integrity proofs; `"ags-request-proof+jwt"` is also accepted)*.
   - Claims (`deny_unknown_fields`, zero Signet-specific claims):
     - `iss`: managed agent’s `did:webvh`
     - `aud`: target wallet’s active `did:webvh`
     - `purpose`: `"request-integrity"`
     - `content_sha256`: lowercase 64-char hex SHA-256 of the exact final HTTP POST body bytes transmitted to Signet
     - `jti`: unique per-transmission nonce (`16..=128` URL-safe chars)
     - `iat`, `exp`: `1 <= exp - iat <= 120` seconds (`±30s` clock skew)
2. **Signed `GetExtendedAgentCard` response:**
   - Signet signs the RFC 8785 JCS canonical JSON of the returned `AgentCard` (minus `signatures`) under the wallet’s `did:webvh` authentication key (`signatures[0]`).
   - Any response mutation (such as rewriting `supportedInterfaces[0].url`) breaks `signatures[0]` verification on the client.
   - The extension payload embeds `request_sha256` equal to the SHA-256 of the exact `GetExtendedAgentCard` POST body Signet received. If the gateway re-serializes JSON prior to signing, echoing the final digest in a response header (e.g., `Signet-Request-SHA256` or a generic digest header) lets the client verify `request_sha256` cleanly.
3. **Async approval lifecycle:**
   - `SendMessage` / `SendStreamingMessage` returns `TASK_STATE_AUTH_REQUIRED` with `task.id` (`SendStreamingMessage` closes cleanly on `AUTH_REQUIRED`).
   - Caller waits via `SubscribeToTask` (SSE) or polls `GetTask({"id": task_id})`.

---

## 4. Empirical Test Results (`Affinidi Agent Gateway v1.0.11`)

All tests used the same local Signet wallet fixture (`demo.resource.status.v1`), paired `did:webvh` agent, and Google ADK `2.16.0` runtime (`scripts/gateway-check.py`). Neither Affinidi nor Signet was patched.

| Test Case | Topology & Config | Request Body Fidelity | `Authorization` Proof | Wallet Response | Client Card Verification | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| **1. Direct Control** | ADK (`LocalKeySigner`) → Signet | Intact | Valid `Bearer <jws>` | `200 OK` | **Pass** | **PASS** — Discovery, `AUTH_REQUIRED` pause, owner approval, `SubscribeToTask` SSE resume, follow-up read, and post-revocation `403` all passed. |
| **2. Affinidi Transit Point** | ADK → Affinidi `1.0.11` Transit Point → Signet | **Intact** (byte-for-byte) | **Missing** (no egress signer; outbound filter strips `Authorization`) | `401 / -32001` (`invalid or expired request proof`) | Not reached | **Blocked at auth.** Verified in `1.0.11` source that the Transit Point forwarding pipeline has no raw-body `request-integrity` JWS signer (automatic outbound binding emits a VP, and the separate Signing API hard-codes `typ: "JWT"`). |
| **3. Affinidi Access Point (Diagnostic)** | ADK (`LocalKeySigner`) → Affinidi `1.0.11` Access Point (*"Forward token header to managed agent"* enabled) → Signet | **Intact** (byte-for-byte) | **Forwarded unchanged** | **`200 OK`** (Signet verified proof & returned signed card) | **Fail** (JWS signature invalid) | **Blocked at card verification.** Confirmed Signet’s proof works end-to-end when forwarded, then exposed that Affinidi rewrote `supportedInterfaces[0].url` on `GetExtendedAgentCard`, breaking `signatures[0]`. |

*(Note: A negative control using plain NGINX `1.28.3` without dynamic signing also returned `401 / -32001`, confirming the harness behavior.)*

---

## 5. Key Findings

1. **Affinidi’s A2A `1.0` body handling is already compatible with `content_sha256`:** On both Transit Point and Access Point runs, the raw JSON-RPC POST bytes reached Signet unmodified.
2. **All cryptographic building blocks already exist inside Affinidi, but aren't wired into Transit Point egress:** Affinidi already holds managed `did:webvh` keys and signs custom JWT claims via its Signing API. Reaching Gateway-Signed Egress requires (a) supporting explicit `"typ": "request-proof+jwt"` (RFC 8725 §3.11) rather than hard-coding `"typ": "JWT"`, and (b) invoking that signer over `SHA-256(final_raw_body)` on the Transit Point egress leg right before forwarding.
3. **Signed A2A `v1.0.0` Agent Card preservation is a general A2A interoperability need:** Rewriting `supportedInterfaces[].url` inside a signed `AgentCard` / `GetExtendedAgentCard` response invalidates `signatures[]` for *any* signed A2A `v1.0.0` peer, not just Signet.

---

## 6. Questions for the Affinidi Team

1. **Transit Point egress `request-integrity` JWS signing (post-serialization):**
   - Do you have—or have on your roadmap—a built-in egress signing profile or extensible hook (e.g., WASM / HTTP callout) on **Transit Points** that hashes the **final serialized HTTP POST body** (`content_sha256`) and attaches `Authorization: Bearer <compact_jws>` (`typ: "request-proof+jwt"`, `purpose: "request-integrity"`, `iss`, `aud`, `jti`, `iat`, `exp`) signed by the managed agent’s `did:webvh` key?
   - *(Related note: since your existing Signing API already accepts custom claims for the managed agent’s DID key and only hard-codes `"typ": "JWT"`, would supporting an explicit RFC 8725 §3.11 `typ` there be part of enabling this?)*
   - If the gateway ever re-serializes JSON-RPC before signing, can it echo the final `SHA-256` digest in a response header so callers can verify `GetExtendedAgentCard`’s `request_sha256` binding?

2. **Preserving DID-signed A2A `v1.0.0` `AgentCard` / `GetExtendedAgentCard` responses:**
   - Does a **Transit Point** also rewrite `supportedInterfaces[0].url` on `GetExtendedAgentCard` responses, or does URL rewriting occur only on **Access Points**?
   - Is there a setting (or planned option) to forward signed A2A `v1.0.0` `AgentCard` / `GetExtendedAgentCard` responses **verbatim** so `signatures[]` remain cryptographically verifiable by the calling client?

3. **A2A `v1.0.0` `TASK_STATE_AUTH_REQUIRED` & `SubscribeToTask` SSE on Transit Points:**
   - Once discovery and `SendMessage` succeed through a Transit Point, does Affinidi pass `TASK_STATE_AUTH_REQUIRED` task IDs through unchanged and support long-lived `SubscribeToTask` SSE streams (or are there idle-timeout limits where callers should fall back to `GetTask` polling)?

---

## 7. Next Steps

We have a reproducible Docker-based conformance harness (`scripts/gateway-check.py` + `sdk/python/examples/gateway_transport.py`) ready to run against any Affinidi release or branch supporting Transit Point egress `request-integrity` signing and verbatim signed `GetExtendedAgentCard` pass-through, and we would be happy to collaborate on testing and publishing verified interoperability guidance.
