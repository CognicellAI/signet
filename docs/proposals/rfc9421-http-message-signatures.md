# Proposal: IETF RFC 9421 HTTP Message Signatures & RFC 9530 `Content-Digest` for `/a2a`

> **Status:** Accepted · Implemented 7 December 2026 · [ADR-0015](../decisions/0015-rfc9421-http-message-signatures.md)  
> **Related:** [A2A 1.0 Wire Contract](../contracts/a2a-v1.md) · [Delegated-Use Contract](../../delegated-use.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [External Gateway Interop](external-gateway-interop.md) · [Affinidi Interop Report](../research/affinidi-gateway-interop-report.md)

---

## 1. Problem: Custom JWT Proof Types Create Friction With Standard Gateways

Today, Signet authenticates every `POST /a2a` call using `Authorization: Bearer <compact_jws>` carrying `typ: "request-proof+jwt"` (or `"ags-request-proof+jwt"`) and a `content_sha256` claim. While compact JWS is easy for bespoke SDKs, live testing against Affinidi Agent Gateway `v1.0.11` (`docs/research/affinidi-gateway-interop-report.md`) highlighted two real ecosystem problems:

1. **Not an IANA-registered standard:** `request-proof+jwt` is a custom convention rather than an IANA/IETF RFC, giving third-party gateways little incentive to add native support.
2. **`Authorization` header collisions:** Many outbound proxies and Transit Points strip, overwrite, or reserve the `Authorization` header for OAuth/workload tokens.

Meanwhile, the IETF already publishes the exact standard for signing HTTP request bodies and metadata: **RFC 9421 (HTTP Message Signatures)** paired with **RFC 9530 (`Content-Digest`)** and **RFC 8941 (Structured Fields)**.

## 2. Decision: Adopt RFC 9421 + RFC 9530 as Signet’s Primary HTTP Proof Profile

Support **RFC 9421 + RFC 9530** on `POST /a2a` alongside existing `Authorization: Bearer <request-proof+jwt>` (kept for backward compatibility with existing delegated signers), producing the **exact same internal `VerifiedProof`** so `PolicyStore`, `PolicyDecisionPoint`, `CapabilityAdapter`, `GetExtendedAgentCard`, and `TelemetrySink` require **zero architectural changes**.

### 2.1 Wire Profile (`POST /a2a`)

```http
POST /a2a HTTP/1.1
Content-Type: application/json
A2A-Version: 1.0
Content-Digest: sha-256=:<base64(SHA-256(exact_raw_body))>:
A2A-Target-DID: did:webvh:QmAlice...:alice-wallet.example
Signature-Input: sig1=("content-digest" "a2a-target-did");created=1796600000;expires=1796600120;nonce="01J...";keyid="did:webvh:QmBob...:bob.example#authentication";alg="ed25519";tag="request-integrity"
Signature: sig1=:<base64(raw_signature)>:
```

### 2.2 Strict Security Profile (Preserving Every Signet Invariant)

| Requirement | RFC 9421 / RFC 9530 Rule in Signet | Security Invariant Preserved |
| --- | --- | --- |
| **Exact raw body digest** | `Content-Digest` MUST contain a `sha-256` byte sequence (`RFC 9530`) matching `SHA-256(exact_raw_http_body)` in constant time (`subtle::ConstantTimeEq`). Duplicate `Content-Digest` headers fail closed. | Identical body integrity to `content_sha256`; lowercase hex `SHA-256(raw_body)` feeds `GetExtendedAgentCard` `request_sha256` and OTel `AuditFields.content_sha256`. |
| **Wallet audience binding** | `A2A-Target-DID` MUST be a single header equal to `self.store.wallet_did()`. | Prevents cross-wallet replay on methods whose A2A JSON-RPC body omits `wallet_did` (`GetExtendedAgentCard`, `GetTask`, `CancelTask`, `SubscribeToTask`). |
| **Reverse-proxy safety** | Covered components MUST include `"content-digest"` and `"a2a-target-did"` (and MAY include `"@method"` = `POST`). `@authority`, `@target-uri`, `@path`, and unknown components are **not** required and rejected if unrecognized. | Survives Cloudflare Tunnel, Tailscale Funnel, nginx, and Kubernetes Ingress host/path rewrites untouched. |
| **Single unambiguous signature** | Exactly one `Signature-Input` header and one `Signature` header with one matching label (e.g., `sig1`). | Eliminates multi-signature parsing ambiguity. |
| **Caller `did:webvh` identity** | `keyid` MUST be `<agent_did>#<fragment>`; `iss` is extracted before `#` and must be a connected, active `did:webvh` agent with `#<fragment>` under `authentication` or `assertionMethod`. | Reuses Signet’s existing pinned `didwebvh-rs` verifier and refresh singleflight gate unchanged. |
| **Algorithms** | `alg` MUST be `"ed25519"` (64-byte raw signature) or `"ecdsa-p256-sha256"` (64-byte IEEE P1363 `r \|\| s` per RFC 9421 §3.3.3). | Reuses `ed25519-dalek` and `p256` already in `Cargo.toml`—zero new crypto crates. |
| **Lifetime & replay** | `created <= now + 30`, `expires > now - 30`, `1 <= expires - created <= 120`; `nonce` (`16..=128` `[A-Za-z0-9-_]`) inserted atomically into SQLite `nonces` as `(iss, nonce, expires + 30)`. | Exact parity with `jti` anti-replay and lifetime bounds. |
| **Cross-protocol isolation** | `tag` MUST equal `"request-integrity"`. | Prevents replaying an unrelated RFC 9421 signature against Signet (equivalent to RFC 8725 §3.11 explicit JWT typing). |
| **No dual-auth ambiguity** | A request carrying **both** RFC 9421 headers (`Signature` / `Signature-Input`) and `Authorization: Bearer ...` fails closed with `401`. | Prevents split-brain verification when an intermediary injects or leaves a conflicting header. |

### 2.3 Canonical Signature Base Construction (RFC 9421 §2.5)

The exact ASCII byte string signed and verified is:

```text
"content-digest": sha-256=:<base64>:
"a2a-target-did": <wallet_did>
"@signature-params": ("content-digest" "a2a-target-did");created=...;expires=...;nonce="...";keyid="...";alg="...";tag="request-integrity"
```

(If `"@method"` is included in the covered components list, `"@method": POST` appears in the exact order declared in `@signature-params`, per RFC 9421 §2.5.)

### 2.4 What Remains Compact JWS (Already Standard)
- **Signed A2A `AgentCard` / `GetExtendedAgentCard`:** A2A `v1.0.0` specifies JWS `signatures[]` over RFC 8785 JCS.
- **Browser-mediated Connect (`SignedConnectRequest` / `connect_proof`):** Redirected JSON envelopes, not direct HTTP calls (RFC 7515 compact JWS).
- **`Authorization: Bearer <request-proof+jwt>` / `ags-request-proof+jwt`:** Kept as a supported proof profile on `/a2a` so existing delegated-signer integrations continue working seamlessly until upgraded.

### 2.5 Agent Card Discovery Advertisement
Update `sign_card` (`src/runtime.rs`, shared by public `/.well-known/agent-card.json` and `GetExtendedAgentCard`) under `urn:signet:protocol:v1` to advertise both profiles:
- `proof_profiles`: `["rfc9421", "request-proof+jwt", "ags-request-proof+jwt"]`
- `rfc9421`: `{"required_components": ["content-digest", "a2a-target-did"], "supported_algs": ["ed25519", "ecdsa-p256-sha256"], "tag": "request-integrity"}`
- Keep `securitySchemes.bearer` for backward compatibility while documenting RFC 9421 header authentication alongside it in `urn:signet:protocol:v1` (since A2A `securitySchemes` has no native RFC 9421 scheme type yet).

---

## 3. Codebase Footprint & Seam Impact

- **Rust core (`src/identity.rs`, `src/runtime.rs`, `src/a2a.rs`, `src/main.rs`):**
  - ~150–200 LOC strict RFC 9421 + RFC 9530 parser/verifier/signer using existing `sha2`, `base64`, `subtle`, `ed25519-dalek`, and `p256` crates (**zero new Cargo dependencies**, preserving minimal single-binary footprint).
  - Refactor `verify_a2a_request_traced` to accept `&HeaderMap` + `&[u8]` and return a transport-neutral `VerifiedProof` struct (recording `proof_typ: "rfc9421"` vs. `"request-proof+jwt"` in `AuditFields`).
  - Add `--rfc9421` output mode to `signet-core sign-request` (emitting JSON headers for CLI scripts).
- **Python SDK (`sdk/python/src/signet_client/`):**
  - Add RFC 9421 signing support in `LocalKeySigner` (`sign_http_headers(wallet_did, raw_body)`) and `SignetHttpxAuth` / `DirectA2aTransport` (defaulting to RFC 9421 with opt-in `bearer` compatibility mode).
  - Add independent Python RFC 9421 test vector verification in `scripts/verify-wire.py`.

---

## 4. Phased Delivery & Acceptance Gates

| Gate | Scope | Verification Criteria |
| --- | --- | --- |
| **Gate 1 — Rust RFC 9421 + RFC 9530 Verifier & CLI** | Implement strict RFC 9421 / RFC 9530 verification in `src/identity.rs` + `src/runtime.rs`, advertise in Agent Card, add `sign-request --rfc9421`, emit `proof_typ: "rfc9421"` in OTel `AuditFields`. | `cargo test --locked --all-features` passes: RFC 9421 §2.5 signature-base unit tests, `ed25519` & `ecdsa-p256-sha256` happy paths across all 6 A2A methods, body tamper, `A2A-Target-DID` mismatch, wrong `tag`, clock skew (`±30s`), `nonce` replay, duplicate headers, unsupported covered components, and dual-auth (`Signature` + `Authorization`) rejection. |
| **Gate 2 — `signet-client` & Cross-Language Parity** | Add RFC 9421 signing to `sdk/python` (`LocalKeySigner`, `DirectA2aTransport`, `SignetHttpxAuth`) and independent verification in `scripts/verify-wire.py`. | `sdk/python/tests/test_live_client.py`, `adk_probe.py`, and `native_probe.py` (`a2a-sdk 1.4.0`) pass end-to-end using RFC 9421 headers with zero `Authorization` header sent; `bearer` fallback tests remain green. |
| **Gate 3 — Proof-Signing Gateway Proof (Closes `external-gateway-interop.md` Gate 3)** | Run an open-source proxy/gateway (e.g., Envoy `ext_authz` or standalone egress signing proxy) signing RFC 9421 on egress and passing `GetExtendedAgentCard` verbatim. | `scripts/gateway-check.py` passes all 4 gateway boundaries (discovery, byte fidelity, approval pause/SSE resume, revocation `403`) over RFC 9421 with zero client-side signing keys. |
| **Gate 4 — Contract, ADR & Manual Updates** | Record `ADR-0015`, update `docs/contracts/a2a-v1.md`, `delegated-use.md`, and `docs/manual/reference/a2a-wire.md`. | Manual Docusaurus build (`npm run build`) and all Rust/Python suites pass. |
