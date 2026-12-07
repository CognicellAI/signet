# ADR-0015 · Adopt RFC 9421 HTTP Message Signatures + RFC 9530 `Content-Digest` as the primary `/a2a` proof profile

**Status** · Accepted · 7 December 2026.

## Context

Every `/a2a` call carried a content-bound compact JWS in `Authorization: Bearer <jws>` with `typ: "request-proof+jwt"`. The format satisfies every security invariant (exact raw-body digest, wallet audience, single-use nonce, 120 s lifetime) but is a Signet convention, not an IETF standard. Live interoperability testing against Affinidi Agent Gateway `v1.0.11` (`docs/research/affinidi-gateway-interop-report.md`) showed two ecosystem consequences:

1. Gateways are reluctant to implement a non-IANA JWT media type, and
2. Transit Points reserve or strip the `Authorization` header for their own workload tokens, destroying the proof even when the body is forwarded byte-for-byte.

The IETF already defines the needed primitive: RFC 9421 HTTP Message Signatures with RFC 9530 `Content-Digest` binds the exact body without touching `Authorization`.

## Decision

`POST /a2a` accepts two transport proof profiles producing the identical internal `VerifiedProof`; presenting both at once fails closed.

**Profile `rfc9421` (primary):** `Signature-Input` / `Signature` with exactly one label; covered components limited to `content-digest` + `a2a-target-did` (optional `@method`); `Content-Digest: sha-256=:<std-base64>:` over the exact raw body; `A2A-Target-DID` equal to the wallet DID (audience binding on methods whose JSON-RPC body omits `wallet_did`); `alg` in `{"ed25519", "ecdsa-p256-sha256"}`; `keyid` = `<agent_did>#<fragment>`; `tag = "request-integrity"`; single-use `nonce`; `1 <= expires - created <= 120` with `±30s` skew. The RFC 9421 §2.5 signature base uses the covered component values and the §2.3 serialization of the inner list and its ordered parameters.

**Profile `request-proof+jwt` (bearer, unchanged):** kept for delegated HTTP signers and existing SDK callers.

Both profiles resolve keys through the same pinned `did:webvh` verifier and share the single-use `nonces` table, so replay protection, lifetime bounds, and audit semantics are identical (`proof_typ: "rfc9421"` distinguishes transports in `AuditFields`). `signet-core sign-request --rfc9421` and the Python SDK (`profile="rfc9421"`, the default) emit the headers; JWS remains the format for DID-signed A2A Agent Cards and browser-mediated Connect, where HTTP message signatures do not apply.

## Alternatives and consequences

Requiring a custom JWT media type made gateway adoption a vendor-specific ask and collided with `Authorization`-stripping proxies. Signet uses the `sfv` crate in RFC 8941 mode to parse signature fields and serialize `@signature-params`. The profile rejects proxy-rewritten derived components (`@authority`, `@target-uri`) by design, so Cloudflare Tunnel, Tailscale Funnel, nginx, and Kubernetes Ingress cannot break verification. Unknown covered components and per-component parameters fail closed; unknown signature-metadata parameters are tolerated because `@signature-params` signs them. A gateway that re-serializes JSON must recompute `Content-Digest` before signing — the same final-bytes rule the `A2aTransport` seam already documents.

## Verification

`tests/wallet.rs::rfc9421_http_message_signature_profile` covers Ed25519 and P-256 round-trips, body tamper, wrong target DID, nonce replay, dual-auth rejection, duplicate headers, proxy-rewritten covered components, and card advertisement. `identity::rfc9421_tests` pins the §2.5 base layout, both algorithms, and every malformed-header reason code. `sdk/python/tests/test_live_client.py` runs the full approval lifecycle (pair → discover → JIT grant → approve → SSE resume) over RFC 9421 headers with zero `Authorization` header. [Wire contract](../contracts/a2a-v1.md) · [Proposal](../proposals/rfc9421-http-message-signatures.md) · [Gateway interop research](../research/affinidi-gateway-interop-report.md)
