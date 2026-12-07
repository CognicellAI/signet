# Proposal: External Agent Gateway Interoperability (Agent → Gateway → Signet)

> **Status:** Open · Mode A acceptance for Gates 2 and 3 · 7 December 2026
>
> **Related:** [Developer field guides](developer-field-guides.md) · [Interoperability candidates](../research/interoperability-candidates.md) · [Governed outbound A2A architecture](governed-outbound-a2a-architecture.md) · [Python SDK](../../sdk/python/README.md) · [A2A 1.0 wire contract](../contracts/a2a-v1.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md)

---

## 1. Problem: Signet Has Only Been Proven Behind *Our* Gateway

The KennelAMS + Agentgateway + AGS integration established a cross-organization baseline. The Python SDK exposes an `A2aTransport` interface for a third-party gateway to own the outbound request. The direct Google ADK baseline and Affinidi forwarding diagnostics are recorded in the [interop report](../research/affinidi-gateway-interop-report.md).

**Mode A is the sole acceptance criterion for Gates 2 and 3.** The agent runtime holds zero signing keys and sends only a workload credential to the gateway. The gateway controls the managed agent’s signing key, signs the final HTTP request on egress, and returns a discovery card verifiable under the wallet’s DID. A direct run or client-signed pass-through supplies diagnostic evidence only. [Signet HTTP proof profile](../contracts/a2a-v1.md) · [ADR-0015](../decisions/0015-rfc9421-http-message-signatures.md)

## 2. First Candidate: Affinidi Agent Gateway (ATF)

Selected because it is the ecosystem candidate already named in `docs/research/interoperability-candidates.md`, exposes managed agent identities (`did:webvh`-aligned) and A2A routing, and its policy model is Rego-based—directly aligned with Signet's embedded `RegorusPdp`.

**Mode A request path**

```text
Google ADK with workload credential
   │ unsigned A2A request
   ▼
Affinidi Transit Point
   │ authorize, apply enrichment, serialize, then sign with the managed agent’s key
   │ Signature-Input, Signature, Content-Digest, A2A-Target-DID
   ▼
Signet wallet /a2a
   │ verify the agent’s proof and apply wallet policy
   └── return the wallet-signed extended card through the gateway to ADK
```

## 3. What Must Actually Be Proven (The Four Gateway Boundaries)

Record each result at the caller, the gateway egress, or the wallet so that a failure can be attributed to a specific hop.

| # | Boundary | Evidence required for a pass |
|---|---|---|
| 1 | Signed discovery | ADK verifies the original wallet signature on `GetExtendedAgentCard`, the wallet DID, agent DID, final request digest, endpoint and freshness. Preserve every signed field, including `supportedInterfaces[].url`. Any additional gateway attestation must still allow the client to verify the original wallet signature. |
| 2 | Final request bytes | The wallet recomputes RFC 9530 `Content-Digest` (SHA-256) over the body it receives. If the gateway reserializes the body, the transport reports the final digest to the caller so the caller can also check the discovery binding. |
| 3 | Proof issuance | An egress observation shows a fresh RFC 9421 `Signature-Input` and `Signature` created by the gateway after all enrichment, covering `content-digest` and `a2a-target-did`. Signet accepts the `rfc9421` profile using the enrolled managed agent’s `did:webvh` key. Record that the keyless caller sent no wallet proof. |
| 4 | Task continuation and revocation | The same routed task pauses for owner approval, resumes over `SubscribeToTask` SSE or documented `GetTask` polling, and completes a bounded invocation. After revocation, the next routed use returns `403`. Record which continuation path ran. |

Record tenant isolation and `traceparent` propagation alongside the matrix. The [wire contract](../contracts/a2a-v1.md) defines the supported algorithms, audience, freshness and replay checks. Legacy bearer proofs remain supported for existing Signet callers.

## 4. Deliverables

1. **Reference configuration:** Step-by-step gateway setup (agent registration, wallet destination binding, Rego policy for wallet `target_did`, outbound proof issuance) for one Affinidi ATF surface, plus the equivalent for a *second* gateway to prove generality (candidate: `agentgateway-dev`, or Envoy `ext_authz`).
2. **`signet-client` gateway transport example:** A documented `A2aTransport` implementation for the gateway path (workload authentication to the gateway, zero signing keys in the runtime), including how the transport reports the **final on-wire digest** Signet will verify. For re-serializing gateways this is also required for discovery: `GetExtendedAgentCard` binds `request_sha256` over the exact forwarded bytes, so the transport must expose the digest of what the gateway actually sent for `verify-discovery` to pass.
3. **Conformance script (`tests/interop/gateway_matrix.py` or `scripts/gateway-check.py`):** Drives the four-boundary matrix against any configured gateway: discovery pass-through (including `request_sha256` binding), byte-fidelity (exact-forward vs. re-serialize+sign), approval pause/resume over `SubscribeToTask` SSE (with `GetTask`-polling fallback), revocation propagation, and trace propagation. Emits a pass/fail table suitable for CI.
4. **Findings doc:** [Affinidi interop report](../research/affinidi-gateway-interop-report.md) recording pinned versions, configuration, the completed matrix, and any gateway-side limitations (e.g., SSE support, header mutation), mirroring the honesty standard of `docs/operations/acceptance.md`.

## 5. Non-Goals

- **No Signet-side gateway-specific code.** Anything requiring a change inside `signet-core` (e.g., tolerating post-signature enrichment) is a design regression to reject or an explicit, separately-proposed opt-in—not part of this interop effort.
- **No hosted/managed deployment.** The gateway runs under the participant's own account/tenant.
- **Not a bridge proposal.** Internal ingress decisions (ADR-0011) are untouched; this is purely the outbound-agent-behind-third-party-gateway path.

## 6. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — Direct baseline** | Run Google ADK against Signet directly as the control. | Record successful signed discovery, an approved call, task continuation and post-revocation denial. |
| **Gate 2 — Affinidi Transit Point** | Run Mode A through an authenticated Affinidi Transit Point with Google ADK. | All four boundaries pass on the same Mode A configuration. Publish the image version and the observed egress proof and signed-card verification results. [Open Affinidi issue](https://github.com/CognicellAI/signet/issues/17) |
| **Gate 3 — Second gateway** | Repeat Mode A on a structurally different gateway. | All four boundaries pass on that gateway with zero runtime signing keys. Documenting a limitation leaves the gate open. |
| **Gate 4 — Docs & regression** | `A2aTransport` gateway example merged into `sdk/python`; interoperability matrix updated. | `docs/research/interoperability-candidates.md` gateway row moves from *"remains to be tested"* to tested-with-versions; manual gains a gateway field-guide link. |

## 7. Success Metric

A gateway engineer can reproduce all four boundaries with a keyless agent from the published configuration. A passing run identifies the gateway version, the agent DID used for HTTP signing, and the wallet DID used to verify discovery. The transport class or a successful HTTP status alone cannot establish proof issuance.
