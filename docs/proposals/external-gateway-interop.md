# Proposal: External Agent Gateway Interoperability (Agent → Gateway → Signet)

> **Status:** Proposed · 6 December 2026 · **Mode A is the sole acceptance bar** (updated 7 December 2026) · [ADR-0015](../decisions/0015-rfc9421-http-message-signatures.md) · [RFC 9421 profile](rfc9421-http-message-signatures.md)
>
> **Related:** [Developer field guides](developer-field-guides.md) · [Interoperability candidates](../research/interoperability-candidates.md) · [Governed outbound A2A architecture](governed-outbound-a2a-architecture.md) · [Python SDK](../../sdk/python/README.md) · [A2A 1.0 wire contract](../contracts/a2a-v1.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [Affinidi interop report](../research/affinidi-gateway-interop-report.md)

---

## 1. Problem: Signet Has Only Been Proven Behind *Our* Gateway

An outbound gateway + delegated identity signer integration established a live cross-organization baseline. The Python SDK exposes an `A2aTransport` interface for third-party gateways that sign outbound requests. The direct Google ADK baseline and Affinidi tests are recorded in the [interop report](../research/affinidi-gateway-interop-report.md). `docs/stakeholders.md` explicitly lists *"Runtime, identity and gateway teams"* as participants who need *"a documented way to … route to the intended wallet."*

Until one external gateway is proven, the claim *"the agent can run anywhere; any gateway works"* is architecture, not evidence.

## 2. The Acceptance Bar: Mode A Only

**Mode A — Gateway-Signed Outbound Egress — is the sole configuration this proposal accepts as interoperability.** The agent runtime holds **zero** `did:webvh` private keys; the gateway enforces outbound policy, computes the digest over the **final serialized HTTP request bytes**, and attaches an **RFC 9421 + RFC 9530** signature ([ADR-0015](../decisions/0015-rfc9421-http-message-signatures.md)) with the agent's managed DID key before forwarding.

```text
Agent runtime (signet-client · zero private keys)
   │  workload auth to gateway (no client-side proof)
   ▼
External gateway (Transit/outbound leg)  ── policy & enrichment ──►  signs FINAL bytes
   │   Content-Digest: sha-256=:...:   A2A-Target-DID: <wallet_did>
   │   Signature-Input / Signature: RFC 9421, keyid=<agent_did>#<fragment>
   ▼
Signet wallet (:8090/a2a)  ── verifies digest, audience, nonce, signature ──► provider call
```

**Why client-signed pass-through is not acceptance.** A run where the agent signs and the gateway merely forwards (verified against Affinidi `1.0.11` on 7 December 2026: body + all four proof headers forwarded intact, Signet `200`) is recorded as a **transport diagnostic only**. It demonstrates the wire profile survives the hop; it demonstrates nothing about gateway governance, since the agent can bypass the gateway with any request it signs itself. Acceptance requires the gateway to be the cryptographic chokepoint.

**Mode A has two gateway requirements, both on the record for Affinidi ([issue #17](https://github.com/CognicellAI/signet/issues/17)):**

1. **Egress request-integrity signing:** after any body enrichment, hash the final bytes and attach RFC 9421 `Signature`/`Signature-Input` + RFC 9530 `Content-Digest` (+ `A2A-Target-DID`) signed by the managed agent's `did:webvh` key. Affinidi's own pipeline already mutates outbound bodies at final serialization (Workload Binding VP injection), so this composes existing capabilities.
2. **Signed `GetExtendedAgentCard` preservation:** the return leg must let the caller verify the original wallet signature over the original signed fields. A gateway can pass the card through verbatim or provide a separate attestation alongside the original signed card. Affinidi `1.0.11` rewrites `supportedInterfaces[0].url` while retaining the original signature, which fails verification.

The authenticated Mode A retest reached Signet without an egress proof. Signet returned HTTP 401 before issuing an extended card. [Test results](../research/affinidi-gateway-interop-report.md#mode-a-with-an-authenticated-workload-on-7-december-2026)

## 3. What Must Actually Be Proven (The Four Gateway Boundaries)

Passing "it routed" proves nothing. The acceptance matrix targets the four places gateways typically break Signet's contract:

| # | Boundary | Requirement | Failure signature if broken |
|---|---|---|---|
| 1 | **Discovery pass-through** | `GetExtendedAgentCard` reaches `/a2a`; the wallet-signed extended card returns with the original signed fields available for verification so `discovery::verify_card` passes `wallet_did`, `agent_did`, `request_sha256`, and the `<= 60s` TTL binding. | `verify-discovery` / card verifier fails on `request_sha256` / signature mismatch. |
| 2 | **Byte fidelity for the egress digest** | The gateway signs the exact bytes it transmits: `Content-Digest` = SHA-256 of the final serialized body (recomputed after any re-serialization or enrichment). | `401 / -32001` (`malformed_content_digest` / `digest_mismatch`). |
| 3 | **Proof injection point** | Capture a request with no caller proof and verify that the gateway signs **after** body enrichment. Signet must verify the egress proof against the enrolled agent’s DID key. | `401 / -32001`; intermittent failures only on enriched routes. |
| 4 | **Async task semantics** | `TASK_STATE_AUTH_REQUIRED` tasks pass through: `task.id` is preserved to the caller, `GetTask` works through the gateway, `SubscribeToTask` SSE survives the hop (or the caller falls back to `GetTask` polling), and gateway timeouts exceed Signet's approval-pending window (Signet's `SendStreamingMessage` intentionally closes on `AUTH_REQUIRED`; only `SubscribeToTask` holds the stream open). | Caller loses the task; SSE truncation; gateway 504 during owner approval. |

Secondary checks: `did:webvh` identity handling (does the gateway assert its own DID? does Signet still see the *agent's* DID as the proof `keyid` issuer?), multi-tenant isolation, revocation latency (revoke at wallet → next gateway-routed call fails `403`), and OTel trace propagation (`traceparent` through the hop).

## 4. Deliverables

1. **Reference configuration:** Step-by-step gateway setup (agent registration, wallet destination binding, outbound Rego policy, egress RFC 9421 proof issuance) for one Affinidi ATF surface, plus the equivalent for a *second* gateway to prove generality (candidate: `agentgateway-dev`, or Envoy `ext_authz`).
2. **`signet-client` gateway transport example:** A documented `A2aTransport` implementation for the Mode A path (workload auth upstream, zero client-side keys), including how the transport learns the **final on-wire digest** Signet will verify — required for discovery's `request_sha256` binding whenever the gateway re-serializes.
3. **Conformance script (`tests/interop/gateway_matrix.py` or `scripts/gateway-check.py`):** Drives the four-boundary matrix against any configured gateway in Mode A: unsigned control (must arrive proof-less → wallet `401`), egress-signed discovery (boundaries 1–3), approval pause/resume over `SubscribeToTask` SSE (with `GetTask`-polling fallback), revocation propagation, and trace propagation. Emits a pass/fail table suitable for CI.
4. **Findings docs:** The [interoperability matrix](../research/affinidi-gateway-interop.md) and [Affinidi report](../research/affinidi-gateway-interop-report.md) record pinned versions, configuration, the completed matrix, and any gateway-side limitations (e.g., SSE support, card rewriting), mirroring the honesty standard of `docs/operations/acceptance.md`.

## 5. Non-Goals

- **No client-signed acceptance.** A gateway that only forwards caller-signed proofs does not pass this proposal, however clean the run. Client-signed results are recorded as diagnostics in the findings doc.
- **No Signet-side gateway-specific code.** Anything requiring a change inside `signet-core` (e.g., tolerating post-signature enrichment) is a design regression to reject or an explicit, separately-proposed opt-in—not part of this interop effort.
- **No hosted/managed deployment.** The gateway runs under the participant's own account/tenant.
- **Not a bridge proposal.** Internal ingress decisions (ADR-0011) are untouched; this is purely the outbound-agent-behind-third-party-gateway path.

## 6. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — Direct baseline** | Same agent + wallet complete `docs/proposals/developer-field-guides.md` Track B **without** the gateway (per `docs/research/interoperability-candidates.md`: *"Establish a direct ADK baseline first"*). | Record successful signed discovery, owner approval, task continuation and post-revocation denial as the control run. |
| **Gate 2 — Affinidi ATF path (Mode A)** | Agent holding **zero keys** completes discovery + one approved invocation + one revoked denial through the gateway, whose Transit Point signs the final bytes and returns a card verifiable under the wallet’s DID. | All four boundaries pass in the same authenticated configuration. Publish the gateway version and evidence of egress signing and signed-card verification. |
| **Gate 3 — Second gateway** | Matrix repeats on a second, structurally different gateway, same Mode A bar. | All four boundaries pass with zero runtime signing keys. Documented limitations leave the gate open. |
| **Gate 4 — Docs & regression** | Mode A `A2aTransport` gateway example merged into `sdk/python`; interoperability matrix updated. | `docs/research/interoperability-candidates.md` gateway row moves from *"remains to be tested"* to tested-with-versions; manual gains a gateway field-guide link. |

## 7. Success Metric

From `docs/stakeholders.md`: a gateway/platform engineer who has never seen Signet configures their existing gateway so that an agent **holding no private keys** runs the full loop—discovery, owner approval, SSE resume, revocation—through the gateway and gets a green matrix, demonstrating that **any** conforming gateway can be the cryptographic chokepoint in front of Signet callers without Signet- or gateway-specific code changes.
