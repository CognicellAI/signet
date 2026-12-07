# Proposal: External Agent Gateway Interoperability (Agent → Gateway → Signet)

> **Status:** Proposed · 6 December 2026  
> **Related:** [Developer field guides](developer-field-guides.md) · [Interoperability candidates](../research/interoperability-candidates.md) · [Governed outbound A2A architecture](governed-outbound-a2a-architecture.md) · [Python SDK](../../sdk/python/README.md) · [A2A 1.0 wire contract](../contracts/a2a-v1.md) · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md)

---

## 1. Problem: Signet Has Only Been Proven Behind *Our* Gateway

Every live cross-org proof to date used the Signet-ecosystem stack: KennelAMS + Agentgateway + AGS. `signet-client` deliberately ships an **`A2aTransport` seam** so an agent can sit behind *any* outbound gateway that injects the `request-proof+jwt` on egress—but no third-party gateway has ever been exercised. `docs/stakeholders.md` explicitly lists *"Runtime, identity and gateway teams"* as participants who need *"a documented way to … route to the intended wallet."*

Until one external gateway is proven, the claim *"the agent can run anywhere; any gateway works"* is architecture, not evidence.

## 2. First Candidate: Affinidi Agent Gateway (ATF)

Selected because it is the ecosystem candidate already named in `docs/research/interoperability-candidates.md`, exposes managed agent identities (`did:webvh`-aligned) and A2A routing, and its policy model is Rego-based—directly aligned with Signet's embedded `RegorusPdp`.

**Integration shape (one of two supported by the seam):**

```text
Agent runtime (signet-client)
   │  workload auth to gateway (no client-side JWS)
   ▼
Affinidi Agent Gateway  ── policy/identity enrichment ──►  signs exact forwarded bytes
   │                                                        Authorization: Bearer <request-proof+jwt>
   ▼
Signet wallet (:8090/a2a)  ── verifies did:webvh + content_sha256 ──► provider call
```

## 3. What Must Actually Be Proven (The Four Gateway Boundaries)

Passing "it routed" proves nothing. The acceptance matrix targets the four places gateways typically break Signet's contract:

| # | Boundary | Requirement | Failure signature if broken |
|---|---|---|---|
| 1 | **Discovery pass-through** | `GetExtendedAgentCard` reaches `/a2a`; the wallet-signed extended card returns to the caller unmodified (or the gateway reports the digest of the bytes it actually forwarded) so `discovery::verify_card` passes `wallet_did`, `agent_did`, `request_sha256`, and the `<= 60s` TTL binding. | `verify-discovery` fails on `request_sha256` / signature mismatch. |
| 2 | **Byte fidelity for `content_sha256`** | The gateway either forwards the agent's exact JSON-RPC bytes, or serializes anew **and** computes its proof over the final bytes it actually transmits. | `401 / -32001` (`content_sha256` mismatch). |
| 3 | **Proof injection point** | Gateway signs **after** any body enrichment (policy metadata, redaction). If it enriches *after* signing, wallet rejects. | `401 / -32001`; intermittent failures only on enriched routes. |
| 4 | **Async task semantics** | `TASK_STATE_AUTH_REQUIRED` tasks pass through: `task.id` is preserved to the caller, `GetTask` works through the gateway, `SubscribeToTask` SSE survives the hop (or the caller falls back to `GetTask` polling), and gateway timeouts exceed Signet's approval-pending window (Signet's `SendStreamingMessage` intentionally closes on `AUTH_REQUIRED`; only `SubscribeToTask` holds the stream open). | Caller loses the task; SSE truncation; gateway 504 during owner approval. |

Secondary checks: `did:webvh` identity handling (does the gateway assert its own DID? does Signet still see the *agent's* DID as `iss`?), **proof-profile compatibility** (can the gateway emit the content-bound `request-proof+jwt` Signet expects—`typ` in `{"request-proof+jwt", "ags-request-proof+jwt"}`, `purpose: "request-integrity"`, `content_sha256` over raw body—natively, or does it require a gateway processor/plugin?), multi-tenant isolation, revocation latency (revoke at wallet → next gateway-routed call fails `403`), and OTel trace propagation (`traceparent` through the hop).

## 4. Deliverables

1. **Reference configuration:** Step-by-step gateway setup (agent registration, wallet destination binding, Rego policy for wallet `target_did`, outbound proof issuance) for one Affinidi ATF surface, plus the equivalent for a *second* gateway to prove generality (candidate: `agentgateway-dev`, or Envoy `ext_authz`).
2. **`signet-client` gateway transport example:** A documented `A2aTransport` implementation for the gateway path (workload auth upstream, zero client-side JWS), including how the transport reports the **final on-wire digest** Signet will verify. For re-serializing gateways this is also required for discovery: `GetExtendedAgentCard` binds `request_sha256` over the exact forwarded bytes, so the transport must expose the digest of what the gateway actually sent for `verify-discovery` to pass.
3. **Conformance script (`tests/interop/gateway_matrix.py` or `scripts/gateway-check.py`):** Drives the four-boundary matrix against any configured gateway: discovery pass-through (including `request_sha256` binding), byte-fidelity (exact-forward vs. re-serialize+sign), approval pause/resume over `SubscribeToTask` SSE (with `GetTask`-polling fallback), revocation propagation, and trace propagation. Emits a pass/fail table suitable for CI.
4. **Findings doc:** `docs/research/affinidi-gateway-interop.md` recording pinned versions, configuration, the completed matrix, and any gateway-side limitations (e.g., SSE support, header mutation), mirroring the honesty standard of `docs/operations/acceptance.md`.

## 5. Non-Goals

- **No Signet-side gateway-specific code.** Anything requiring a change inside `signet-core` (e.g., tolerating post-signature enrichment) is a design regression to reject or an explicit, separately-proposed opt-in—not part of this interop effort.
- **No hosted/managed deployment.** The gateway runs under the participant's own account/tenant.
- **Not a bridge proposal.** Internal ingress decisions (ADR-0011) are untouched; this is purely the outbound-agent-behind-third-party-gateway path.

## 6. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — Direct baseline** | Same agent + wallet complete `docs/proposals/developer-field-guides.md` Track B **without** the gateway (per `docs/research/interoperability-candidates.md`: *"Establish a direct ADK baseline first"*). | All four boundaries pass direct; recorded as the control run. |
| **Gate 2 — Affinidi ATF path** | Gateway-configured agent completes discovery + one approved invocation + one revoked denial through the gateway. | `gateway-check.py` matrix: boundaries 1–4 pass on Affinidi; findings doc published. |
| **Gate 3 — Second gateway** | Matrix repeats on a second, structurally different gateway. | Matrix passes (or limitations documented with root cause attributed to gateway vs. Signet). |
| **Gate 4 — Docs & regression** | `A2aTransport` gateway example merged into `sdk/python`; interoperability matrix updated. | `docs/research/interoperability-candidates.md` gateway row moves from *"remains to be tested"* to tested-with-versions; manual gains a gateway field-guide link. |

## 7. Success Metric

From `docs/stakeholders.md`: a gateway/platform engineer who has never seen Signet configures their existing gateway to front an agent, runs `gateway-check.py`, and gets a green matrix—demonstrating that **any** conforming gateway can front Signet callers without Signet- or gateway-specific code changes.
