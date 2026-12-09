# Proposal: Developer Field Guides — Real Wallets, Real Providers, Across Machines

> **Status:** Partially delivered · Guides and helper scripts (`expose-check.py`, `field_call.py`, `gateway-check.py`) shipped on `main` (PRs #15 / #19) and integrated into the manual sidebar · Outstanding: Gate 1 tunnel evidence, Gate 2 outside-developer pass, Gate 3 Stripe Test-Mode live run  
> **Related:** [Stakeholders](../stakeholders.md) · [App developers guide](../manual/app-developers/first-call.md) · [Wallet owners guide](../manual/wallet-owners/run-a-wallet.md) · [Manifest packs guide](../operations/manifest-packs.md) · [Wallet policies](../manual/wallet-owners/policies.md) · [Python SDK](../../sdk/python/README.md) · Interoperability research · [ADR-0013](../decisions/0013-python-sdk-and-a2a-interoperability.md) · [ADR-0014](../decisions/0014-manifest-pack-installation.md)

---

## 1. Problem: Every Public Walkthrough Stops at `resource 7`

The manual's app-developer and wallet-owner guides are accurate but terminate in a **loopback fixture**: `examples/sdk_fixture.rs` serving a synthetic `demo.resource.status.v1` counter over `127.0.0.1`. An outside developer finishing `docs/manual/source-walkthroughs.md` still cannot answer:

1. *How do I put my wallet on the internet so another machine's agent can reach it?*
2. *What does a real call to GitHub/Linear/Stripe look like end-to-end, with real OAuth and real Rego policies?*

Until both are answered, `docs/stakeholders.md`'s success test—*"an outside developer runs it with their own account"*—cannot be evaluated.

## 2. Decision: Two Runnable Field Guide Tracks Shipped Under `docs/manual/field-guides/`

All guides are **runnable, versioned Markdown + scripts** (not marketing pages), each with a teardown, and each wired into the manual sidebar alongside `source-walkthroughs.md`.

### Track A — Expose a wallet across machines (the 5-minute public tunnel recipe)

A wallet on a laptop/home server must be reachable by an agent running elsewhere: public `did.jsonl`, signed `agent-card.json`, and `/a2a` over HTTPS—while `:8091` stays loopback-only.

Deliverables:
1. **`field-guides/expose-wallet.md`** — three supported exposure paths with exact commands and verification steps:
   - **Cloudflare Tunnel** (`cloudflared tunnel --url http://127.0.0.1:8090`) → `signet-core serve --public-url https://<tunnel>.trycloudflare.com --allowed-host <tunnel-host>,127.0.0.1:8090`.
   - **Tailscale Funnel** (`tailscale funnel 8090`) with a stable tailnet node name.
   - **Bring-your-own reverse proxy** (nginx/Caddy TLS termination → `127.0.0.1:8090`), including required proxy headers and the `Host` allowlist gotcha.
2. **Publishing the DID history** on the same origin (or any static HTTPS host) so `did:webvh` resolution works, plus the offline `--history-dir` mirror alternative.
3. **Verification checklist:** `signet-core inspect-discovery-peer --wallet <did> --endpoint <url>/a2a` from a *second machine*, then one real signed `GetExtendedAgentCard`.
4. **A companion script (`scripts/expose-check.py`)** that runs the checklist and prints pass/fail per requirement (reachable, history valid, card signature valid, endpoint matches DID document).

> **`--allowed-host` gotcha:** do **not** include the port for standard HTTPS. Browsers and HTTP clients send `Host: <host>` without `:443`, so `--allowed-host <tunnel-host>:443` rejects every request with `403 disallowed Host header`. Use `--allowed-host <tunnel-host>,127.0.0.1:8090` (a port suffix is only correct for non-default ports such as `127.0.0.1:8090`).

### Track B — Real-provider walkthroughs (GitHub, Linear, Stripe Test Mode)

Three end-to-end guides, each following the same skeleton so skills transfer: **provision provider credential → install pack → connect account → pair agent → list (or explicitly invoke) operation → approve → invoke → revoke → verify 403.**

| Guide | Provider & pack | Distinct capability proven | Policy shown |
|---|---|---|---|
| `field-guides/github-issues.md` | Existing `tests/fixtures/packs/github/github.issue.read.v1.json` + `comment.v1` (bearer PAT) | Real REST read + write with `target_matchers` pinning `owner/repo/issue`; comment write requires owner approval | Rego: *"comments require step-up outside 09:00–17:00 UTC"* |
| `field-guides/linear-issues.md` | Existing `packs/linear/` pack + `packs/linear/pack.json` (OAuth 2.1 PKCE via `POST /api/v1/oauth/start`) | Real OAuth-backed **outbound MCP Streamable HTTP** with session negotiation; create → use returned `id` → approved read | Rego: *"`agent_labels.role == 'reader'` may only read"* |
| `field-guides/stripe-refunds.md` | Existing `tests/fixtures/packs/stripe/stripe.refund.create.v1.json` (Stripe Test Mode `sk_test_…`) | Irreversible money movement with preflight GET + idempotency key + cumulative `budget_max`; prompt-injection attempt blocked | Rego: *"deny refunds over `max_budget_amount`; step up above 2500 cents"* |

> **Discovery eligibility note (Stripe):** because `stripe.refund.create.v1` declares a literal `reason` enum in its `input_schema`, `discovery::safe_schema` marks it **not** `discovery_safe`—`PUT /api/v1/agents/{did}/operation-listings` rejects it and `GetExtendedAgentCard` never advertises it. The Stripe guide therefore invokes the operation **explicitly** (`op: "stripe.refund.create.v1"` with a `grant_id`) rather than through discovery, and teaches that distinction as part of the walkthrough.

> **Pack installation note (GitHub & Stripe):** `tests/fixtures/packs/github/` and `tests/fixtures/packs/stripe/` do not yet ship a `pack.json`; those guides install the checked-in manifests individually (`signet-core --dir "$wallet" manifest add <file>`), while the Linear guide installs via `pack add packs/linear --allow-unsigned`. Building a signed local pack with `signet-import publish` is shown once in `source-walkthroughs.md`.

Each guide includes:
- Exact commands from a fresh wallet (`init` → `pack add` → `account add`/`oauth/start` → `serve`).
- A minimal Python driver (`signet-client`) runnable on a **second machine** against the Track A tunnel, with deterministic `request_id` handling and `TaskOutcome` handling including `outcome_unknown`.
- A **failure appendix**: intentionally denied requests (wrong repo, over-budget refund, revoked grant, after-hours policy) with the exact HTTP status, JSON-RPC code, and `reason_code` the developer should observe.
- Estimated cost/risk notes (Stripe Test Mode charges nothing; GitHub PAT scoped read/write to one repo).

## 3. Non-Goals

- **No new engine features.** Anything a guide discovers missing (e.g., an OAuth issuer quirk, a missing manifest field) files an engine issue rather than expanding this proposal.
- **No hosted service.** Guides use the developer's own tunnel/host; a managed wallet offering is out of scope.
- **No third-party gateway.** Putting an *external* agent gateway (e.g., Affinidi) in the path is deliberately **split into its own proposal** (`external-gateway-interop`) so direct-call failures aren't confounded with gateway serialization issues; the gateway track builds on these guides once merged.

## 4. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — Tunnel guide** | Track A on Cloudflare Tunnel + Tailscale Funnel + one reverse proxy. | From a clean second machine: `expose-check.py` passes, agent completes `GetExtendedAgentCard` + one approved invocation over the public URL; `:8091` confirmed unreachable externally. |
| **Gate 2 — GitHub & Linear guides** | Both guides executable start-to-finish by an author other than the guide writer. | Outside-developer test per `docs/stakeholders.md`: complete with own accounts, no help; record friction points and update guides. |
| **Gate 3 — Stripe Test Mode guide** | Refund guide including over-budget denial and `outcome_unknown` reconciliation drill. | Live Test-Mode run: approved refund appears in Stripe dashboard; injected over-ceiling refund returns `403` with policy `reason_code`; zero real charges. |
| **Gate 4 — Manual integration** | Sidebar entry, links from `docs/manual/app-developers/*` and `wallet-owners/run-a-wallet.md`; guides pinned to a Signet release tag. | `npm run build` link-check passes; each guide carries a "Tested against Signet vX.Y" banner. |

## 5. Success Metric

An outside developer with **no prior Signet knowledge**, on two machines and their own GitHub/Linear/Stripe accounts, completes at least one Track B guide end-to-end—including one deliberate denial—and can explain who approved what, where the provider credential lives, and what revocation did. That is the observable from `docs/stakeholders.md` that the ecosystem (not just the engine) works.
