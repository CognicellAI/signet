# Proposal: Standalone Owner Companion (`signet-owner` SDK, Owner Web UI, and Approve CLI)

> **Status:** Proposed · 6 December 2026  
> **Related:** [Stakeholders](../stakeholders.md) · [Wallet owners guide](../manual/wallet-owners/first-grant.md) · [Owner Control API reference](../manual/reference/owner-api.md) · [Wallet policies](../manual/wallet-owners/policies.md) · [Connector packs guide](../operations/connector-packs.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md) · [ADR-0014](../decisions/0014-connector-pack-installation.md)

---

## 1. Problem: The Owner Journey Still Ends at `curl`

The Signet engine (`main`) is feature-complete for owners—packs, OAuth 2.1 PKCE, Rego/AuthZEN policies, grants, approvals, revocation, and SSE events—yet the only owner interfaces today are:

1. **Raw `curl` against loopback `:8091`** (documented throughout `docs/manual/wallet-owners/` and `docs/manual/reference/owner-api.md`), or
2. **`examples/finbrief/web.py`**—a demo-coupled app that hardcodes FinBrief accounts, fixture CSVs, and a single provider, and explicitly is not a product.

This is now the **single largest ecosystem gap** in `docs/stakeholders.md`: a first-time wallet owner cannot complete the manual's core journey (*"Give an agent limited access"*) without reading API reference tables. It also blocks the upcoming explainer video, which needs clean current Owner UI screens instead of terminal windows.

## 2. Decision: Three Owner-Facing Artifacts, One Trust Boundary

Ship a **`signet-owner` Python package** (typed Owner Control API client + SSE consumer) with two thin reference frontends built on it. All three are **consumers of `:8091` only**—zero new wallet authority, zero engine changes required (every endpoint already exists, including live `POST /api/v1/packs`).

| Artifact | Audience | Form |
|---|---|---|
| **`signet-owner`** (PyPI) | Developers building custom owner clients, approval bots, and mobile companions | Typed async client: `OwnerClient` (bearer + Host/CSRF-safe), `connect()`, `install_pack()`, `put_listings()`, `approve()`, `revoke()`, plus `async for event in client.events()` (SSE with reconnect + `Last-Event-ID`). |
| **Signet Owner Web UI** (reference app, served from the wallet host) | Wallet owners and operators | Single-binary-served static SPA (`signet-core serve --owner-ui ./dist`, or `python -m signet_owner.web --token ...`): Connect confirm, account OAuth, pack install, discovery listings, Rego/AuthZEN settings, grant/task approval inbox. |
| **`signet-approve` CLI / TUI** | Terminal-first operators and headless servers | One-command binary: `signet-approve watch` streams `/api/v1/events` and renders approve/narrow/deny prompts inline; `signet-approve grant list/revoke`, `pack add`, `policy put`. |

### Scope guardrails (what this proposal deliberately does *not* do)
- **No new trust surface:** the UI/CLI binds to loopback like `:8091` itself; remote access remains the operator's reverse-proxy decision (out of scope, documented only).
- **No wallet-key custody in the UI:** the companion never sees `wallet.age` or passphrases; it holds only the ephemeral `owner.token`.
- **No FinBrief changes:** `examples/finbrief/` remains as-is; the companion is a separate, reusable app.

## 3. Owner Web UI: Screens & Flows

Each screen maps 1:1 to existing `:8091` endpoints (see `docs/manual/reference/owner-api.md`):

1. **Wallet dashboard** — `GET /wallet`, `GET /api/v1/events` (live SSE feed of task/policy/connect events), `GET /api/v1/events/recent` timeline.
2. **Connect an agent** — paste/scan the app's Connect payload → `POST /connect/inspect` (show verified `app_origin`, `agent_did`, `account_label`, pre-rotation & portable posture) → explicit Confirm (`POST /connect/confirm`) → hand back `connect_proof`.
3. **Accounts & OAuth** — `GET /accounts`, `POST /oauth/start` (open `authorization_url`), `DELETE /accounts/{handle}` with linked-grant warning.
4. **Connector packs** — `GET /packs`, drop-in bundle install (`POST /packs`, `expected_publisher` / `allow_unsigned`), per-pack receipt + operation list, `MAX_MANIFESTS`/`MAX_OPERATIONS` headroom.
5. **Agents & discovery listings** — `GET /agents`, `GET/PUT /agents/{did}/operation-listings` with `discovery_safe`-aware operation picker.
6. **Grants** — `GET /grants` with usage/budget/expiry bars, one-click `POST /grants/{id}/revoke`.
7. **Approvals inbox (primary screen)** — live `TASK_STATE_AUTH_REQUIRED` cards showing `op`, `target_ref`, requester DID/`app_origin`, requested `limit_calls`/`budget_max`/`expires_in`; **Approve / Narrow (edit limits inline) / Deny** via `POST /tasks/{id}/approve` / `deny`.
8. **Policies** — `GET/POST/DELETE /api/v1/policies` with a Rego editor (syntax check feedback from install errors), `wallet_labels` / `agent_labels` editors, and AuthZEN `pdp_mode`/`pdp_url` configuration.
9. **Backup & migration helpers** — guided `export`/`restore --handoff`/`migrate-service`/`migrate-domain` runbooks (shelling to the stopped-wallet CLI with explicit confirmations).

### UX invariants (security-critical)
- **Approval cards must render** the parsed `target_ref`/`summarize_args` output, requester identity, and exact requested bounds—never raw JSON blobs.
- **Destructive actions require typed confirmation** (revoke grant, disconnect agent, delete account/policy).
- **Session handling:** the owner enters `owner.token` once per browser session (kept in `sessionStorage`, never persisted); every request re-attaches it; `Cache-Control: no-store` everywhere.
- **No cross-origin writes:** the UI is served from the wallet host (same-origin to `:8091`) or explicitly configured with the wallet origin; CSRF posture matches `:8091`'s existing `Host`/`Sec-Fetch-Site` guards.

## 4. `signet-approve` CLI/TUI Sketch

```text
$ signet-approve watch --dir ~/.signet/wallet
● watching 127.0.0.1:8091 (owner token from wallet dir)

AUTH REQUIRED  tsk_01J9…  github.issue.comment.v1
  agent   did:webvh:Qm…:bob.example (app.origin https://helper.example)
  target  github:issue:acme/project#42
  asks    2 calls · 2500 cents · 3600s
  [a] approve as asked   [n] narrow   [d] deny   [Enter] details
```

Subcommands: `watch`, `tasks ls|approve|deny`, `grants ls|revoke`, `packs ls|add`, `policies ls|put|rm`, `listings get|set`, `accounts ls|add|rm|oauth`.

## 5. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — `signet-owner` package** | Typed `OwnerClient` + SSE stream + models for every `:8091` route; typed errors mirroring `InstallConflict` / `PolicyDenied` reasons. | Round-trip tests against a live `signet-core serve` fixture covering every route in `docs/manual/reference/owner-api.md`; SSE reconnect under collector restart. |
| **Gate 2 — Owner Web UI** | Screens 1–9 above, same-origin served, dark/light CognicellAI styling matching the manual site. | Playwright walkthrough reproducing the manual's *"Give an agent limited access"* journey end-to-end (pair → list → approve → revoke → 403) with zero terminal commands. |
| **Gate 3 — `signet-approve` CLI** | `watch` + task/grant/pack/policy/listing/account subcommands. | Scripted TTY test: approve one JIT task, narrow a second, deny a third; revoke a grant and observe the next call fail `403`. |
| **Gate 4 — Docs & packaging** | `docs/manual/wallet-owners/` updated to lead with the companion (keeping `curl` as the fallback); PyPI publish for `signet-owner`. | Fresh-machine test: `pip install signet-owner` + wallet running → full owner journey with no source checkout. |

## 6. Success Metric (from `docs/stakeholders.md`)

> *"Before approval, the owner can explain who is asking, what will happen and when access ends. They can revoke the grant and see a fresh request denied."*

A first-time owner, using only the Owner Web UI (or `signet-approve watch`), completes: install one pack → connect one OAuth account → confirm one agent pairing → approve one narrowed read → revoke → observe the next request fail `403`—in under five minutes, without opening a terminal.
