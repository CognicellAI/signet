# Proposal: Standalone Owner Companion (`signet-owner` SDK, Owner Web UI, and Approve CLI)

> **Status:** Accepted · Implemented on `main` via PR #15 (merged 7 December 2026) — `sdk/owner/` ships the `OwnerClient`, loopback web companion, and `signet-approve` CLI with client, web, CLI, and live-wallet tests (`sdk/owner/tests`); operator guide in the manual ([Wallet owners → Owner Companion](../manual/wallet-owners/owner-companion.md))  
> **Related:** [Stakeholders](../stakeholders.md) · [Wallet owners guide](../manual/wallet-owners/first-grant.md) · [Owner Control API reference](../manual/reference/owner-api.md) · [Wallet policies](../manual/wallet-owners/policies.md) · [Connector packs guide](../operations/connector-packs.md) · [ADR-0007](../decisions/0007-a2a-wallet-agent-architecture.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md) · [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md) · [ADR-0014](../decisions/0014-connector-pack-installation.md)

---

## 1. Problem: The Owner Journey Still Ends at `curl`

The Signet engine (`main`) is feature-complete for owners—packs, OAuth 2.1 PKCE, Rego/AuthZEN policies, grants, approvals, revocation, and SSE events—yet the only owner interfaces today are:

1. **Raw `curl` against loopback `:8091`** (documented throughout `docs/manual/wallet-owners/` and `docs/manual/reference/owner-api.md`), or
2. **`examples/finbrief/web.py`**—a demo-coupled app that hardcodes FinBrief accounts, fixture CSVs, and a single provider, and explicitly is not a product.

This is now the **single largest ecosystem gap** in `docs/stakeholders.md`: a first-time wallet owner cannot complete the manual's core journey (*"Give an agent limited access"*) without reading API reference tables. It also blocks the upcoming explainer video, which needs clean current Owner UI screens instead of terminal windows.

## 2. Decision: Three Owner-Facing Artifacts, One Trust Boundary

Ship a **`signet-owner` Python package** (typed Owner Control API client + SSE consumer) with two thin reference frontends built on it. All three are **consumers of `:8091` only**—zero new wallet authority and zero changes to `:8091`'s CSRF/Host guard semantics (every endpoint already exists, including live `POST /api/v1/packs`).

| Artifact | Audience | Form |
|---|---|---|
| **`signet-owner`** (PyPI) | Developers building custom owner clients, approval bots, and mobile companions | Typed async client: `OwnerClient` (server-side bearer + `Host` handling), `connect()`, `install_pack()`, `put_listings()`, `approve()`, `revoke()`, plus `async for event in client.events()` (SSE with reconnect + reconcile via `GET /tasks` / `GET /events/recent`). |
| **Signet Owner Web UI** (reference app, loopback Backend-for-Frontend) | Wallet owners and operators | `python -m signet_owner.web` serves the UI on its own loopback port and proxies `/api/v1/*` server-side to `127.0.0.1:8091` (the browser never sees `owner.token` and never sends `Origin` to `:8091`): Connect confirm, account OAuth, pack install, discovery listings, Rego/AuthZEN settings, grant/task approval inbox. |
| **`signet-approve` CLI / TUI** | Terminal-first operators and headless servers | One-command binary: `signet-approve watch` streams `/api/v1/events` and renders approve/narrow/deny prompts inline; `signet-approve grant list/revoke`, `pack add`, `policy put`. |

### Why a Backend-for-Frontend (BFF) instead of a browser SPA
`:8091`'s CSRF posture (`src/owner.rs` `browser_headers_safe`) **rejects every request carrying an `Origin` header** and any `Sec-Fetch-Site` other than `none`—and browsers always attach `Origin` to same-origin `fetch` mutations. That is intentional: it makes `:8091` unreachable from any browser page. Therefore the Owner Web UI must be a **loopback BFF** (the same architecture proven by `examples/finbrief/web.py`):
- The browser talks only to the BFF's own loopback port, authenticated by a short-lived session cookie + CSRF token issued by the BFF.
- The BFF holds `owner.token` server-side (read from the wallet directory or entered once per BFF process) and performs all `:8091` calls via `OwnerClient`—so `owner.token` never reaches any browser.
- The BFF calls `:8091` from the wallet host. The Owner API provides the adapter’s approval summary and discovery eligibility to the BFF, and validates the owner’s approval against the kind of grant.

### Scope guardrails (what this proposal deliberately does *not* do)
- **No new trust surface:** the UI/CLI bind to loopback like `:8091` itself; remote access remains the operator's reverse-proxy decision (out of scope, documented only).
- **No wallet-key custody in the UI:** the companion never sees `wallet.age` or passphrases; it holds only the ephemeral `owner.token`.
- **No engine changes:** no `--owner-ui` flag on `signet-core` (the headless, no-HTML guarantee in `src/owner.rs` is preserved); the BFF ships in the `signet-owner` package.
- **No FinBrief changes:** `examples/finbrief/` remains as-is; the companion is a separate, reusable app.

## 3. Owner Web UI: Screens & Flows

Each screen maps 1:1 to existing `:8091` endpoints (see `docs/manual/reference/owner-api.md`):

1. **Wallet dashboard** — `GET /wallet`, live event feed via `GET /api/v1/events` (SSE `WalletEvent` stream: `auth_required`, `task_updated`, …) with **reconcile-on-reconnect** against `GET /api/v1/tasks` and `GET /api/v1/events/recent` (the SSE stream carries no event IDs, so missed-connection recovery is poll-based), plus a bounded `GET /api/v1/events/recent` timeline.
2. **Connect an agent** — paste/scan the app's Connect payload → `POST /connect/inspect` (show verified `app_origin`, `agent_did`, `account_label`, pre-rotation & portable posture) → explicit Confirm (`POST /connect/confirm`) → hand back `connect_proof`.
3. **Accounts & OAuth** — `GET /accounts`, `POST /oauth/start` (open `authorization_url`), `DELETE /accounts/{handle}` with linked-grant warning.
4. **Connector packs** — `GET /packs`, drop-in bundle install (`POST /packs`, `expected_publisher` / `allow_unsigned`), per-pack receipt + operation list, `MAX_MANIFESTS`/`MAX_OPERATIONS` headroom.
5. **Agents & discovery listings** — `GET /agents`, `GET/PUT /agents/{did}/operation-listings` with an operation picker that reads each operation’s `discovery_eligible` flag from `GET /wallet`.
6. **Grants** — `GET /grants` with usage/budget/expiry bars, one-click `POST /grants/{id}/revoke`.
7. **Approvals inbox (primary screen)** — live `TASK_STATE_AUTH_REQUIRED` cards show the action summary, target, requester DID and origin, and applicable limits. The owner can approve, narrow, or deny a new grant. For step-up on an existing grant the owner can approve or deny the invocation under its current limits.
8. **Policies** — `GET/POST/DELETE /api/v1/policies` with a Rego editor (syntax check feedback from install errors), `wallet_labels` / `agent_labels` editors, and AuthZEN `pdp_mode`/`pdp_url` configuration.
9. **Backup & migration runbook** — copy-pasteable `signet-core export` / `restore --handoff` / `migrate-service` / `migrate-domain` command sequences (these require a stopped wallet and the wallet passphrase, so the UI guides the owner through them in a terminal rather than executing them itself).

### UX invariants (security-critical)
- **Approval cards must render** the parsed `target_ref`/`summarize_args` output, requester identity, and exact requested bounds—never raw JSON blobs. Join `GET /api/v1/tasks` with `GET /api/v1/agents` (by `iss`) to display `app_origin` / `account_label`, since task rows do not carry them.
- **Destructive actions require typed confirmation** (revoke grant, disconnect agent, delete account/policy).
- **Session handling:** the BFF issues the browser a short-lived session cookie + CSRF token; `owner.token` stays server-side; `Cache-Control: no-store` on every UI response.
- **No browser-to-`:8091` traffic:** all `:8091` calls originate from the BFF process (no `Origin` header), preserving `:8091`'s existing CSRF guards unchanged.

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
| **Gate 1 — `signet-owner` package** | Typed `OwnerClient` + SSE stream + models for every `:8091` route; typed errors mirroring `InstallConflict` / `PolicyDenied` reasons. | Round-trip tests against a live `signet-core serve` fixture covering every route in `docs/manual/reference/owner-api.md`; SSE reconnect + task/event reconciliation across a wallet restart. |
| **Gate 2 — Owner Web UI** | Screens 1–9 above as a loopback BFF, dark/light CognicellAI styling matching the manual site. | Playwright walkthrough reproducing the manual's *"Give an agent limited access"* journey end-to-end (pair → list → approve → revoke → 403) with zero terminal commands. |
| **Gate 3 — `signet-approve` CLI** | `watch` + task/grant/pack/policy/listing/account subcommands. | Scripted TTY test: approve one JIT task, narrow a second, deny a third; revoke a grant and observe the next call fail `403`. |
| **Gate 4 — Docs & packaging** | Owner manual, published `signet-owner` distribution with optional browser dependencies. | On a fresh machine with a running wallet, install `signet-owner[web]` from PyPI and complete the browser journey. The base `signet-owner` install covers the SDK and CLI. PyPI publication and this public-index check are pending. |

## 6. Success Metric (from `docs/stakeholders.md`)

> *"Before approval, the owner can explain who is asking, what will happen and when access ends. They can revoke the grant and see a fresh request denied."*

A first-time owner, using only the Owner Web UI (or `signet-approve watch`), completes: install one pack → connect one OAuth account → confirm one agent pairing → approve one narrowed read → revoke → observe the next request fail `403`—in under five minutes, without opening a terminal.
