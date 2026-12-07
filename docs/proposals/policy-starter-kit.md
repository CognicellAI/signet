# Proposal: Policy Starter Library & Dry-Run Simulator (`signet-core policy test`)

> **Status:** Proposed · 6 December 2026  
> **Related:** [Wallet policies guide](../manual/wallet-owners/policies.md) · [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md) · [Owner companion proposal](owner-companion.md) · [ADR-0008](../decisions/0008-wallet-security-observability.md)

---

## 1. Problem: `ADR-0010` Ships an Engine, Not an Authoring Experience

Signet now evaluates OPA Rego (`RegorusPdp`) by default with fail-closed semantics, but the owner experience has two gaps:

1. **Cold-start authoring:** `docs/manual/wallet-owners/policies.md` shows one example (`outside_office_hours`). Owners must hand-write Rego against an `input.*` schema they can't inspect interactively, and a mistake fails closed *at request time*—discovered by a blocked agent, not by the author.
2. **No dry-run:** `POST /api/v1/policies` compiles the module (syntax + unsafe-builtins + entrypoint checks) but cannot answer *"what would this rule do to this request?"* before it is live.

## 2. Decision

### 2.1 A reviewed, versioned Starter Policy Library (`policies/library/`)

Ship a curated set of tested Rego templates **in-repo**, each self-documenting and covered by unit tests against recorded `PdpInput` fixtures:

| Template file | Guardrail | Key `input.*` fields used |
|---|---|---|
| `office-hours.rego` | `step_up` outside `09:00–17:00` on weekdays (UTC), with `max_approval_ttl_secs` | `context.hour_utc`, `context.weekday_utc` |
| `weekend-freeze.rego` | `deny` all operations on Saturday/Sunday | `context.weekday_utc` |
| `amount-step-up.rego` | `step_up` when `resource.budget_amount > threshold`; deny above a hard ceiling | `resource.budget_amount` |
| `origin-allowlist.rego` | `deny` unless `subject.app_origin` is in an allowlist | `subject.app_origin` |
| `label-guardrails.rego` | Compose rules over `wallet_labels` / `agent_labels` (e.g., `environment == "production"` requires approval for writes) | `context.wallet_labels`, `context.agent_labels`, `action.phase` |
| `incident-kill-switch.rego` | `deny` everything while a label/flag is set (reversible alternative to revoking grants) | `context.wallet_labels.incident` |
| `ttl-clamp.rego` | `allow` with `max_ttl_secs` narrowing for `TargetEnforced` artifacts | `action.enforcement_boundary` |
| `write-approval.rego` | `step_up` for mutating phases (`request_grant` / destructive ops) regardless of standing grant | `action.phase`, `action.op` |

Each template header documents: intent, the obligations it emits, the labels it expects, and its test fixtures. Owners install them verbatim or copy-and-tune—establishing the pattern that **policies are reviewed artifacts, not improvisation**.

### 2.2 Dry-run simulator: `signet-core policy test` + `POST /api/v1/policies/simulate`

A pure-evaluation harness (no grants, no tasks, no provider calls, no state mutation) that answers *"what would my policies do?"*:

```sh
# Evaluate installed (or candidate) policies against a sample input file
signet-core --dir "$wallet" policy test \
  --input sample-input.json \
  --policy candidate.rego          # optional: evaluate a draft not yet installed

# Generate a realistic sample PdpInput to edit
signet-core --dir "$wallet" policy sample --op github.issue.comment.v1 > sample-input.json
```

```sh
curl -X POST http://127.0.0.1:8091/api/v1/policies/simulate \
  -H "Authorization: Bearer $owner_token" \
  -d '{"policy_source": "package signet.policy\n...", "input": { ... }}'
# → {"verdict":"step_up","reason_code":"outside_office_hours",
#    "obligations":{"max_approval_ttl_secs":120},"evaluations":[ ...per-module trace... ]}
```

**Semantics & guardrails:**
- Reuses `PolicyEvaluation::check` composition exactly (builtin default rule → each enabled module → optional AuthZEN stubbed/mocked) so simulation **cannot diverge** from enforcement. Remote AuthZEN is never called during simulation; its slot reports `authzen_skipped_in_simulation`.
- `--policy FILE` / `policy_source` evaluates a **draft module** in place of (or alongside) installed ones; draft modules are compiled with the same `MAX_POLICY_BYTES` / unsafe-builtin / entrypoint checks as install.
- Response includes per-module `evaluations` (`policy_id`, `policy_revision`, `verdict`, `reason_code`, `obligations`) so authors see *which* rule produced the outcome—the same provenance `ADR-0008` emits in production.
- Loopback + bearer + Host guards identical to `POST /api/v1/policies`; evaluation runs with the same RVM instruction/depth/timer caps so hostile inputs can't wedge the wallet.

## 3. Non-Goals

- **No visual policy builder** in this proposal (the Owner Companion's Rego editor consumes the simulator's response; a form-based builder can come later).
- **No policy distribution/registry**—templates ship in-repo with Signet releases; a community policy registry is a separate future proposal.
- **No new policy language or DSL**—Rego only, per `ADR-0010`'s standards-first decision.

## 4. Delivery & Acceptance Gates

| Gate | Scope | Verification |
|---|---|---|
| **Gate 1 — Starter library** | 8 templates under `policies/library/` + fixture unit tests. | Each template's tests assert expected `verdict`/`obligations` across boundary inputs (on-hour/off-hour, weekend, over-amount, missing label, incident flag). |
| **Gate 2 — Simulator CLI** | `policy test` / `policy sample` against a live wallet store. | Round-trip: install `office-hours.rego`, simulate an 18:00 UTC input → `step_up` + obligations; simulate 10:00 → `allow`; simulate with `--policy` draft override → draft verdict without installing. |
| **Gate 3 — `:8091` simulate route** | `POST /api/v1/policies/simulate` with identical semantics + per-module trace. | Route tests: auth/Host guards, draft-module compile failures return the compile error, evaluation failure surfaces `rego_evaluation_failed`, and no SQLite/policy state changes occur. |
| **Gate 4 — Manual + Owner Companion integration** | `docs/manual/wallet-owners/policies.md` gains a "Test before you install" section with the library index; Owner Companion Rego editor shows simulate output. | Fresh-owner test: author a variant of `amount-step-up.rego`, simulate two inputs, install, and observe the live decision match the simulation. |

## 5. Success Metric

An owner with **zero Rego experience** picks a template, tunes one constant (threshold or hour), simulates an allowed and a denied sample input, installs it, and observes the next real agent call behave exactly as simulated—with the simulation's verdict and `reason_code` matching the production `pdp.evaluated` event.
