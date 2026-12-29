# Proposal 33 · One Signet CLI and a shared local owner experience

**Closed · Slices 33.1–33.7 · 29 December 2026**

[Owner Companion](owner-companion.md) · [Delegated use](../../delegated-use.md) · [Cedar decision point](../decisions/0019-authoritative-pdp.md)

## Decision

Adopt one public command grammar, named wallet profiles and a shared owner workflow for the CLI and local web companion. Start with a complete Stripe sandbox delegation. An owner should be able to switch interfaces halfway through, understand the same limits and revoke access from either one.

The local implementation passed the disposable-wallet checks below. See the [CLI walkthrough](../manual/reference/cli.md#unified-owner-cli), [owner API](../manual/reference/owner-api.md) and [companion](../../sdk/owner/README.md). The design below remains the acceptance target.

### Implementation boundaries

- Select a running wallet by profile or directory. For browser-led creation and explicit unlock, use the [setup launcher](../../sdk/owner/README.md#create-a-wallet-from-the-browser) with a directory selected at launch. Profiles store a directory, expected DID after creation, fixed registry origin and terminal display preference.
- Install reviewed, nonconflicting bundles on a running wallet. Every provider operation comes from a pack. Conflicting operation digests are rejected even offline. Pair and list by DID. Keep host installation outside Signet and the bridge.
- The CLI grant guide and companion use wallet-authored drafts. The independent confirmation requirement applies once an authorization approver is enrolled. Protect enrollment and owner credentials separately.
- Exercise the synthetic provider, signed authorization and owner journeys in [wallet tests](../../tests/support/bridge.rs), [CLI tests](../../tests/owner_cli.rs) and [companion tests](../../sdk/owner/tests/test_live.py). The browser test compares CLI and GUI preparation and simulation with the same identity, draft and scenario time. Proposal 34 covers independent enrollment protection.

**Acceptance bar.** Starting with an installed Signet, a compatible caller and a funded sandbox charge, a new owner completes the journey without writing a script, editing JSON or Cedar, copying a review digest, opening a token file or installing a separate approval CLI. An operator can repeat the same configuration from a reviewed file. Both paths leave the same evidence in Signet.

### Provider boundary

New wallets have no provider operations. Signet Registry packs own service identifiers, origins, operation IDs, schemas, request mappings, preflight, response projection, example arguments and approval disclosure fields. Core supplies generic transports, custody and authorization. No provider defaults or native fallback are permitted. The CLI and GUI read the installed contract. Account verification, environment badges and mode checks are removed. The owner checks the provider console independently before using a sandbox.

### Sandbox acceptance on 29 December 2026

At `6499320` with Stripe pack v3, the Owner Companion published both attachment-only revisions, simulated the proposed grant and issued it for one USD 100 sandbox charge. The paired caller used `signet invoke` with the explicit grant. The owner approved the USD 30 step-up in the GUI.

| Request (USD) | Wallet result | Calls used | Total spent (USD) |
|---:|---|---:|---:|
| 51 | policy_denied | 0 | 0 |
| 25 | Completed | 1 | 25 |
| 30 | Completed after approval | 2 | 55 |
| 21 | grant_budget_exceeded | 2 | 55 |
| 20 | Completed, grant exhausted | 3 | 75 |

The Stripe test dashboard independently showed exactly three successful refunds of USD 25, 30 and 20, totaling USD 75. This verifies the final provider state. Intermediate balances came from wallet accounting.

The companion session expired before GUI revocation. The CLI revoked a separate, unexpired grant pinned to a synthetic charge with one call and one cent still available. A fresh signed invocation returned a denial recorded as `grant_revoked` in wallet activity. Calls used and spend remained zero. The original grant stayed exhausted.

After signing back in, the owner companion issued a separate one-call, one-cent grant for a synthetic charge. The card showed Active with zero usage. Typing the exact ID and selecting Revoke grant changed the status to Revoked before expiry. A fresh signed caller request matched the target and amount. Both policy evaluation and A2A recorded `grant_revoked`. Usage remained zero.

### Closeout fixes

During acceptance, the caller CLI reported a generic RPC error on denial and revoked cards showed unused allowance. The CLI now reports `policy_denied` with exit 5 and the request ID. Owners use `signet activity list --request-id ID` for the specific reason. The public A2A response stays unchanged. Inactive cards keep historical usage and mark both remaining amounts unavailable. Regression tests cover a signed denial after revocation, owner event filtering and active, expired, exhausted and revoked cards.

### Earlier local testing

Synthetic provider tests exercised owner denial, amount boundaries, wrong charge and wrong currency. These checks complement the sandbox sequence. They do not establish that every negative case ran against Stripe.

## Why this work

In the Stripe JIT run, the owner denied one request and approved another. The wallet reported a successful refund. The standing grant exercise required two Cedar sources, a helper or a JSON draft, exact revision references, cents conversion and multiple tools. The disposable rehearsal covered simulation and issuance. The original rehearsal did not verify live enforcement. See the sandbox record above.

The original Rust CLI separated offline account commands, running-wallet management under `signet owner` and local policy evaluation. The Python companion already has a web UI, an owner SDK and `signet-approve`. Owners have to know which implementation handles each step. Replace superseded commands as each capability moves.

Baseline reviewed at Signet `af595c9` and Cloud’s Signet pin `deefe2f`. The [owner routes](../../src/owner.rs) already support describe, validate, prepare, simulate and confirm. The [bridge](../../src/owner/bridge.rs) has a separate allowlist. The Cloud interface audit cites an older revision. Recheck the pin before implementation. No Cloud contract or pin change is proposed.

## 1. Command contract

Use the [CLI reference](../manual/reference/cli.md) for exact syntax. Use `signet <singular-resource> <verb>`. Keep `signet configure` as the first-run shortcut. Use stable identifiers in files and automation. Accept friendly names interactively when they resolve uniquely. Display the resolved identity before a consequential change.

| Resource | Local, wallet stopped | Available stopped or running | Requires running wallet |
|---|---|---|---|
| configure | | list-profiles, get, set, history, clear-history | |
| wallet | create, start | status (mark unavailable fields) | |
| pack | | search (registry network access) | install, list, describe |
| account | | | connect, list, describe |
| agent | | | pair, list, describe, listing set, listing list |
| policy | | | create, list, describe, validate, simulate |
| grant | | | create, list, describe, authority, clone, renew, template, simulate, rebind, revoke |
| approval | | | list, describe, watch, approve, deny |
| activity | | | list, describe |
| authorization files | | | validate, plan, apply |

This is the guided surface. Keep distinct offline recovery and signing functions. Wallet status includes the active identity. Caller setup belongs to the caller distribution.

A policy change creates a revision. Rebinding a grant requires a fresh review of the full effective authority. Avoid attach/detach shortcuts that conceal replacement or widening. Pairing, listing and granting remain separate decisions. Removing a listing does not revoke a grant.

### Profiles and output

Borrow [named profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html), [auto-prompt](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-parameters-prompting.html) and [input skeletons](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-skeleton.html) from AWS CLI. Keep Signet resource names short. Prioritize guided completion and readable review over generic query support.

- Resolve explicit --profile, then SIGNET_PROFILE, then the configured default. An unknown profile fails. Never silently select another wallet. Store wallet location, expected DID after initialization, registry and display preferences. Exclude credentials, tokens and signing keys. Show profile, wallet DID and account on every review. Default to the wallet-local Unix socket described in §6. Refuse redirects. The authenticated wallet lookup is a post-connection consistency check. Stop on mismatch. A public agent card cannot authenticate a separate owner listener. Defer arbitrary endpoint overrides.
- In a terminal, guide missing fields for creation commands. --cli-auto-prompt requests the full guide. --no-cli-auto-prompt disables questions. Noninteractive runs never prompt, guess missing limits or treat a missing confirmation as consent.
- Default to a table for interactive reads and versioned JSON for pipes. Support --output json or table explicitly. Write diagnostics to stderr. Keep stdout parseable. Use stable error codes and nonzero exit status for invalid input, unavailable wallet, stale review, denial and unknown outcome. A successful simulation that predicts denial returns success with decision=deny.
- Start with --cli-input-json file://… or stdin and --generate-cli-skeleton json-input. Reject conflicting flags and file fields, unknown fields and ambiguous amounts. Skeletons contain placeholders and no secrets. Add YAML, --query, completion and paging after the JSON contract stabilizes.
- Provide contextual --help with examples, required authority, side effects and recovery. Debug logs must omit sensitive inputs and raw provider responses.

## 2. The first journey

Run these commands in a terminal, one decision at a time. The corresponding GUI starts with the directory selected at launch and offers the same steps from the account or agent page.

```sh
signet configure --profile development
export SIGNET_PROFILE=development
signet wallet create --development
signet pack search stripe
# Use the reviewed version 3 bundle on a fresh profile.
signet pack add-development example/stripe --version 3 --bundle "$BUNDLE" --confirm-sha256 REVIEWED_SHA256
signet wallet start  # foreground, leave running

# Second terminal, after the caller prepares a signed Connect request
export SIGNET_PROFILE=development
signet account connect stripe --name stripe-test
signet agent pair --request connect.json
signet agent listing list CALLER_DID
signet agent listing set CALLER_DID stripe.refund.create.v1
signet grant create --cli-auto-prompt
signet approval watch
signet activity list
```

1. Configure a new local wallet or select an existing one. Skip creation for an existing wallet. Show the registry origin, pack version, digest, verification state and requested capabilities before installation. Require the existing explicit development exception for unsigned examples.
2. Collect credentials through protected input. Check sandbox status independently in the provider console. Confirm the paired DID separately from the caller label.
3. The caller creates and retains its own key and provides a signed Connect request (shown as connect.json). The owner inspects the DID, confirms pairing and assigns the local label refund-agent. Preview the listing separately. An optional host installer previews changes to the host configuration and reports discovery readiness. Never give a caller owner credentials.

4. Choose the charge, USD, call count, cumulative budget, expiry and approval rules. Offer existing revisions or create attachment-only policies from reviewed templates. Preview each policy write. If grant creation stops after policy publication, show saved revisions and allow resumption without duplicates.
5. Simulate boundary cases, review the exact authority and confirm. Give the owner the grant ID, remaining authority and a revoke action. Allow the owner to find the same grant from the GUI. Explain that already authorized automatic requests can execute without another wallet prompt.

### Example review shared by both interfaces

```text
Development wallet   <verified DID>
Agent                refund-agent  <paired DID>
Account              stripe-test   (owner-selected handle)
Operation            stripe.refund.create.v1  <pack version and digest>
Target               One charge <charge ID>, USD only
Automatic            $0.01 through $25.00
Owner approval       $25.01 through $50.00
Always denied        Above $50.00
Grant limits         3 calls, $75.00 cumulative, expires <absolute UTC time>
Charge cap           $75.00 including refunds made outside this grant
Attached policies    stripe-review@1, stripe-ceiling@1
Other restrictions   <wallet-wide rules, overlaps and unresolved conditions>

[Simulate]  [Edit]  [Issue grant]  [Cancel]
```

The ranges describe these templates subject to all other checks. Show exact ranges only when the wallet can substantiate them. For arbitrary Cedar, show the source, revision, warnings and individual simulation outcomes. Never infer general permission from a few passing cases. Display unbounded dimensions prominently and require the wallet’s explicit acknowledgements.

## 3. Shared implementation

### Hard boundary for integrations

Keep the engine and public owner commands independent of every agent host. Codex, OpenCode, Claude and future hosts are external integration examples. Their names, config paths, file formats, launch behavior and restart instructions belong only in optional host adapters outside the engine and owner CLI. The standalone MCP bridge translates the protocol. A separate installer can configure a host without changing that translation. A direct A2A caller needs neither component. No authorization decision may depend on a host label.

Acceptance test. Add a new host using only an external adapter. Run the same delegation with a direct caller and through the bridge. Given equivalent authenticated inputs and wallet state, decisions and accounting must match. Build and run the wallet without any host integration installed.

### One authoritative implementation

Keep the Rust CLI and Python web companion as renderers. Implement draft normalization, exact decimal conversion, template expansion, revision pinning and review facts once in a wallet-side authoring service behind Owner Control. Keep HTTP shapes in the transport layer and provider semantics in capability adapters. Extend describe, validate, prepare and simulate only where needed. Bind the normalized change and material review facts to confirmation. Clients may format values but cannot independently derive permission ranges.

| Responsibility | Authority |
|---|---|
| Labels, examples, field order, suggested scenarios | Optional declarative pack metadata validated at admission |
| Supported inputs, units, restrictions and disclosure | Installed operation inspection and wallet validation |
| Template expansion, canonical draft and review facts | Wallet-side authoring service |
| Consent | Trusted local owner client displaying the prepared change |
| Enforcement, Cedar, accounting, revocation and evidence | Signet Core |
| Agent discovery and invocation | Existing authenticated agent surface directly or through an optional transport adapter |

Start with Signet-owned templates for approval threshold and per-transaction ceiling. Bind them to a supported cost dimension and currency. Convert exact decimal strings to integer minor units once. Reject unsupported precision and currency mismatches. Pin the step-up guard to the correct policy revision. Expose generated Cedar for inspection. Keep raw Cedar input for advanced use.

Use existing inspection before extending the registry schema. Packs may supply display hints and example scenarios. They cannot execute UI code, weaken limits, supply consent or hide wallet warnings. If inspection cannot describe a restriction, explain the gap and disable the unsupported guided action. Keep older packs usable through validated advanced inputs.

### Evidence required for the example review

- Use the [declarative Stripe operation](../../tests/fixtures/packs/stripe/stripe.refund.create.v1.json) as the reference. Match the installed digest and inspect the actual assertions. Its preflight reads amount_refunded and adds amount_cents before comparing with max_amount_cents. Describe this as a check against observed provider state, never an atomic guarantee against concurrent refunds. Suppress the claim when the adapter cannot substantiate it.
- Emit ranges only for wallet-recognized template revisions with known units and applicable constraints. Label template bounds separately from the final decision. Arbitrary Cedar gets point simulations, never extrapolated ranges.
- [Preparation](../../src/policy/authoring.rs) already warns about active grants for the same agent and operation. Show relevant grant references and wallet-wide policy revisions where available. Distinguish potential overlap from proven intersecting targets. Unknown restrictions cannot be displayed as absent.

### Review and failure behavior

1. Resolve the wallet, paired agent, account, operation digest and policy revisions. Build a draft without granting authority. Resolve relative duration once into an absolute expiry for review.
2. Validate and prepare through Owner Control. Simulate the proposed change without dispatching a provider call. Require the simulation and review to refer to the same change. Show which checks require live provider state.
3. Confirm the reviewed change with its digest and required acknowledgements. Reprepare after edits, stale state or changed references. Never silently reconfirm. Where existing APIs lack a necessary fact, add the smallest wallet-produced fact and a denial test before enabling that flow.
4. Return the issued ID or a clear recovery state. After a timeout reconcile wallet evidence before retrying. For a pending refund poll its task ID. Never submit a second refund or fall back to JIT automatically.
5. Permit automation to prepare and simulate drafts. Noninteractive confirmation requires a separately authorized owner context and the exact reviewed change. A digest identifies a review and carries no authority by itself. No generic --yes bypass.

Keep the consent verifier independent of UI and host. Use the distinct authorization confirmation contract in §6. Bind owner decisions to the wallet, action, exact prepared change, expiry and replay protection. Where enrolled consent is required, reject missing or invalid proof without token-only fallback. Block shared-workstation real-money pilots until independent consent is enforced.

The local owner consent risk remains open. A process able to read owner credentials under the same OS user can undermine interface separation. Profiles and confirmation prompts do not fix this. Keep sandbox testing distinct from claims of isolation. Test denied agent and bridge access independently. Cloud can coordinate disclosed proposals and observations. Local operation and revocation must work with Cloud disconnected.

## 4. Delivery and migration

The following slices replace the previous four-phase checklist. Each addresses an operator decision. The four tutorials use a single sandbox exercise. No provider name, endpoint, currency convention or client registration is compiled into the operator workflow.

| Slice | Operator decision | Acceptance check |
|---|---|---|
| 33.1 Unified entry points | Which wallet and account am I using? | Inspect a profile, pair a caller, list operations and prepare a permission without a custom script. |
| 33.2 Operator defaults | Can I restart and select the same principal? | Persist the local DID mirror, reject a missing saved directory and ambiguous labels, show readable terminal listings and preserve piped JSON. |
| 33.3 Permission lifecycle | What remains and should I issue more? | Inspect counters, resource, expiry and attached or wallet-wide rules. Clone without applying. Require review before issuing fresh limits for an expired or exhausted grant. Keep prior usage intact. |
| 33.4 Discovery | Why is my caller missing an operation? | Verify a signed catalog with the standalone bridge doctor. Start offline, restore the wallet and observe a tool-list change without submitting a task or changing agent permissions. |
| 33.5 Declarative changes | Is this exact change safe to issue? | Validate one JSON change, compare candidate verdicts, save a private wallet-bound plan, reject mismatches and require fresh confirmation after state changes. |
| 33.6 Templates | Can I repeat a reviewed configuration? | Export a grant template with its exact operation digest and policy revisions. Resolve duration at planning. Reject a different wallet or contract. No credentials in the template. |
| 33.7 Companion | Can I perform the same review visually? | Inspect usage, copy a draft, review expiry and overlap, run examples, save for CLI review, issue or cancel, and revoke through the same local authority. |

### Lifecycle semantics

A clone is an editable change document. A template is a reusable document with a relative duration. A plan is one fixed change and a specific wallet review digest. Reusing a template deliberately starts another review. Reusing an already applied plan cannot increase the budget. Renewal preserves all restrictions and creates a new ID after owner confirmation. It never changes an earlier grant or its receipts. A revoked source cannot be renewed. Revocation does not delete external copies of draft files.

The wallet checks the installed pack, target, identity, credential reference and Cedar bindings. CLI and companion display observations. Remaining quota does not promise that the next request will succeed. Use the wallet simulator for a candidate decision. Simulations omit provider state and external vetoes.

### Four operator paths

1. [Interactive CLI](../manual/operators/cli.md) for a first grant and explicit renewal.
2. [Browser companion](../manual/operators/gui.md) for visual inspection, simulation and revocation.
3. [Configuration as code](../manual/operators/configuration.md) for repeatable changes with expected verdicts.
4. [Assistant drafting](../manual/operators/assistant.md) for proposal-only help outside the trusted owner context.

### Boundaries and evidence

Use JSON for this increment. One plan covers one wallet change. Defer YAML, continuous reconciliation, Terraform, GitOps, fleet management and additional policy languages. Keep natural language interpretation and host registration external. Proposal 34 owns independent enrollment. An assistant that shares the owner’s OS authority is not isolated by these workflows.

Local evidence from the development checkout includes 30 library, 66 wallet, four owner CLI and four bridge tests. The focused companion checks include Chrome and an offline-to-online bridge test. The manual production build generated all four tutorial routes. Run the companion tests with SIGNET_BIN and SIGNET_MCP_BRIDGE pointing to the locally built executables. The interactive suite needs Chrome and pexpect.

The local operator tests cover alias ambiguity, template drift, replay, fresh grant IDs, profile persistence, browser review, signed discovery recovery and denied access. The Stripe sandbox returned policy_denied for a 5100-cent request through the paired standalone bridge. That response did not identify an individual Cedar rule. The five-request sandbox sequence above used the paired CLI caller. The bridge was tested separately. There is no Cloud protocol or pin change.

Follow the [pre-1.0 rule](../../AGENTS.md). Replace superseded commands, flags and fallback paths in the same change as their replacements. Update tests, docs, examples and upgrade instructions together. Remove migrated signet owner and signet-approve commands without aliases. Retire the Python executable when its final unique workflow moves. Preserve owner data and authority boundaries. Never start or unlock a wallet implicitly.

## 5. Acceptance tests

Run on a disposable wallet first. For the provider check use a fresh, unrefunded USD 100 sandbox charge. Verify the provider independently. Use the explicit standing grant and omit JIT. Stop after unexpected results.

| Action in order | Expected result | Calls and cents spent |
|---|---|---|
| Request 5100 cents | Ceiling denies while budget remains | 0 / 0 |
| Request 2500 | Automatic | 1 / 2500 |
| Request 3000 | Pending until owner approves, then one refund | 2 / 5500 |
| Request 2100 | Remaining budget insufficient. Inspect actual denial reason. | 2 / 5500 |
| Request 2000 | Automatic, both limits exhausted | 3 / 7500 |

Verify three Stripe refunds totaling USD 75. In independent cases test 2501, 5000 and 5001 cents, wrong charge, wrong currency, owner denial, stale review, wallet offline, duplicate request, expiry and revocation before exhaustion. Isolate each cumulative cap with different test limits. Verify that a listed agent without authority cannot transact. A denied request must produce no provider write.

Run identical fixtures through CLI and GUI with fixed time and identities. Compare canonical changes, effective limits, policy pins, warnings, acknowledgements and decisions. Check that agent and bridge credentials cannot prepare or confirm owner changes. Test malformed drafts, redirected output, interrupted setup and a missing inspection card. Record elapsed setup time, manual edits and points where the owner needed help.

Only the external host adapter suite tests denied configuration edits. Verify that refusal leaves host files unchanged. Neither the wallet nor standalone MCP bridge needs a host-specific fixture.

## 6. Accepted design decisions and delivery gates

### Local owner transport

Default to a pathname Unix domain socket on macOS and Linux. Bind inside the wallet’s private directory (0700), restrict the socket to 0600 at creation and retain owner authentication. Check directory and socket type, ownership and permissions. Reject symlinks and unexpected paths. Verify the connected peer’s OS identity before sending credentials. Fail closed on mismatch. Only the wallet holding the instance lock may recover a stale socket. The web companion’s local backend uses the same transport as the CLI.

This removes the default dependency on a loopback port. Directory protection and peer UID checks cannot distinguish malicious processes running as the owner. They do not prove wallet identity or independent consent. Keep the authenticated DID consistency check. Loopback TCP requires explicit configuration for deployments that need it. Never fall back to TCP after a socket error. Document the weaker listener assurance.

**Slice 1 tests.** Exercise normal startup, stale socket recovery, a second live instance, unsafe path permissions, wrong peer identity and an occupied TCP port. On failure send no credential to the rejected peer. Check both supported operating systems.

### Account connection

Seal static credentials locally. Never probe the provider on connection. A handle conveys no assurance about environment or identity. The owner checks the intended environment in the provider console before testing. Optional diagnostic operations follow ordinary pack admission, grants and authorization. Preserve network trust review and operation-specific preflight checks.

### Signed authorization confirmation

Extend [decision verification](../../src/decisions.rs) and [authorization preparation](../../src/policy/authoring.rs). Reuse enrolled approver keys, Ed25519 and WebAuthn checks, replay tracking and receipt infrastructure. Scope eligibility explicitly to authorization confirmation. Enrollment for task approval alone must never silently confer permission to issue grants or publish policies.

Use a distinct signed type `signet.authorization.confirm.v1`. Bind the type, wallet_scid, prepared_digest, prior_snapshot_digest, exact acknowledgements, single-use challenge, jti and exp. The wallet supplies both digests. Map prepared_digest to the existing review_digest over the exact action, change and material review facts. Define prior_snapshot_digest over the canonical pre-change authority state and relevant versions used by prepare. The current review already commits to prior state. Derive both from the same snapshot and test that they cannot diverge. No client reconstructs these values.

At confirmation validate the type, signer scope, wallet, expiry, challenge and acknowledgements. Recompute the review against current state before committing. Bind replay consumption and the durable receipt record to the same transaction as the authorization change. Recover the original receipt for an identical completed retry without reapplying the change. Reject conflicting reuse. Keep task and authorization proofs mutually unusable. Never use token-only fallback when independent consent is required.

**Delivery gate.** Define the typed confirmation boundary in Slice 1. Test cross-purpose substitution, wrong wallet, stale snapshots, modified acknowledgements, expired challenges, unauthorized approvers, replay and interruption after commit. Keep real-money shared-workstation pilots blocked until independent consent is enforced end to end.

Use the existing web companion first. Defer desktop packaging and a standalone guided policy wizard until the standing-grant journey passes.
