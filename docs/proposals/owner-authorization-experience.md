# Giving an agent bounded authority with Cedar

**Draft for review · 14 December 2026**

[ADR-0019](../decisions/0019-authoritative-pdp.md) · [Authorization requirements](authoritative-pdp.md) · [Owner Companion](owner-companion.md) · [Owner API](../manual/reference/owner-api.md)

## Decision requested

**Adopt Cedar as Signet’s canonical policy language. Every authoring interface is a first-class producer of Cedar source.** Native authors supply Cedar directly. Forms, visual builders and other tools compile their own representations to Cedar. An owner can author in one tool, simulate in another and review the same revision in a third.

The wallet validates, previews and publishes the exact Cedar source through one Owner API. It applies the same rules regardless of which interface produced it. [ADR-0019](../decisions/0019-authoritative-pdp.md) continues to govern authorization. The signed agent protocol stays unchanged.

## One policy lifecycle for every interface

```mermaid
flowchart TD
    Native[Native Cedar editor] --> Source[Cedar source]
    Forms[Schema-driven forms] -->|Compile| Source
    Visual[Visual builder] -->|Compile| Source
    Other[CLI, SDK or other tools] -->|Supply or compile| Source
    Source --> Validate[Wallet validation]
    Validate --> Draft[Reviewable draft with proposed scope]
    Draft -->|Try a request| Preview[Simulated wallet snapshot]
    Draft -->|Owner confirms| Published[Immutable revision and reviewed bindings]
    Grant[Reviewed grant data] --> Permit[Wallet-generated Cedar permit]
    Permit --> Snapshot[Live wallet snapshot]
    Published --> Snapshot
    Preview --> PDP[Local Cedar PDP]
    Snapshot --> PDP
    PDP --> Evidence[Decision and explanation]
```

1. **Describe.** Every interface can request the installed operation’s schema, supported annotations and enforceable bounds. Choose a policy ID and revision before compiling a revision-bound approval guard.
2. **Produce Cedar.** A compiler takes typed authoring input and emits Cedar source or a diagnostic. It must report any condition it cannot express. Native source goes directly to validation. No interface needs to convert through another interface’s format.
3. **Validate and review.** The wallet treats all submitted source as untrusted. It validates Cedar against the installed schema and Signet invariants, computes the source digest and shows the exact proposed scope and impact. A valid rule can still be attached to the wrong grants, so the review covers both source and bindings.
4. **Simulate and confirm.** Use the reviewed source and proposed bindings in an in-memory snapshot. Confirmation publishes the reviewed bytes without recompiling them from UI state. Changing the source, scope or relevant dependencies requires a new review.
5. **Evaluate and explain.** The same local PDP evaluates simulated and live snapshots. Each interface can present the resulting evidence in its own way. Only live requests can enter approval, remote veto, reservation and dispatch workflows.

**Authority boundary.** The wallet alone synthesizes the grant permit from reviewed grant data. All interfaces may submit hard forbids, approval forbids and supported bound-only permits for the isolated obligation set. No interface may add a permit to the main set. Grant state, usage, revocation, scope and pinned revisions remain explicit wallet data. Cedar defines policy logic.

**Editing metadata.** Tools may retain layout, template versions, typed values or source maps as optional hints keyed to a source digest. Removing those hints or uninstalling the originating tool must leave the policy independently readable, testable, enforceable and portable. The wallet never evaluates editor metadata or loads a tool’s compiler at decision time.

## Initial owner interfaces

Ship **Guided** and **Native Cedar** together in the companion. Owners can start from **Give access** to delegate an operation or **Policy Studio** to create a reusable restriction before any grant exists. Both entry points offer each interface directly. The CLI, SDK and other owner clients can submit Cedar through the same contract without opening the companion.

| Task | Guided | Native Cedar |
|---|---|---|
| Define a grant | Choose an agent, account, operation, scope and limits in a form. | Edit the same structured grant fields as a document and inspect the generated permit alongside it. |
| Write restrictions | Choose a supported template and supply typed values. | Write or import Cedar directly, including expressions beyond the template library. |
| Test a change | Try requests with labeled fields and compare outcomes. | Edit request and context JSON, run a suite and inspect policy-level evidence. |
| Review and publish | Review a summary of authority, affected grants and decision changes. | Review exact source and binding diffs, immutable revisions, digests and the same impact summary. |

Every interface has access to the same grant-specific and wallet-wide publication, attachment management, simulation, explanation and review capabilities. A specialized interface may support a subset of Cedar expressions. Its limitations never restrict what another interface can author.

## Generic, provider-independent implementation

The same authoring, simulation and explanation code must work for every installed operation, whether a declarative pack or a native adapter supplies it. Travel is a user story and acceptance fixture. The product must contain no travel-specific screens, templates, policy branches or reason mappings. The same rule applies to every other provider.

- **Provider boundary.** Packs and adapters supply operation schemas, scope constraints, typed facts, budget units, supported obligations, enforcement boundaries and safe examples through the wallet. Provider-specific normalization, quote verification and dispatch stay in the adapter. Packs cannot inject UI code, Cedar or executable templates.
- **Wallet boundary.** Derive form controls, supported template choices and Cedar completion data from one versioned description of the installed operation. Expose the generated Cedar action schema separately from the raw input schema so authors see exactly which normalized facts exist. Pin the operation and manifest digest when available. Refresh and revalidate a draft if its schema changes before confirmation.
- **Client boundary.** Choose controls by type and declared capabilities. An enum supports a choice, a metered operation supports a budget, and an adapter that enforces artifact lifetime supports a lifetime bound. Never branch on a provider ID, operation name or familiar field spelling. Use generic labels when display metadata is missing. If the wallet cannot verify a requested constraint, explain the missing capability and block that change in every interface.

## User stories

### Guided authoring as a traveler

> As a traveler, I want to allow my travel agent to book flights on my behalf, up to $2,000, until Friday, requiring my approval for business class.

The sentence leaves important choices open. Here is one worked example of answers the owner explicitly selects. No spending limit, call count, time zone or cabin choice is inferred from prose.

| Owner prompt | Selected answer |
|---|---|
| Who can do what? | Trip Planner, a connected agent, can book flights using my Personal Travel account for my traveler profile only. Show the verified agent identity and origin beside its display name. |
| How much? | USD 2,000 **total across bookings**, including taxes and fees. Offer a per-booking limit separately only when enforceable. |
| How many times? | At most two booking calls. Each call can book one itinerary for me. |
| When does access end? | Through Friday, 18 December 2026 in Chicago. Access ends at the start of Saturday, 19 December, 00:00 CST (06:00 UTC). This limits booking time, not departure date. |
| What needs my approval? | Economy can proceed within the limits. Ask me every time for business class. Only these two cabins are available in this example. |
| What else can the agent choose? | Route, dates, airline and flight. The review explicitly lists these freedoms and the booking details returned to the agent. |

**Final review shown to the owner**

> Trip Planner can make up to 2 flight bookings for you using Personal Travel, spending up to $2,000 USD in total through Friday, December 18, Chicago time. It chooses the route, dates, airline and flight. Business class always needs your approval. Approval cannot raise the limit or extend access.
>
> **Try a booking** · **Give access** · **Cancel**

The review also shows the exact cutoff, account handle, traveler, other applicable restrictions and any external veto. Expand **Technical details** for identifiers, the signed-request requirements, manifest digest, generated permit and pinned policy revisions.

**Provider prerequisite.** Signet currently ships no flight booking operation. Use a deterministic test adapter for this story. A real adapter must bind the traveler, itinerary, cabin and final USD price to an immutable quote that the provider enforces at booking. Caller-entered price and cabin alone are insufficient. Reject changed or expired quotes before purchase and require a new signed request and fresh review where applicable. If the operation cannot enforce a required limit, disable issuance and explain which capability is missing. Never silently substitute a weaker grant. A live travel integration is a separate project.

### Native Cedar authoring as an operator

> As the operator of the same wallet, I want to write the business-class approval rule in Cedar, test its effect on two agents and apply it only to Trip Planner’s grant.

Start in **Policy Studio → Native Cedar**. Inspect the booking action schema, write `business-review@1` and run the travel cases below. Compare a matching business-class request from each agent using separate, otherwise equivalent grants. Only Trip Planner should pause for this rule. Review the exact source, selected binding and unaffected grant before confirming. Later, import a revised rule, compare decisions and rebind only the grants the owner selects. The existing pins remain effective until confirmation.

## Current experience at `8523ba8`

This is a source and existing-test review. Owner usability has yet to be measured.

### Specification findings

| Priority | Observable behavior | Owner consequence |
|---|---|---|
| P0 | [Web simulation](../../sdk/owner/src/signet_owner/web.py#L292) sends draft identity and source but drops the wallet-wide checkbox. [Simulation](../../src/pdp/simulation.rs#L168) enables the draft and disables siblings. [Publication](../../src/policy/pdp_store.rs#L431) can leave a prior wallet-wide revision active. Omitted revisions also resolve differently. | A preview can promise access that will be denied or show protection that will never apply. Fix before relying on previews for consent. |
| P0 | [Policy cards](../../sdk/owner/src/signet_owner/pages.py#L278) show impact per revision. [Deletion](../../src/policy/pdp_store.rs#L483) removes the entire policy ID and checks historical bindings. | A card showing no affected grants can remove an active wallet-wide sibling. The page warning and typed ID do not show the combined impact. |
| P0 | [Terminal review](../../sdk/owner/src/signet_owner/cli.py#L150) treats noninteractive input as confirmation. Grant creation submits a file directly. | Piped input can publish, remove or rebind rules without evidence that the owner reviewed the change. |

### Owner experience and implementation findings

- **Grants.** [The companion](../../sdk/owner/src/signet_owner/pages.py#L225) shows usage, expiry, revocation, permits and attachments. Creation requires JSON. Bulk replacement starts with all unrevoked grants, including expired ones. A missed row can advance an unrelated grant revision and invalidate pending consent.
- **Policies.** [The editor](../../sdk/owner/src/signet_owner/pages.py#L264) starts with wallet-wide selected. Owners must write Cedar, pick a revision and keep the approval guard in sync. The terminal uses `--disabled` to mean attachment-only. A saved restriction may still affect pinned grants.
- **Simulation.** [The CLI and API](../manual/reference/owner-api.md#L48) support synthetic requests. The browser asks for a full input document and returns JSON. Owners must reconstruct usage, bindings and applicable rules themselves.
- **Explanations.** [Approval cards](../../sdk/owner/src/signet_owner/pages.py#L96) show useful request and limit fields, then append decision JSON. [Terminal review](../../sdk/owner/src/signet_owner/review.py) omits the triggering rule. History shows task state. Denied invocations may only be visible as recent events. [Owner task responses](../../src/owner.rs#L719) already carry decision evidence.
- **Shared responsibility.** Web and CLI independently calculate policy impact. Put that calculation beside the wallet’s write logic. Keep one shared presentation formatter in the companion. This reduces the chance of different confirmation screens describing the same mutation differently.

## Proposed owner workflows

### 1. Give access

1. Select a connected agent, compatible account and installed operation. Installing a pack or listing an operation grants no authority. If no account is available, link to account setup and preserve nonsensitive draft fields.
2. Render scope from the wallet’s [operation specifications](../../src/providers/mod.rs#L70) and [inspection endpoint](../../src/owner.rs#L690). Separate **Fixed by you**, **Agent can choose** and **Returned to the agent**. Require mandatory fields. State the consequence of leaving an optional field unrestricted. Show custody and target-enforcement limits, including how long an issued capability may remain usable after revocation.
3. Enter call count, budget and expiry. Show units, exact local date and UTC instant. Convert decimal money to checked integer minor units using verified unit metadata. Reject excess precision, ambiguous local times and unknown units. Never infer money from a field name. Flag overlapping grants before confirmation and explain when a caller must supply a grant ID.
4. Choose an authoring interface or attach an existing restriction. Guided offers **Ask every time** and **Ask when…**. Native Cedar opens the same draft in Policy Studio with the selected action schema. New inline rules default to **This grant only**. Show existing wallet-wide rules separately. Preview the full change, confirm once and return the issued grant, its revision, usage and a visible **Revoke** action. Also support creating the grant from an incoming request. Distinguish issuing future authority from approving an invocation that can dispatch immediately.

### 2. Author and reuse a policy in Policy Studio

Start with a blank draft, an existing revision or a grant. Keep scope, scenario results and the review panel available when switching interfaces. Let the owner inspect and export the exact Cedar draft before confirmation.

#### Guided editor

Offer the actions the operation supports, drawn from **Block**, **Ask for approval** and **Limit the result**. Begin with reviewed templates for an exact choice, an amount threshold and supported response-size or artifact-lifetime bounds. The owner selects typed values from the operation schema. The guided compiler constructs Cedar with safely encoded literals and submits the source for wallet validation. Templates have no runtime evaluator or independent condition language.

For the hypothetical flight operation, the owner selects **Ask for approval → Cabin → Business**. This uses the generic exact-choice template. The guided compiler emits the following restriction for `business-review@1`. A native author can write the same source directly. The closed input schema requires `cabin` and accepts only `economy` and `business`.

```cedar
@effect("step_up")
@reason("business_class")
forbid(principal, action == Action::"travel.flight.book.v1", resource)
when {
    context.args.cabin == "business" &&
    !context.approved_step_ups.contains("business-review@1")
};
```

The grant owns the positive permit, including the traveler pin, exclusive expiry, two calls and 200,000 USD cents total. The restriction can only pause a matching booking. The engine enforces the exact approved revision. Each revision requires its own guard.

#### Native Cedar editor

- Start from an empty source file, import a `.cedar` file or copy an existing immutable revision into a new draft. Offer syntax highlighting, schema-aware completion for actions, context fields and types, and inline syntax, type and Signet validation errors. Expose the same diagnostics to CLI and SDK callers.
- Assign the policy ID and revision before validation. Offer to insert the exact approval guard for that identity. When the identity changes, flag stale guards and show a proposed edit for approval. Preserve authored source exactly, including formatting and comments. Never silently rewrite imported Cedar.
- Show the installed schema, supported annotations and enforcement limits beside the source. Validate in the wallet against the installed schema and ADR-0019 restrictions. Reject user permits in the main set, malformed guards, unsupported obligations and unknown annotations. A locally highlighted file still requires wallet validation.
- Run one request or a reusable regression suite against the current and candidate revisions. Show the source diff beside changed verdicts, obligations and affected grants. Export the exact reviewed Cedar source and its identity and digest. Support the same validate, test, diff, publish, export and bulk rebind operations through CLI and SDK without a browser.

#### Switching interfaces without losing meaning

Any interface can open the exact source in the native editor. A structured editor may reopen a revision for editing only when it can faithfully represent the source and reproduce its digest. Verify any saved hints against that digest before using them. If the check fails, preserve the original source, bindings and scenarios, explain the limitation and offer source editing or a separate new draft.

For example, an operator can open the generated business-class rule in a native editor and add a condition outside the template library. The guided interface can still display the reviewed source, simulate requests and explain recorded outcomes. It must never discard the extra condition or overwrite the source with an approximation.

#### Shared publication and lifecycle

- **Scope.** Choose selected grants, save unattached for later, or explicitly apply wallet-wide. Show whether a revision is enabled wallet-wide and where it is pinned as two independent facts. Unattached rules confer no protection. Installing a wallet-wide successor leaves older pinned revisions in force.
- **Edit.** Create a new immutable revision. Show the old and proposed values, current and future wallet-wide impact, exact grants to rebind, those left pinned, and pending approvals that may become stale. Show sample decision changes without claiming that arbitrary Cedar edits always tighten or loosen access.
- **Rebind.** Start with zero selected grants. Preserve unrelated attachments and usage. Submit changed rows only, with expected revisions. Commit the selection atomically or refresh the entire review.
- **Remove.** Separate detaching, disabling wallet-wide use and deleting an ID. Review deletion once for all revisions, including historical references that block it. Require typed confirmation. Keep emergency revocation directly accessible.

### 3. Try a request

Open **Try a request** from a draft, issued grant, policy change or recent decision. Prefill verified facts from a wallet snapshot. Show **Current** and **After this change** side by side with the same request and time. Offer explicit hypothetical overrides for time, usage and arguments, visually marked as examples. A missing historical fact stays unknown until supplied. A replay against today’s state is labeled as a new simulation.

All interfaces share a scenario document. Switch between typed inputs and editable JSON without discarding fields. When a field cannot be represented in the form, preserve it and keep JSON editing available. Save named cases locally with synthetic or redacted inputs, expected verdicts, triggering revision IDs and effective bounds. Import and export suites for the terminal and SDK. Report each changed expectation before publication. Cases never contain credentials, live approvals or transferable authorization.

| Independent scenario, starting unused unless stated | Expected owner result |
|---|---|
| Economy, $2,000 exactly | **Allowed locally** · would use one call and leave $0. |
| Economy, $2,000.01 | **Blocked** · exceeds the total by $0.01. |
| Business, $1,200 | **Needs approval** · nothing reserved. Try **If I approve this booking** to rerun with only the requested step-up IDs. |
| Business, $1,200 after $900 spent on one call | **Blocked** · only $1,100 remains. No approval action. |
| Economy, $50 after two calls | **Blocked** · both calls used. |
| Economy at Saturday 00:00 Chicago time | **Blocked** · grant expired at that instant. |
| Business within budget during a wallet-wide booking freeze | **Blocked** · the hard denial wins. |
| Two eligible grants and no selector | **Blocked** · select a grant explicitly. Never pool balances. |
| Unsupported cabin or missing final price | **Invalid request** · correct the input before evaluation. |

Simulation runs the pure local PDP. It cannot create consent, save rules, reserve usage, trigger a provider call, contact AuthZEN or emit a live decision event. When configured, show **External check skipped. Live execution may still be blocked.** A preview never guarantees provider success.

### 4. Explain a decision

Use the same layout in simulation, approvals, activity and the terminal. Lead with the outcome, the decisive fact and what the owner can do next.

> **Needs your approval · $1,200 business class**
>
> Trip Planner wants to book Chicago to Seattle for you. Your Business class rule requires approval.
>
> $2,000 remains. If this booking proceeds, $800 and one booking will remain.
>
> **Approve this booking once** · **Deny** · **View grant**

Show the exact reviewed itinerary, quote, account, agent identity and approval deadline before enabling confirmation. Use the earliest applicable deadline. On a changed binding or quote, disable the old action and explain why a fresh review is needed. Keep **Approve a grant** distinct from **Approve this booking once**.

For the over-budget case, say **“Blocked. This booking costs $1,200. You have $1,100 left. Approval cannot cover the extra $100.”** Offer **View usage**. For an external veto distinguish denial from timeout or invalid response. For an allowed request show effective bounds and report dispatch or provider failure separately. A reserved call with an uncertain outcome must not be described as a completed booking.

Use deterministic messages keyed by wallet evidence. List all required approvals, distinguish evaluated rules from firing rules and show the actual intersected bounds. Offer expandable provenance from [LocalDecision](../../src/pdp.rs#L225), including grant and policy revisions, decision and request identifiers, snapshot versions and validity. Use safe fallback text for unknown reasons. Never infer historical balances from today’s counters. Keep agent errors minimal.

**Policy evidence** is available through the Owner API to every interface. Show the selected grant and revision, evaluated and firing rule IDs, required approvals, effective bounds and any diagnostic the wallet actually returned. Link to the exact pinned source when available. For example, the business-class request should identify `business-review@1` as the approval trigger. Distinguish rules that were never evaluated from those that did not determine the result. Never invent a clause-by-clause trace or paraphrase arbitrary Cedar as a guaranteed interpretation.

## Owner API contract for authoring tools

The following are **proposed changes**. Keep the existing loopback companion, server-held owner token, CSRF checks and no-store responses. The common policy input is exact Cedar source with a policy ID, immutable revision and proposed scope. Grant creation still takes typed grant data. A tool can compile locally or call a shared compiler helper before submitting source. The Owner API needs no editor discriminator, template-specific request variant or plug-in registration. No LLM, remote authoring service or additional PDP is required.

| Operation | Responsibility |
|---|---|
| Describe and validate | Return operation capabilities, generated Cedar schemas and supported annotations. Validate submitted Cedar and return wallet diagnostics with source locations where available. Tools may map these locations back to their own controls. Validation makes no changes. |
| Prepare change | Add an owner-only preview for grant issuance, policy publication, deletion and rebinding. Bind each submitted source digest to its identity, revision and proposed scope. Verify the guard against that revision. Resolve grant IDs, pins, units and absolute deadlines once. Return a canonical diff, affected grant and task IDs, warnings, blocking errors and review digest. |
| Simulate change | Extend `POST /api/v1/policies/simulate` to accept the same proposed change and a wallet-backed scenario. Apply the **same publication and binding logic** to an in-memory snapshot. Include prior wallet-wide siblings, unchanged pins and proposed grants. Retain the explicit synthetic input mode for fixtures. |
| Confirm change | Submit the exact change and review digest. The wallet recomputes the review against current dependencies. A stale digest yields a conflict and a refreshed diff. Commit inline restrictions, grant and bindings together or roll back all of them. Preserve grant usage and reject duplicate confirmation. A digest binds the review and cannot replace owner authentication. |
| Explain | Return owner-only, bounded reason facts alongside the existing decision when available. Include cost and unit, relevant counter values at evaluation, deadlines and rule references. Keep local verdict, remote veto and dispatch status separate. Use the existing task and bounded recent-event surfaces. No long-term decision archive in SQLite. |

Use the same prepare and confirm path for browser, terminal and SDK mutations. For unattended use, require an explicit reviewed digest. EOF or a pipe never confirms a change. Send only approved facts to the browser. Escape provider strings, keep proof material, secrets and capability URLs out of explanations, and retain no raw provider payloads. Recheck live authorization and consent under ADR-0019 regardless of any previous preview.

## Delivery and acceptance

1. **Correct review and simulation first.** Publish attachment-only v2 beside an active wallet-wide v1. Verify an unrestricted v2 cannot remove v1’s denial in preview. Reverse the rules and verify an unattached deny cannot appear to protect an unrelated grant. Check omitted revision IDs, ID-wide deletion, historical references, stale reviews, atomic rollback and noninteractive CLI refusal.
2. **Ship one complete journey with supported operations.** Use Slack posting for pinned scope and caller-selected text, Stripe fixtures for cumulative spend and approval, and S3 for artifact lifetime. Browser and terminal must show the same change, outcomes and evidence. Test keyboard navigation, accessible labels, focus on errors and lossless recovery from validation failures.
3. **Prove the travel story with a mock.** Run every scenario above through simulation and the live wallet against a counted mock provider with a fixed clock. Confirm zero dispatch on denial or pending approval, exactly one dispatch on concurrent confirmations, and rejection of revised quotes, expired consent and revocation. Verify redaction, no simulation side effects and correct presentation after activity evidence expires.
4. **Test comprehension before expanding templates.** Ask five first-time owners to complete the travel exercise without JSON, Cedar or coaching. The proposed gate requires at least four owners who can create, test and revoke the intended grant and explain the total cap, cutoff and approval exception. Any unnoticed wallet-wide change or approval offered above the cap blocks release. Record failures and retest after fixes.

### Acceptance criteria for the authoring architecture

- **Interface independence.** Add a third test client that compiles a visual choice into the business-class Cedar restriction using only the documented Owner API. Validate it, simulate it in another client, confirm it and inspect the published source in the native editor. Require no changes to the API, policy store, PDP or provider adapter. Remove the client and its metadata, then verify identical decisions after wallet transfer.
- **Provider independence.** Install a previously unseen fixture operation with unfamiliar field names and no client changes. Create a scoped grant, author a typed restriction through each interface, simulate and explain the result. Remove a supported capability in a new operation version and verify the wallet rejects the unavailable bound through every interface. Repeat with a native adapter.
- **Decision parity.** Submit identical Cedar bytes, identity and scope from each interface against the same snapshot. Assert identical source digests, impact, verdicts, firing revisions, approvals and bounds. Test independently generated source against shared decision vectors. Formatting changes may produce different digests and always require review. No interface may bypass review, reset consumption or widen a grant through a restriction.
- **Lossless editing.** Round-trip a generated policy through the initial guided and native editors. Then import a valid restriction outside the template library. Verify byte-for-byte export, native validation, simulation, publication and rebinding. Guided mode must never replace the expression with an approximation.
- **Operator usability.** Have a Cedar-literate operator complete the second story from a blank file, diagnose an invalid field and a stale guard, compare two revisions, run saved cases and selectively rebind without entering the guided workflow. Confirm the other agent’s grant remains unchanged.

The first delivery can proceed without a live travel provider. The separate [ADR-0019 memory target](../../experiments/authoritative-pdp/cutover/follow-up.md) remains open.
