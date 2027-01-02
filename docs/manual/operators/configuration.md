---
title: Plan and apply a JSON change
---

If a colleague needs to check a permission before you issue it, save the proposed change in a file. You can also use this workflow to repeat a review.

The wallet applies one change at a time. Once you issue a grant, editing or deleting the file leaves the grant in place. To withdraw access, revoke the grant in the wallet.

## 1. Capture the scope

Start with a running development wallet and the two policies from [the CLI tutorial](cli.md). Use a private working directory outside source control. Review the source grant before copying it.

```sh
export SIGNET_PROFILE=sandbox
signet grant list
signet grant authority GRANT_ID
signet grant template GRANT_ID --ttl 2h --out refund.json
```

Replace `GRANT_ID` with an unrevoked grant ID. The template keeps the wallet DID, manifest digest, agent DID, key pin if present, account handle, target, policy revisions, ceilings and approval settings. It excludes credentials, grant ID and prior usage. Check the charge in `grant_template.target` and change it to a fresh sandbox charge if needed. Never reuse a payment blindly. Redact identifiers before sharing files.

For a one-time draft, use `signet grant clone GRANT_ID --ttl 2h --out refund.json` instead. A clone fixes the expiry immediately. A template resolves its duration when you plan. You can also use the JSON change downloaded from [the companion](gui.md).

## 2. Test the boundaries

Save this as `cases.json`. Replace every `ch_example` with the same synthetic or sandbox identifier as the target. These independent cases use integer cents. The last case assumes $55 of previous usage.

```json
{
  "scenarios": [
    {"name":"at review boundary","grant_id":"$new","args":{"charge":"ch_example","currency":"usd","amount_cents":2500},"expected":{"verdict":"allow"}},
    {"name":"needs review","grant_id":"$new","args":{"charge":"ch_example","currency":"usd","amount_cents":3000},"expected":{"verdict":"step_up"}},
    {"name":"above ceiling","grant_id":"$new","args":{"charge":"ch_example","currency":"usd","amount_cents":5100},"expected":{"verdict":"deny"}},
    {"name":"insufficient budget","grant_id":"$new","budget_spent":5500,"args":{"charge":"ch_example","currency":"usd","amount_cents":2500},"expected":{"verdict":"deny"}}
  ]
}
```

```sh
signet validate refund.json
signet plan refund.json --cases cases.json --out refund.plan.json
```

Validation and planning require the running owner wallet. Neither issues authority nor contacts the provider. An unexpected verdict, invalid input or changed snapshot prevents saving a plan.

Use a new output name for each review. An existing file is never overwritten and may contain an older plan.

Inspect the actual charge, exact expiry, limits, caller and revisions. Check denials individually because more than one rule can block a request. If an existing grant still covers this scope, decide whether you need another full budget. Stop here for a rehearsal.

## 3. Apply the reviewed file once

```sh
signet --owner-sign-key owner-private.jwk apply refund.plan.json
signet grant list
```

Compare the displayed wallet and grant with the review. Confirm only the intended change. Supply a signed proof when required by the wallet. Apply uses the saved change even if you later edited the source file. A stale digest requires a fresh plan and review. After a timeout inspect the wallet before creating another plan. Every newly issued grant has its own usage counters.

Check the new ID with `signet grant authority NEW_ID`. End the exercise with `signet grant revoke NEW_ID`. The original grant keeps its own lifecycle.
