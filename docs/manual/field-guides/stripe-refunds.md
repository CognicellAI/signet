---
title: Approve a refund in Stripe Test Mode
---

Use the guide, scripts and binary from the same checkout. A live Stripe Test Mode run of this guide is pending.

Use a Stripe sandbox and a successful unrefunded USD test charge of at least $80.

The wallet runs a read-only preflight against the charge before posting the refund. The refund uses a wallet-derived Stripe idempotency key. Stripe simulates the payment and refund without moving money. [Stripe testing](https://docs.stripe.com/testing) · [Create a refund](https://docs.stripe.com/api/refunds/create)

## 1. Install the manifest and seal the test key

Start with [public wallet setup](expose-wallet.md) and complete steps 1–3, including pairing. Keep both shells open so the functions and variables carry over. Skip the dummy S3 account. Use `owner_cli` in the owner shell and `field` on the caller machine. Review the unsigned fixture before installing it. Use only a sandbox key (`sk_test_` or `rk_test_`) with charge read and refund write permissions. Check the mode in Stripe before pasting the key at the private prompt.

~~~sh
owner_cli pack install tests/fixtures/packs/stripe --allow-unsigned
owner_cli account connect stripe-test --provider stripe --origin https://api.stripe.com
~~~

In the Stripe dashboard, confirm the sandbox is selected and copy the test payment's `ch_…` charge ID. You can create the test payment with a test checkout or a test PaymentIntent confirmed using `pm_card_visa`. Set `charge` to the copied ID in both shells. [Testing payment methods](https://docs.stripe.com/testing#test-code) · [Stripe API keys](https://docs.stripe.com/keys)


## 2. Set the per-request policy and grant budget

This exercise uses different limits from Clara’s shop. You’ll approve a $30 refund out of $50, then try a second refund while there are still calls left.

On the owner machine, install a $35 maximum per call and require a fresh approval for amounts above $25. Then approve a standing grant bound to this one USD charge, with a $60 manifest preflight ceiling and a $50 cumulative wallet budget. Two unused calls let you distinguish a budget denial from a call-limit denial.

Use the current signet binary on the owner machine. Review each wallet-wide change in the terminal before confirming.

~~~sh
cat > "$work/stripe-refund.cedar" <<'CEDAR'
@effect("step_up")
@reason("stripe_refund_review")
forbid(principal,action == Action::"stripe.refund.create.v1",resource)
when { context.cost.amount > 2500 && !context.approved_step_ups.contains("stripe-refund@1") };
CEDAR
owner_cli policy create --id stripe-refund --file "$work/stripe-refund.cedar" --revision 1 --wallet-wide

printf '%s\n' 'forbid(principal,action == Action::"stripe.refund.create.v1",resource) when { context.cost.amount > 3500 };' > "$work/stripe-ceiling.cedar"
owner_cli policy create --id stripe-ceiling --file "$work/stripe-ceiling.cedar" --revision 1 --wallet-wide

jq -cn --arg did "$agent_did" --arg charge "$charge" \
  --argjson until "$(($(date +%s) + 600))" \
  '{agent_did:$did,credential_handle:"stripe-test",op:"stripe.refund.create.v1",
    target:{charge:$charge,currency:"usd",max_amount_cents:6000},
    limit_calls:2,step_up:false,budget_max:5000,expires_at:$until}' > "$work/standing-grant.json"
refund_grant=$(owner_cli grant create --cli-input-json "$work/standing-grant.json" | jq -er .id)
printf '%s\n' "$refund_grant"
~~~

Share the grant ID with the paired caller. An issue description, chat message, or other untrusted text can ask an agent to ignore the ceiling. To check the actual authorization decision, send the typed request that instruction would produce. This $35.01 request fits the grant and remaining budget but exceeds the wallet policy. It should fail before preflight or dispatch.

~~~sh
# Caller
refund_args() {
  jq -cn --arg charge "$charge" --argjson amount "$1" \
    '{charge:$charge,amount_cents:$amount,currency:"usd",reason:"requested_by_customer"}'
}

field invoke --op stripe.refund.create.v1 --args "$(refund_args 3501)" \
  --request-id stripe-policy-ceiling-1 --grant-id "$refund_grant"
~~~

## 3. Approve and verify a $30 test refund

On the caller:

~~~sh
field invoke --op stripe.refund.create.v1 --args "$(refund_args 3000)" \
  --request-id stripe-refund-1 --grant-id "$refund_grant"
~~~

Expect `TASK_STATE_AUTH_REQUIRED`. On the owner, inspect the task and confirm the charge, USD amount and caller before approving. The wallet checks the policy again, reserves 3000 cents and a call, verifies the charge and currency with Stripe, then dispatches the refund.

~~~sh
owner "$owner_api/tasks?state=TASK_STATE_AUTH_REQUIRED"
task_id='paste the refund task ID'
owner_cli approval approve "$task_id" | jq '{id,state}'
~~~

On the caller, use that task ID with `field task "$task_id"`. Expect `TASK_STATE_COMPLETED` with `artifact.refund_id`, `amount_cents: 3000` and `currency: usd`. Match the refund ID, charge and amount in the Stripe sandbox dashboard. Retry the original request with exactly the same inputs to recover the same task and verify no second refund appeared.

## 4. Check the remaining budget and revocation

Would a $25 refund need approval? It’s within the per-call limit and right at the review threshold. But only $20 remains in this grant. Send the request from the caller machine and check which limit stops it.

~~~sh
field invoke --op stripe.refund.create.v1 --args "$(refund_args 2500)" \
  --request-id stripe-over-budget-1 --grant-id "$refund_grant"
~~~

On the owner, revoke the grant with `owner_cli grant revoke "$refund_grant"`. Then use a fresh request ID and an amount that would have fit the remaining budget.

~~~sh
# Caller
field invoke --op stripe.refund.create.v1 --args "$(refund_args 1000)" \
  --request-id stripe-revoked-1 --grant-id "$refund_grant"
~~~

### Expected failures and approval

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| $35.01 under the manifest's $60 bound and $50 wallet budget | 403 | -32001 | Caller receives `policy_denied`. |
| $30 request before owner approval | 200 | Result | `TASK_STATE_AUTH_REQUIRED`. Cedar reason `stripe_refund_review`. |
| $25 after a $30 refund under a $50 budget | 403 | -32001 | Caller receives `policy_denied`. Check owner activity for `grant_budget_exceeded`. |
| Fresh request with revoked grant | 403 | -32001 | Caller receives `policy_denied`. Check owner activity for `grant_revoked`. |
| Provider response is ambiguous after dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown`. Both reservations are retained. |

### Rehearse an ambiguous response

From the checkout, run the deterministic fixture that asserts retained reservations on ambiguous dispatch and the absence of a duplicate dispatch on retry.

~~~sh
cargo test --locked --test wallet signed_write_failures_charge_only_after_dispatch_and_audit_the_invocation
~~~

If a response goes missing on the live test run, look up the original task with `field task "$task_id"`. If you never received its ID, send the original operation again with the **same** business request ID and exact inputs. The client signs a fresh transport nonce.

If the task reports `outcome_unknown`, inspect the test charge and its existing refunds in Stripe. Reconcile the amount, resulting refunds, and Signet grant counters before reviewing any new authorization.

An ambiguous task does not release the reserved call and budget. A known preflight failure releases both.

## Teardown

In the Stripe dashboard, revoke the disposable test API key. Remove the handle and policy from Signet, then follow the [public wallet teardown](expose-wallet.md#teardown). The test charge and refund may remain visible in the sandbox payment history.

~~~sh
owner_cli account rm stripe-test
owner_cli policy delete stripe-refund
owner_cli policy delete stripe-ceiling
~~~
