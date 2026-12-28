---
title: Approve a refund in Stripe Test Mode
---

**Source baseline:** Signet 0.2.0 at commit `425d9a2fec443f104272107c785139e28f02aa55`. Use a checkout containing these guides and scripts. A live Stripe Test Mode run of this guide is pending.

Use a Stripe sandbox and a successful unrefunded USD test charge of at least $80. The wallet runs a read-only preflight against the charge before posting the refund. The refund uses a wallet-derived Stripe idempotency key. Stripe simulates the payment and refund without moving money. [Stripe testing](https://docs.stripe.com/testing) · [Create a refund](https://docs.stripe.com/api/refunds/create)

## 1. Install the manifest and seal the test key

Follow [public wallet setup](expose-wallet.md#2-initialize-the-wallet-and-publish-its-did-history) through `wallet create`. Install the reviewed Stripe manifest while the wallet is stopped. Use a test-mode secret key from the sandbox. A restricted key needs charge read and refund write permissions.

~~~sh
"$core" --dir "$wallet" manifest add tests/fixtures/packs/stripe/stripe.refund.create.v1.json
credential=$(python3 - <<'PY'
from getpass import getpass
import json
token = getpass("Stripe sandbox test secret: ")
if not token.startswith(("sk_test_", "rk_test_")):
    raise SystemExit("Enter a Stripe test-mode secret key")
print(json.dumps({
    "type": "http_auth", "provider": "stripe", "origin": "https://api.stripe.com",
    "auth": {"scheme": "bearer", "token": token},
}))
PY
) && printf '%s\n' "$credential" | "$core" --dir "$wallet" account add stripe-test
unset credential
~~~

In the Stripe dashboard, confirm the sandbox is selected and copy the test payment's `ch_…` charge ID. You can create the test payment with a test checkout or a test PaymentIntent confirmed using `pm_card_visa`. Set `charge` to the copied ID in both shells. [Testing payment methods](https://docs.stripe.com/testing#test-code) · [Stripe API keys](https://docs.stripe.com/keys)

Run `signet wallet start` and [pair the caller](expose-wallet.md#3-pair-from-a-second-machine). For standalone MCP discovery install the reviewed Stripe pack version 2 instead of the single manifest above. The refund operation remains `stripe.refund.create.v1`. List it for the paired caller or issue a scoped grant. The full optional reason enum is preserved.

## 2. Set the per-request policy and grant budget

On the owner machine, install a $35 maximum per call and require a fresh approval for amounts above $25. Then approve a standing grant bound to this one USD charge, with a $60 manifest preflight ceiling and a $50 cumulative wallet budget. Two unused calls let you distinguish a budget denial from a call-limit denial.

Use the current signet binary on the owner machine. Review each wallet-wide change in the terminal before confirming.

~~~sh
cat > "$work/stripe-refund.cedar" <<'CEDAR'
@effect("step_up")
@reason("stripe_refund_review")
forbid(principal,action == Action::"stripe.refund.create.v1",resource)
when { context.cost.amount > 2500 && !context.approved_step_ups.contains("stripe-refund@1") };
CEDAR
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy create --id stripe-refund --file "$work/stripe-refund.cedar" --revision 1 --wallet-wide

printf '%s\n' 'forbid(principal,action == Action::"stripe.refund.create.v1",resource) when { context.cost.amount > 3500 };' > "$work/stripe-ceiling.cedar"
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy create --id stripe-ceiling --file "$work/stripe-ceiling.cedar" --revision 1 --wallet-wide

jq -cn --arg did "$agent_did" --arg charge "$charge" \
  --argjson until "$(($(date +%s) + 600))" \
  '{agent_did:$did,credential_handle:"stripe-test",op:"stripe.refund.create.v1",
    target:{charge:$charge,currency:"usd",max_amount_cents:6000},
    limit_calls:2,step_up:false,budget_max:5000,expires_at:$until}' > "$work/standing-grant.json"
refund_grant=$(signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 grant create --cli-input-json "$work/standing-grant.json" | jq -er .id)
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
owner -X POST -d '{}' "$owner_api/tasks/$task_id/approve" | jq '{id,state}'
~~~

On the caller, use that task ID with `field task "$task_id"`. Expect `TASK_STATE_COMPLETED` with `artifact.refund_id`, `amount_cents: 3000` and `currency: usd`. Match the refund ID, charge and amount in the Stripe sandbox dashboard. Retry the original request with exactly the same inputs to recover the same task and verify no second refund appeared.

## 4. Check the remaining budget and revocation

On the caller, try $25 when only $20 remains. This request is within the policy's per-call limit.

~~~sh
field invoke --op stripe.refund.create.v1 --args "$(refund_args 2500)" \
  --request-id stripe-over-budget-1 --grant-id "$refund_grant"
~~~

On the owner, revoke the grant with `owner -X POST "$owner_api/grants/$refund_grant/revoke"`. Then use a fresh request ID and an amount that would have fit the remaining budget.

~~~sh
# Caller
field invoke --op stripe.refund.create.v1 --args "$(refund_args 1000)" \
  --request-id stripe-revoked-1 --grant-id "$refund_grant"
~~~

### Expected failures and approval

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| $35.01 under the manifest's $60 bound and $50 wallet budget | 403 | -32001 | Error message `pdp_obligation_exceeded`. Owner event reason `policy_denied`. |
| $30 request before owner approval | 200 | Result | `TASK_STATE_AUTH_REQUIRED`. Cedar reason `stripe_refund_review`. |
| $25 after a $30 refund under a $50 budget | 403 | -32001 | Error message and owner event reason `grant_budget_exceeded`. |
| Fresh request with revoked grant | 403 | -32001 | Error message and owner event reason `grant_revoked`. |
| Provider response is ambiguous after dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown`. Both reservations are retained. |

### Rehearse an ambiguous response

From the checkout, run the deterministic fixture that asserts retained reservations on ambiguous dispatch and the absence of a duplicate dispatch on retry.

~~~sh
cargo test --locked --test wallet signed_write_failures_charge_only_after_dispatch_and_audit_the_invocation
~~~

If a response goes missing on the live test run, look up the original task with `field task "$task_id"`. If you never received its ID, send the original operation again with the **same** business request ID and exact inputs. The client signs a fresh transport nonce. If the task reports `outcome_unknown`, inspect the test charge and its existing refunds in Stripe. Reconcile the amount, resulting refunds, and Signet grant counters before reviewing any new authorization. An ambiguous task does not release the reserved call and budget. A known preflight failure releases both.

## Teardown

In the Stripe dashboard, revoke the disposable test API key. Remove the handle and policy from Signet, then follow the [public wallet teardown](expose-wallet.md#teardown). The test charge and refund may remain visible in the sandbox payment history.

~~~sh
owner -X DELETE "$owner_api/accounts/stripe-test"
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy delete stripe-refund
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy delete stripe-ceiling
~~~
