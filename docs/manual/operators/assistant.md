---
title: Let an assistant draft a permission
---

You’d like an assistant to check your proposed refund rules. What does it need to see? A few examples and the limits you intend to set are enough. You’ll review the draft yourself, without giving the assistant wallet access or calling Stripe.

## 1. Separate drafting from approval

Run the assistant separately from the owner wallet. A process running as your OS user may be able to read owner credentials. For an untrusted assistant, use an isolated environment without the wallet directory, socket, signer, shell access to the owner host or provider credentials. A prompt alone cannot enforce this boundary.

On the owner host, inspect the installed contract and pinned policies from the [CLI exercise](cli.md).

```sh
export SIGNET_PROFILE=sandbox
signet pack describe stripe.refund.create.v1 --plain
signet policy describe stripe-review
signet policy describe stripe-ceiling
```

Share only a redacted operation description, the intended thresholds and synthetic identifiers. Do not send tokens, private keys, approval proofs or production charge IDs.

## 2. Request two draft files

Paste this in the isolated assistant session.

```text
Return two JSON documents only. Do not run commands or invoke tools.

For change.json use a top-level grant with agent_did "REPLACE_DID",
credential_handle "REPLACE_HANDLE", op "stripe.refund.create.v1",
target {charge:"ch_example", currency:"usd", max_amount_cents:7500},
limit_calls 3, budget_max 7500, expires_at 0 as an expired placeholder,
step_up false, and attachments for stripe-review and stripe-ceiling.
Each attachment uses policy_id and policy_revision "1".
Do not create policies, widen the target or remove a limit.

For cases.json use a scenarios array. Each case has name, grant_id
"$new", args containing charge, currency and amount_cents, and
expected containing verdict. Expect allow at 2500, step_up at 2501
and 5000, deny at 5001, and deny for a different charge at 100.
```

## 3. Review locally

Read both files as text. Reject commands, deletion or rebind instructions, new policies, unexpected identifiers, missing limits or extra fields. Check that simulated requests actually exercise the proposed rules. Substitute the real paired DID, account handle and test charge locally. Keep the wrong-charge case different. Replace zero with the intended absolute Unix expiry in seconds. For an exact two-hour cutoff, a safer shortcut is to use your own `grant template` from [configuration as code](configuration.md) as the change and keep only the assistant's cases.

```sh
signet validate change.json
signet plan change.json --cases cases.json --out owner-review.json
```

A passing suite tells you how the wallet handled the examples you supplied. Check separately that you’re in the sandbox, that the provider shows the expected charge and that no other grant covers the action.

If a result surprises you, stop and share only redacted results when asking for an explanation. Never give an assistant owner access to fix a failed plan.

## 4. Decide as owner

For a rehearsal, discard the draft and plan. No grant was issued. For actual use, review `signet --owner-sign-key owner-private.jwk apply owner-review.json` in your trusted terminal and confirm only if the scope still matches. Record the issued ID. Use `signet grant authority GRANT_ID` to check it and `signet grant revoke GRANT_ID` to withdraw it.

An agent that later uses the permission signs as its own DID. The [MCP bridge](../app-developers/local-mcp-bridge.md) is optional for invocation. It has no role in the owner review above.
