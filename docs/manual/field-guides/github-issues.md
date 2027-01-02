---
title: Read and comment on a GitHub issue
---

Use the guide, scripts and binary from the same checkout. An independent live run of this guide is pending.

Choose an existing issue in a test repository. The read exercise returns its state. The write exercise posts a visible comment under the token owner’s identity.

Create a fine-grained personal access token restricted to that repository with Issues read and write. Each grant pins the repository owner, repository and issue number. [GitHub fine-grained personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token)

## 1. Install the manifests and connect the account

Start with [public wallet setup](expose-wallet.md) and complete steps 1–3, including pairing. Keep both shells open so the functions and variables carry over. Skip the dummy S3 account. Use `owner_cli` in the owner shell and `field` on the caller machine. Review the unsigned fixture before installing it.

~~~sh
owner_cli pack install tests/fixtures/packs/github --allow-unsigned
owner_cli account connect github-guide --provider github --origin https://api.github.com
~~~

On the owner machine, list the two operations for the paired agent.

~~~sh
owner_cli agent listing set "$agent_did" github.issue.read.v1 github.issue.comment.v1
~~~

On the caller, run `field discover | jq -r '.[].op'`. Look for both operation IDs.

## 2. Read one issue with approval

On the caller, fill in the real repository and issue number. Use a new request ID for a new logical operation. Reuse the same ID and arguments to recover a result after a lost response.

~~~sh
repo_owner='your-github-user'
repo='your-test-repo'
issue=1
target=$(jq -cn --arg owner "$repo_owner" --arg repo "$repo" --argjson issue "$issue" \
  '{owner:$owner,repo:$repo,issue:$issue}')
field invoke --op github.issue.read.v1 --args "$target" --request-id github-read-1 \
  --jit '{"reason":"Read one test issue","requested_budget_max":null,"requested_limit":2,"requested_ttl_secs":600,"step_up":false}'
~~~

Expect `TASK_STATE_AUTH_REQUIRED`. On the owner machine, inspect the pending request and approve two reads of the displayed issue within ten minutes. Keep the task ID and grant ID handy.

~~~sh
owner "$owner_api/tasks?state=TASK_STATE_AUTH_REQUIRED"
task_id='paste the read task ID'
# Match the task ID and select github-guide after checking the requested limits.
owner_cli approval watch
~~~

For this test, approve two calls over 600 seconds and allow the second without routine approval. Stop the watcher with Ctrl+C after the result appears.

On the caller machine, run `field task "$task_id"` with the ID of the read task. Look for `TASK_STATE_COMPLETED` and compare the returned `state` with the issue on GitHub.

Save the returned `grant_id` as `read_grant`. You’ll use it later to check whether the same permission works on a different repository.

## 3. Require fresh approval for comments

On the owner machine, install a Cedar rule for comments outside 09:00–17:00 UTC. The standing comment grant below also requests fresh approval during office hours.

Use the current signet binary on the owner machine. Review each wallet-wide change in the terminal before confirming.

~~~sh
cat > "$work/github-hours.cedar" <<'CEDAR'
@effect("step_up")
@reason("github_after_hours")
forbid(principal,action == Action::"github.issue.comment.v1",resource)
when { (context.hour_utc < 9 || context.hour_utc >= 17) &&
       !context.approved_step_ups.contains("github-hours@1") };
CEDAR
owner_cli policy create --id github-hours --file "$work/github-hours.cedar" --revision 1 --wallet-wide

# Set the same repo_owner, repo and numeric issue you reviewed.
jq -cn --arg did "$agent_did" --arg owner "$repo_owner" \
  --arg repo "$repo" --argjson issue "$issue" --argjson until "$(($(date +%s) + 600))" \
  '{agent_did:$did,credential_handle:"github-guide",op:"github.issue.comment.v1",
    target:{owner:$owner,repo:$repo,issue:$issue},limit_calls:2,budget_max:null,
    expires_at:$until,step_up:true,approval_ttl:300}' > "$work/standing-grant.json"
comment_grant=$(owner_cli grant create --cli-input-json "$work/standing-grant.json" | jq -er .id)
printf '%s\n' "$comment_grant"
~~~

Share the grant ID with the caller. On the caller:

~~~sh
comment_args=$(printf '%s' "$target" | jq -c '. + {body:"Signet field guide test comment"}')
field invoke --op github.issue.comment.v1 --args "$comment_args" \
  --request-id github-comment-1 --grant-id "$comment_grant"
~~~

Expect `TASK_STATE_AUTH_REQUIRED`. Review the exact comment and target on the owner machine. Approve the pending task with `owner_cli approval approve "$task_id"` using the comment task ID. Retrieve it with `field task "$task_id"` on the caller. Verify the projected `comment_id` and `url` against GitHub.

## 4. Check target bounds and revoke

From the caller, try a different repository with the read grant that has an unused call. Then revoke both grants on the owner machine and send a fresh read for the original target.

~~~sh
# Caller: wrong repository.
wrong_target=$(printf '%s' "$target" | jq -c '.repo = "different-repository"')
field invoke --op github.issue.read.v1 --args "$wrong_target" \
  --request-id github-wrong-repo-1 --grant-id "$read_grant"
~~~

~~~sh
# Owner: substitute the two grant IDs before running.
owner_cli grant revoke "$read_grant"
owner_cli grant revoke "$comment_grant"
~~~

~~~sh
# Caller: same valid target, fresh request.
field invoke --op github.issue.read.v1 --args "$target" \
  --request-id github-revoked-1 --grant-id "$read_grant"
~~~

### Expected failures and approval

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| Wrong repo with explicit grant | 403 | -32001 | Caller receives `policy_denied`. |
| Fresh request with revoked grant | 403 | -32001 | Caller receives `policy_denied`. Check owner activity for `grant_revoked`. |
| After-hours comment before approval | 200 | Result | `TASK_STATE_AUTH_REQUIRED`. Cedar reason `github_after_hours` identifies the rule. An expired approval cannot dispatch. |
| Reuse a request ID with a changed issue or body | 409 | -32010 | Owner event reason `request_conflict`. |
| Response lost after comment dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown` if the effect is ambiguous. Recover the original task by retrying the same ID and arguments. Check the issue before authorizing any new write. |

Inspect owner events by caller request ID with `owner "$owner_api/events/recent"`. The caller script prints HTTP and JSON-RPC codes without returning owner telemetry.

## Teardown

Delete the test comment in GitHub and revoke the token at GitHub. Remove the sealed handle using `owner_cli account rm github-guide` and the policy using `owner_cli policy delete github-hours`. Follow the [public wallet teardown](expose-wallet.md#teardown).
