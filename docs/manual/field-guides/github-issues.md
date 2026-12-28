---
title: Read and comment on a GitHub issue
---

**Source baseline:** Signet 0.2.0 at commit `425d9a2fec443f104272107c785139e28f02aa55`. Use a checkout containing these guides and scripts. An independent live run of this guide is pending.

Use a test repository and an existing issue. Create a fine-grained personal access token restricted to that repository with Issues read and write. Read returns the issue state. Write creates a visible comment with the token owner's identity. Each grant pins the repository owner, repository and issue number. [GitHub fine-grained personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token)

## 1. Install the manifests and connect the account

Follow [public wallet setup](expose-wallet.md#2-initialize-the-wallet-and-publish-its-did-history) through `wallet create` on the owner machine. Before `wallet start`, install both reviewed files. The checkout provides individual manifests for GitHub.

~~~sh
"$core" --dir "$wallet" manifest add tests/fixtures/packs/github/github.issue.read.v1.json
"$core" --dir "$wallet" manifest add tests/fixtures/packs/github/github.issue.comment.v1.json
python3 - <<'PY' | "$core" --dir "$wallet" account add github-guide
from getpass import getpass
import json
print(json.dumps({
    "type": "http_auth", "provider": "github", "origin": "https://api.github.com",
    "auth": {"scheme": "bearer", "token": getpass("GitHub test token: ")},
}))
PY
~~~

Run `signet wallet start` and [pair the caller](expose-wallet.md#3-pair-from-a-second-machine). The caller's shell now has `field`. The owner shell has `owner` and `owner_api`. The token stays in the wallet's encrypted custody.

On the owner machine, list the two operations for the paired agent.

~~~sh
encoded_agent=$(printf '%s' "$agent_did" | jq -sRr @uri)
owner -X PUT -d '{"operations":["github.issue.read.v1","github.issue.comment.v1"]}' \
  "$owner_api/agents/$encoded_agent/operation-listings"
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
printf '%s\n' '{"credential_handle":"github-guide","limit_calls":2,"expires_in":600,"step_up":false}' > "$work/approval.json"
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 approval approve "$task_id" --approval "$work/approval.json" | jq '{id,state,grant_id}'
~~~

On the caller, run `field task "$task_id"` using the read task ID. Expect `TASK_STATE_COMPLETED`, an artifact containing `state`, and a `grant_id`. Save the ID as `read_grant` for the negative test. Confirm the state on GitHub.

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
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy create --id github-hours --file "$work/github-hours.cedar" --revision 1 --wallet-wide

# Set the same repo_owner, repo and numeric issue you reviewed.
jq -cn --arg did "$agent_did" --arg owner "$repo_owner" \
  --arg repo "$repo" --argjson issue "$issue" --argjson until "$(($(date +%s) + 600))" \
  '{agent_did:$did,credential_handle:"github-guide",op:"github.issue.comment.v1",
    target:{owner:$owner,repo:$repo,issue:$issue},limit_calls:2,budget_max:null,
    expires_at:$until,step_up:true,approval_ttl:300}' > "$work/standing-grant.json"
comment_grant=$(signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 grant create --cli-input-json "$work/standing-grant.json" | jq -er .id)
printf '%s\n' "$comment_grant"
~~~

Share the grant ID with the caller. On the caller:

~~~sh
comment_args=$(printf '%s' "$target" | jq -c '. + {body:"Signet field guide test comment"}')
field invoke --op github.issue.comment.v1 --args "$comment_args" \
  --request-id github-comment-1 --grant-id "$comment_grant"
~~~

Expect `TASK_STATE_AUTH_REQUIRED`. Review the exact comment and target on the owner machine. Approve the pending task with `owner -X POST -d '{}' "$owner_api/tasks/$task_id/approve"` using the comment task ID. Retrieve it with `field task "$task_id"` on the caller. Verify the projected `comment_id` and `url` against GitHub.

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
owner -X POST "$owner_api/grants/$read_grant/revoke"
owner -X POST "$owner_api/grants/$comment_grant/revoke"
~~~

~~~sh
# Caller: same valid target, fresh request.
field invoke --op github.issue.read.v1 --args "$target" \
  --request-id github-revoked-1 --grant-id "$read_grant"
~~~

### Expected failures and approval

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| Wrong repo with explicit grant | 403 | -32001 | Error message `target outside grant`. Owner event reason `policy_denied`. |
| Fresh request with revoked grant | 403 | -32001 | Error message and owner event reason `grant_revoked`. |
| After-hours comment before approval | 200 | Result | `TASK_STATE_AUTH_REQUIRED`. Cedar reason `github_after_hours` identifies the rule. An expired approval cannot dispatch. |
| Reuse a request ID with a changed issue or body | 409 | -32010 | Owner event reason `request_conflict`. |
| Response lost after comment dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown` if the effect is ambiguous. Recover the original task by retrying the same ID and arguments. Check the issue before authorizing any new write. |

Inspect owner events by caller request ID with `owner "$owner_api/events/recent"`. The caller script prints HTTP and JSON-RPC codes without returning owner telemetry.

## Teardown

Delete the test comment in GitHub and revoke the token at GitHub. Remove the sealed handle using `owner -X DELETE "$owner_api/accounts/github-guide"` and the policy using `signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy delete github-hours`. Follow the [public wallet teardown](expose-wallet.md#teardown).
