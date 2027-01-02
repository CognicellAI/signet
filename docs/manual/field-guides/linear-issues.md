---
title: Create and read a Linear issue over MCP
---

Use the guide, scripts and binary from the same checkout. An independent live run of this guide is pending.

Choose a test Linear workspace and team where you can authorize both reads and writes. Creating an issue makes it visible to the team.

The caller sends signed A2A requests to Signet. The wallet uses OAuth to call `save_issue` and `get_issue` on the [Linear MCP server](https://linear.app/docs/mcp) over MCP Streamable HTTP. Each manifest initializes a session and returns the issue’s `id`, `title` and `url`.

## 1. Install the pack and connect through PKCE

Start with [public wallet setup](expose-wallet.md) and complete steps 1–3, including pairing. Keep both shells open so the functions and variables carry over. Skip the dummy S3 account. Use `owner_cli` in the owner shell and `field` on the caller machine. Review the unsigned fixture before installing it.

~~~sh
owner_cli pack install packs/linear --allow-unsigned
~~~

Register a disposable public OAuth client at the Linear MCP issuer with the exact loopback callback. The issuer publishes its registration endpoint, supported methods and scopes in its [authorization-server metadata](https://mcp.linear.app/.well-known/oauth-authorization-server).

~~~sh
client_id=$(curl --fail-with-body -sS \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"Signet field guide","redirect_uris":["http://127.0.0.1:8091/oauth/callback"],
       "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
       "token_endpoint_auth_method":"none","scope":"read write"}' \
  https://mcp.linear.app/register | jq -er .client_id)

jq -cn --arg client "$client_id" \
  '{handle:"linear-guide",provider:"linear",issuer:"https://mcp.linear.app",
    resource:"https://mcp.linear.app/mcp",client_id:$client,
    client_auth_method:"none",oauth20_token_redirect_uri:true,scopes:["read","write"]}' > "$work/oauth.json"
owner_cli account oauth "$work/oauth.json" | jq -er .authorization_url
~~~

Open the resulting URL in the owner's browser **on the wallet machine** within five minutes. Choose the test workspace and approve the requested scopes. Keep the URL private because it contains OAuth transaction state. The callback runs on the loopback owner listener. Confirm `owner "$owner_api/accounts"` lists `linear-guide` with both operations.

~~~sh
owner_cli agent listing set "$agent_did" linear.issue.create.v2 linear.issue.read.v3
~~~

On the caller machine run `field discover | jq -r '.[].op'`. Look for the two operation IDs.

## 2. Create one test issue

Set `team` to the test team's Linear key and choose a recognizable unique title. The first use requires approval. Run this on the caller:

~~~sh
team='TEST'
create_args=$(jq -cn --arg team "$team" --arg title "Signet field guide $(date +%s)" \
  '{team:$team,title:$title}')
field invoke --op linear.issue.create.v2 --args "$create_args" \
  --request-id linear-create-1 \
  --jit '{"reason":"Create a test issue in the named team","requested_budget_max":null,"requested_limit":2,"requested_ttl_secs":600,"step_up":false}'
~~~

On the owner, inspect `owner "$owner_api/tasks?state=TASK_STATE_AUTH_REQUIRED"`. Match the test team and exact title, then approve the pending task. This grants two calls so you can verify a policy denial with an otherwise valid grant.

~~~sh
task_id='paste the create task ID'
# Match the task ID and select linear-guide after checking the requested limits.
owner_cli approval watch
~~~

For this test, approve two calls over 600 seconds and allow the second without routine approval. Stop the watcher with Ctrl+C after the result appears.

On the caller machine, pass the same task ID to `field task`. Keep two values from the result. You’ll use the grant ID to test the wallet restriction and the exact `id` in the returned artifact to look up the issue.

~~~sh
created=$(field task "$task_id")
create_grant=$(printf '%s' "$created" | jq -er .grant_id)
issue_id=$(printf '%s' "$created" | jq -er '.artifact.id')
printf '%s\n' "$created" | jq '.artifact | {id,title,url}'
~~~

## 3. Restrict the caller to reads and approve one read

On the owner, install a Cedar rule that blocks issue creation for every caller in this disposable wallet.

Use the current signet binary on the owner machine. Review each wallet-wide change in the terminal before confirming.

~~~sh
cat > "$work/linear-reader.cedar" <<'CEDAR'
@reason("linear_reader_only")
forbid(principal,action == Action::"linear.issue.create.v2",resource);
CEDAR
owner_cli policy create --id linear-reader --file "$work/linear-reader.cedar" --revision 1 --wallet-wide
~~~

Run an otherwise identical create with a fresh ID and the active create grant. Expect denial before dispatch.

~~~sh
# Caller
field invoke --op linear.issue.create.v2 --args "$create_args" \
  --request-id linear-reader-denied-1 --grant-id "$create_grant"
~~~

Now ask to read the issue you created. Use Linear’s provider ID from the artifact.

~~~sh
# Caller
read_args=$(jq -cn --arg id "$issue_id" '{id:$id}')
field invoke --op linear.issue.read.v3 --args "$read_args" \
  --request-id linear-read-1 \
  --jit '{"reason":"Read the issue just created","requested_budget_max":null,"requested_limit":2,"requested_ttl_secs":600,"step_up":false}'
~~~

Review the exact ID and approve on the owner with `owner_cli approval watch` using the read task ID. Run `field task "$task_id"` on the caller. Its artifact should match the create's ID, title and URL. Save the returned `grant_id` as `read_grant`.

## 4. Revoke and verify

Revoke the read and create grants on the owner, then try the same read with a fresh request ID on the caller. Supply the grant IDs in each shell.

~~~sh
# Owner
owner_cli grant revoke "$read_grant"
owner_cli grant revoke "$create_grant"
~~~

~~~sh
# Caller
field invoke --op linear.issue.read.v3 --args "$read_args" \
  --request-id linear-revoked-1 --grant-id "$read_grant"
~~~

### Expected failures

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| Caller attempts a create inside its active grant | 403 | -32001 | Caller receives `policy_denied`. |
| Fresh read with the revoked grant | 403 | -32001 | Caller receives `policy_denied`. Check owner activity for `grant_revoked`. |
| Changed issue ID under the same business request ID | 409 | -32010 | Owner event reason `request_conflict`. |
| Provider response is ambiguous after dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown`. Reuse the original request ID, check the Linear team for the unique title and reconcile before deciding whether to authorize another create. |

If OAuth start reports `provider discovery failed`, check the issuer, resource and the [Linear protected-resource metadata](https://mcp.linear.app/.well-known/oauth-protected-resource/mcp). If the callback cannot connect, check the browser is on the wallet host and that the client registered the same loopback address, port and path. Record the exact failure and issuer metadata when diagnosing an interoperability change.

## Teardown

Delete or archive the test issue in Linear. Revoke the OAuth connection in Linear, then delete the handle and policy on the owner.

~~~sh
owner_cli account rm linear-guide
owner_cli policy delete linear-reader
~~~

Follow the [public wallet teardown](expose-wallet.md#teardown).
