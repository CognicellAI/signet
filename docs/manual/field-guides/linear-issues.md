---
title: Create and read a Linear issue over MCP
---

**Source baseline:** Signet 0.2.0 at commit `425d9a2fec443f104272107c785139e28f02aa55`. Use a checkout containing these guides and scripts. An independent live run of this guide is pending.

Use a test Linear workspace and team where you can consent to both read and write. The calling agent speaks signed A2A to Signet. The wallet uses OAuth to call `save_issue` and `get_issue` over MCP Streamable HTTP. Each manifest initializes its session and projects the provider-native `id`, `title` and `url`. The create step adds an issue visible to team members. [Linear MCP server](https://linear.app/docs/mcp)

## 1. Install the pack and connect through PKCE

Follow [public wallet setup](expose-wallet.md#2-initialize-the-wallet-and-publish-its-did-history) through `wallet create` on the owner machine. Install the checked-in unsigned pack while the wallet is stopped. The pack pins `linear.issue.create.v2` and `linear.issue.read.v3`.

~~~sh
"$core" --dir "$wallet" pack add packs/linear --allow-unsigned
~~~

Run `signet wallet start` and [pair the caller](expose-wallet.md#3-pair-from-a-second-machine). Use the owner shell for OAuth. Register a disposable public OAuth client at the Linear MCP issuer with the exact loopback callback. The issuer publishes its registration endpoint, supported methods and scopes in its [authorization-server metadata](https://mcp.linear.app/.well-known/oauth-authorization-server).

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
    client_auth_method:"none",oauth20_token_redirect_uri:true,scopes:["read","write"]}' |
  owner -X POST --data-binary @- "$owner_api/oauth/start" | jq -er .authorization_url
~~~

Open the resulting URL in the owner's browser **on the wallet machine** within five minutes. Choose the test workspace and approve the requested scopes. Keep the URL private because it contains OAuth transaction state. The callback runs on the loopback owner listener. Confirm `owner "$owner_api/accounts"` lists `linear-guide` with both operations.

~~~sh
encoded_agent=$(printf '%s' "$agent_did" | jq -sRr @uri)
owner -X PUT -d '{"operations":["linear.issue.create.v2","linear.issue.read.v3"]}' \
  "$owner_api/agents/$encoded_agent/operation-listings"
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
printf '%s\n' '{"credential_handle":"linear-guide","limit_calls":2,"expires_in":600,"step_up":false}' > "$work/approval.json"
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 approval approve "$task_id" --approval "$work/approval.json" | jq '{id,state,grant_id}'
~~~

On the caller, supply the same task ID to `field task`. Record the grant ID for the reader-role test, and use the precise `id` from the artifact for the read.

~~~sh
created=$(field task "$task_id")
create_grant=$(printf '%s' "$created" | jq -er .grant_id)
issue_id=$(printf '%s' "$created" | jq -er '.artifact.id')
printf '%s\n' "$created" | jq '.artifact | {id,title,url}'
~~~

## 3. Restrict the caller to reads and approve one read

On the owner, install a Cedar rule and set the caller's `role` label in the disposable wallet.

Use the current signet binary on the owner machine. Review each wallet-wide change in the terminal before confirming.

~~~sh
cat > "$work/linear-reader.cedar" <<'CEDAR'
@reason("linear_reader_only")
forbid(principal,action == Action::"linear.issue.create.v2",resource)
when { context.agent_labels.contains("role=reader") };
CEDAR
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy create --id linear-reader --file "$work/linear-reader.cedar" --revision 1 --wallet-wide
jq -cn --arg did "$agent_did" '{agent_labels:{($did):{role:"reader"}}}' |
  owner -X PUT --data-binary @- "$owner_api/settings"
~~~

Run an otherwise identical create with a fresh ID and the active create grant. Expect denial before dispatch.

~~~sh
# Caller
field invoke --op linear.issue.create.v2 --args "$create_args" \
  --request-id linear-reader-denied-1 --grant-id "$create_grant"
~~~

Then request the read by provider ID.

~~~sh
# Caller
read_args=$(jq -cn --arg id "$issue_id" '{id:$id}')
field invoke --op linear.issue.read.v3 --args "$read_args" \
  --request-id linear-read-1 \
  --jit '{"reason":"Read the issue just created","requested_budget_max":null,"requested_limit":2,"requested_ttl_secs":600,"step_up":false}'
~~~

Review the exact ID and approve on the owner with `signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 approval watch` using the read task ID. Run `field task "$task_id"` on the caller. Its artifact should match the create's ID, title and URL. Save the returned `grant_id` as `read_grant`.

## 4. Revoke and verify

Revoke the read and create grants on the owner, then try the same read with a fresh request ID on the caller. Supply the grant IDs in each shell.

~~~sh
# Owner
owner -X POST "$owner_api/grants/$read_grant/revoke"
owner -X POST "$owner_api/grants/$create_grant/revoke"
~~~

~~~sh
# Caller
field invoke --op linear.issue.read.v3 --args "$read_args" \
  --request-id linear-revoked-1 --grant-id "$read_grant"
~~~

### Expected failures

| Case | HTTP | JSON-RPC | Signal |
| --- | --- | --- | --- |
| Reader attempts a create inside its active grant | 403 | -32001 | Error message `linear_reader_only`. Owner event reason `policy_denied`. |
| Fresh read with the revoked grant | 403 | -32001 | Error message and owner event reason `grant_revoked`. |
| Changed issue ID under the same business request ID | 409 | -32010 | Owner event reason `request_conflict`. |
| Provider response is ambiguous after dispatch | 200 when the original task is retrieved | Result | `TASK_STATE_FAILED` with `outcome_unknown`. Reuse the original request ID, check the Linear team for the unique title and reconcile before deciding whether to authorize another create. |

If OAuth start reports `provider discovery failed`, check the issuer, resource and the [Linear protected-resource metadata](https://mcp.linear.app/.well-known/oauth-protected-resource/mcp). If the callback cannot connect, check the browser is on the wallet host and that the client registered the same loopback address, port and path. Record the exact failure and issuer metadata when diagnosing an interoperability change.

## Teardown

Delete or archive the test issue in Linear. Revoke the OAuth connection in Linear, then delete the handle and policy on the owner.

~~~sh
owner -X DELETE "$owner_api/accounts/linear-guide"
signet --dir "$wallet" --owner-url http://127.0.0.1:8091/api/v1 policy delete linear-reader
~~~

Follow the [public wallet teardown](expose-wallet.md#teardown).
