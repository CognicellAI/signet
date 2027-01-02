---
title: Connect accounts and manage access
---
Suppose you’ve connected the shop account and paired Clara. Can she issue a refund yet? Check her grants.

A manifest pack defines the operations the wallet understands. Connecting the account supplies a credential. The provider decides what that credential can do. Within those limits, your grants and [wallet policies](policies.md) determine what Clara may do.

Use the [Owner Companion](owner-companion.md) for browser and terminal controls on the wallet host. Use the private key matching the enrolled owner key. The CLI signs protected changes. Direct API clients must supply the [owner proof](../reference/owner-api.md).

## 1. Install a manifest pack

Choose one installation method below. Set `wallet` to the directory you used at startup, for example `wallet="$HOME/.signet/wallet"`. Replace `./github` with your signed pack directory and `owner-private.jwk` with your signing key path. Set `publisher_did` to the identity you verified independently with the publisher.

```sh
# Stopped wallet (verifies publisher did:webvh signature)
signet --dir "$wallet" --owner-sign-key owner-private.jwk pack add ./github --publisher "$publisher_did"
```

If the wallet is running, install through its Owner Control API.

```sh
signet --dir "$wallet" --owner-sign-key owner-private.jwk pack install ./github --expected-publisher "$publisher_did"
```

Installing a pack creates **zero grants** and **zero discovery listings**. For local unsigned development packs only, pass `--allow-unsigned` (CLI) or `"allow_unsigned": true` (API).

## 2. Connect a provider account

How does your provider normally give you access? If it gives you a secret to store, use the static credential path. If it asks you to sign in and consent in a browser, see the OAuth steps below.

Static credentials (`http_auth` bearer, custom header key, Basic, pasted OAuth2 refresh profile, or SigV4 signing credentials) can be sealed with a signed `account connect` while running. Offline `account add` is limited to unprotected test wallets.

For providers supporting OAuth 2.1 + PKCE discovery, start the wallet with `--owner 127.0.0.1:8091` for the browser callback. Use the loopback Owner Control API for this flow.

1. Register `http://127.0.0.1:8091/oauth/callback` as the redirect URI with the provider.
2. Call `POST /api/v1/oauth/start` with `handle`, `provider`, `issuer`, `resource`, `client_id`, `client_auth_method`, and `scopes`.
3. Open the returned `authorization_url` in the owner's browser, review the consent screen, and confirm `GET /api/v1/accounts` lists the new handle once the callback finishes (transactions expire after 5 minutes).

### Check the account before granting access

Connecting seals a static credential locally. Signet does not probe the provider or claim an account is in test mode. Check the intended account and environment in the provider console. A handle such as `sandbox` is only a label. Private network review and OAuth flows remain separate.

Install the reviewed pack before connecting. For bearer authentication use `account connect` with the pack provider and exact origin. For local GET signing, supply a protected credential file to `account connect HANDLE --file FILE` with `type` set to `sigv4`, the pack's `provider` and signing `service`, and your `region`, `endpoint`, `access_key` and `secret_key`. Treat issued URLs like credentials until they expire.

**Upgrading a development wallet.** Keep an encrypted backup and the previous binary. Wallets with legacy provider-specific credential variants cannot open in this version.

Use the previous binary to review and revoke affected grants and disconnect those credentials before switching, or use a fresh wallet. Install reviewed packs, reconnect with generic credentials and review new grants.

Existing generic credentials require no conversion. A conflicting operation digest requires a separate wallet. Export and restore reject historical grants without a manifest digest, including revoked grants. Keep the original wallet and binary for that history.

### Connect a private HTTPS provider

By default Signet limits outgoing provider requests to public destinations. To connect a self-hosted service, install an operation for the service's exact origin. In the Owner Companion, open **Accounts → Seal a provider credential**, enter the HTTP credential, choose **private** or **loopback** and supply the exact IP addresses. Add the service’s CA certificate in PEM format if the wallet host does not trust it. A supplied CA bundle replaces system roots for this connection only. Never paste the CA private key.

For the CLI, save a credential like the following in an owner-only file. Replace the provider, origin, addresses and token with your own. The provider must have an installed operation.

```json
{
  "type": "http_auth",
  "provider": "git",
  "origin": "https://git.home.example:8443",
  "auth": {"scheme": "bearer", "token": "<owner secret>"},
  "network": {"access": "private", "allowed_addresses": ["192.168.1.50/32"]}
}
```

```sh
signet --dir "$wallet" --owner-sign-key owner-private.jwk account connect home-git --file credential.json
signet --dir "$wallet" account review-network home-git
```

The account starts blocked. **Review connection** checks DNS and sends an HTTPS HEAD request to the origin root without a token. Verify the handle, provider, origin including port, all addresses and the optional CA bundle fingerprint. Approval can make existing grants usable immediately. Choose **Trust this connection** or use the review ID in the CLI.

```sh
signet --dir "$wallet" --owner-sign-key owner-private.jwk account trust-network home-git --review-id "$review_id"
```

To disable access while retaining the credential and grants, use **Revoke network access** or run `signet --dir "$wallet" --owner-sign-key owner-private.jwk account revoke-network home-git`. It cannot recall previously dispatched requests. After a restore or handoff, repeat review and approval on the new host.

- Private access accepts exact RFC 1918 IPv4 or unique-local IPv6 addresses. Loopback requires its own selection. Ranges and mixed public/private DNS answers are rejected. Use one entry per address, optionally with /32 or /128.
- Signet checks the entire DNS answer set on each invocation. If addresses change, verify the new destination and replace the account. Removing an account revokes its grants.
- TLS verification stays enabled. Use an origin without a path or trailing slash. A literal IP needs a matching IP certificate.
- This applies to origin-bound bearer, Basic and header-key credentials. OAuth discovery, token refresh, AuthZEN and public wallet infrastructure retain public-only networking.

## 3. Pair an agent and set discovery listings

Use the [pairing commands](setup.md#4-connect-an-agent) for a terminal walkthrough. Set `agent_did` to the full paired DID from `signet agent list` before changing listings. The command below replaces the current list.

1. **Confirm pairing.** When an application initiates Connect, inspect its verified `app_origin`, `agent_did`, and `account_label` via `POST /api/v1/connect/inspect`, then sign and confirm with `POST /api/v1/connect/confirm`. Pairing establishes identity only and grants zero authority.
2. **Choose what the agent can discover.** Mark which `discovery-safe` operations each paired agent can see via `PUT /api/v1/agents/{did}/operation-listings`:

```sh
signet --dir "$wallet" --owner-sign-key owner-private.jwk agent listing set "$agent_did" github.issue.read.v1
```

Active standing grants also make their covered operations visible in `GetExtendedAgentCard` (assuming the operation has a `discovery-safe` schema).

## 4. Review, narrow, and revoke access

| To… | Owner action |
| --- | --- |
| Check a decision | Query `GET /api/v1/tasks` or stream `GET /api/v1/events` (SSE) and match `task_id`, `op`, `grant_id`, and `reason_code`. |
| Approve or narrow a pending task | Call `POST /api/v1/tasks/{id}/approve` with [reviewed consent](../reference/owner-api.md#approve-a-pending-task-post-apiv1tasksidapprove), `credential_handle` and optional tighter `limit_calls`, `budget_max`, `expires_in`, `target`, and `step_up` (`false` enables unattended reuse). |
| Deny a pending task | Call `POST /api/v1/tasks/{id}/deny`. |
| Add dynamic time, origin, or spend rules | Install a Cedar rule via `POST /api/v1/policies` or configure AuthZEN in `PUT /api/v1/settings` ([policies](policies.md)). |
| End one authorization | Call `POST /api/v1/grants/{id}/revoke`. Other grants remain independent. |
| End an agent relationship | Call `POST /api/v1/agents/{did}/disconnect` (revokes all grants for that agent and clears its `operation_listings`). |
| Remove a provider account | Call `DELETE /api/v1/accounts/{handle}` (removes the credential and revokes linked grants; revoke at the provider separately). |

A `TargetEnforced` storage link (such as an S3 presigned URL) issued before revocation may remain usable until its short TTL expires. See the [Owner Control API reference](../reference/owner-api.md) for full request schemas.
