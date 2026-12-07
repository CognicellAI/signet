---
title: Connect accounts and manage access
---
A connector pack defines operations the wallet understands. Connecting a provider account gives the wallet a credential for that account. The account’s provider permissions set the upper bound on what the wallet can do. Grants limit what each agent may request under that authority.

## Connect a provider account

Check that the wallet has the pack and operation you need. If someone else operates the wallet, ask which pack version and publisher are installed. When connecting an OAuth-backed provider, open the authorization request from the wallet’s owner controls. Check the account, workspace and requested scopes on the provider’s consent screen. After the provider redirects back, confirm the account appears in the wallet under the expected handle. Use that handle when granting access. Keep the provider credential in wallet custody.

## Choose what the agent may use

Inspect the app origin and agent identity before confirming a pairing request. Choose which eligible operations the agent can discover. An active eligible grant can also make an operation visible. Discovery allows the agent to form a request. Execution checks the current grant, target, expiry, available allowance and wallet policy.

A standing grant can cover several requests. You can also review an individual pending task or require fresh approval for each use. For example, a team could allow routine issue reads while requiring approval for each comment.

| To… | Owner action |
| --- | --- |
| Check a decision | Match the task ID with the operation, grant and outcome in the wallet’s activity records. The recent-event window is bounded. Ask the operator about longer retention. |
| End one authorization | Revoke the specific grant. Other grants are evaluated independently. |
| End an agent relationship | Disconnect the agent from the wallet. |
| Remove a provider account | Remove the stored credential and revoke its linked grants. Use the provider’s controls to revoke access at the provider as well. |

A storage link issued before revocation may remain usable until it expires. For technical details about owner controls, see the [interface reference](../reference/index.md).
