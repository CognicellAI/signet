---
title: Glossary
---

“Clara wants to refund order 1042 through the shop’s test account.” In that sentence, Clara is the **caller**, issuing a refund is the **operation**, and the payment for order 1042 is the **target**.

You’ll see those terms together when you review a request.

| Term | Meaning in Signet |
| --- | --- |
| A2A | The protocol a caller uses to discover wallet operations, send signed requests and follow tasks. |
| Account | The particular provider account you connect, such as your shop’s test account. |
| Approval | Your decision to allow a particular request. Check whether it also asks for future access. |
| Caller | Software asking the wallet to act. It could be an AI agent or a reporting app. |
| Capability | A restricted means of acting, such as a signed download link that expires. |
| Credential | A secret the wallet uses to access an account, such as an API key. |
| Custody | Control over where secrets are held and how they can be used. |
| DID | A decentralized identifier. A wallet or caller uses it to establish a verifiable identity. |
| Grant | Permission for one caller to perform an operation within limits you set. |
| Operation | An action the wallet understands, such as reading an issue. |
| Owner Key | The owner keeps the private key and registers the public key so the wallet can check a signed decision. |
| Owner | Whoever decides what access to give. An operator looks after the running wallet. One person can do both. |
| Pack | A set of reviewed operation definitions. Each definition is called a manifest. |
| Pairing | Establishing which caller you’re dealing with. Pairing alone grants no access. |
| Policy | A rule that can restrict access or require approval. |
| Provider | The service that carries out the action, such as the shop’s payment service. |
| Request | A signed message asking for permission or for an action. The caller can retry the same request if a reply goes missing. |
| Revocation | Withdrawing a grant. A link already issued can remain usable until expiry. |
| Target | The specific resource an operation affects, such as the payment for an order. |
| Task | The wallet’s record of work you can follow while it waits for approval or a result. |

For field names such as `grant_id` and `task_id`, see the [identifier table](../reference/index.md#identifiers-at-a-glance).
