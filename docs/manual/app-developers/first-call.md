---
title: Connect an app to a wallet
---
Start with a user’s request and the wallet they selected. The app can be a chat interface, a scheduled job or a service. It needs a way to identify the caller, reach the wallet and deliver the result. The wallet and agent runtime can run in different environments.

## From question to result

1. **Establish the binding.** Obtain the selected wallet’s DID and endpoint through the connection flow. Verify its identity history and public Agent Card. Have the agent sign the introduction, let the wallet owner confirm it, and verify the signed confirmation. Store the binding with the correct app user or account.
2. **Discover available operations.** Pass the user’s question and wallet destination to the runtime. The runtime requests the authenticated extended Agent Card under the agent’s identity. For a question about an issue, it can select the advertised read operation and supply the issue ID using the returned schema.
3. **Submit one logical request.** Persist a request ID, send the signed invocation and retain the wallet task ID. The wallet uses its provider credential to perform an authorized read. The calling app receives the permitted result fields.
4. **Handle approval and completion.** If the wallet requires owner approval, show the pending state and resume the existing task after the decision. Deliver the result to the same user or job that asked for it.

The app needs access to the agent’s signing capability. The wallet operator manages the owner control token and provider credentials. A developer integrating a compatible runtime can use the A2A contract directly or use the Python SDK.

Continue with [discovery](discovery.md) and [task continuation](continuation.md). The [optional Python walkthrough](../source-walkthroughs.md#try-the-python-client) demonstrates the same lifecycle with a test resource.
