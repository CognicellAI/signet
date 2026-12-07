---
title: Troubleshoot a wallet request
---
Start with the wallet DID, agent DID, request ID and wallet task ID if one exists. For a multi-user app, confirm the wallet belongs to the user who started the task.

| What you see | What to check |
| --- | --- |
| Agent can reach a wallet but cannot verify it | Check the configured DID, current public history, advertised endpoint and signature. A move may have changed where the client should connect. |
| Agent sees an empty catalog | Confirm pairing and the wallet owner’s operation listing for this agent. Check that the installed operation is eligible for discovery. |
| Operation is visible but execution is denied | Compare the target, credential, expiry, remaining uses and applicable policy with the request. A catalog entry only makes the operation requestable. |
| Task is waiting on authorization | The wallet owner reviews the pending task. The caller can subscribe or poll the existing task ID and resume its own saved task. |
| Provider login succeeded but a request fails | Check which account and scopes were authorized and which credential the grant uses. Provider consent and wallet authorization are separate checks. |
| A write has an unknown outcome | Check provider evidence through an authorized channel. The wallet may have spent the grant use. Blindly submitting a new request could repeat the mutation. |
| Wallet completed but the chat has no answer | Look for the app’s continuation, its fetch of the completed task and delivery to the original user. |
| Signed pack install fails | Check the expected publisher, manifest digest, version and availability of the publisher’s DID history. With an offline history directory configured, supply the publisher history there. |

To follow one request across systems, use the wallet’s events or collector traces and compare task and request IDs. A link-issuance trace proves the wallet issued the link. To determine whether anyone redeemed it, consult the storage provider’s access records.
