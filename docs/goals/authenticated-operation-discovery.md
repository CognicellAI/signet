# Authenticated operation discovery

Implement the [A2A discovery proposal](../proposals/authenticated-a2a-operation-discovery.md). A paired agent learns the available operations and their request schemas from a signed, caller-specific wallet card. Discovery must preserve owner visibility, manifest pins, independent grants and quota. Cover privacy, revocation, replay, transfer and response bounds.

Exercise an outbound gateway / delegated signer with an explicit method policy for the agent and wallet before considering a gateway change. Use the task-bound A2A transport and return the digest of the serialized discovery request with the signed card.

Prove the host integration with a fresh FinBrief task for a hosted peer agent. FinBrief supplies only the user’s question (including the issue reference) and verified wallet destination. The peer verifies discovery, chooses the operation, obtains any required approval, reads the issue and returns its identifier, title and URL. Capture the submitted task and correlated evidence. A direct wallet call, a synthetic agent or a preconfigured operation is insufficient for the staging gate.
