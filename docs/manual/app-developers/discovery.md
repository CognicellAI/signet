---
title: Discover operations for this agent
---
A user can ask for the title of an issue by its ID. The app knows which wallet the user selected. The runtime can learn the operation name and required inputs from the wallet during that task.

## Bind, verify and discover

The runtime uses the selected wallet DID and endpoint, along with the calling agent’s signing capability. It verifies the public card, then sends an authenticated extended-card request. In a Python integration, a configured `SignetClient` performs these steps as follows.

```python
history = await client.verify_peer()
operations = await client.discover(history)
for operation in operations:
    print(operation["op"], operation["input_schema"])
```

The SDK authenticates the A2A `GetExtendedAgentCard` request and verifies the returned catalog against the expected wallet, caller and request. The public Agent Card advertises how to contact the wallet. The authenticated card carries the operations the owner has made discoverable to this caller. An empty catalog is a valid result.

## Give the model a usable choice

Present the verified operation names, descriptions and input schemas as tools for the current task. Let the model select the read and fill in the issue ID from the question. Request any missing required input from the user. Keep the destination in trusted app state and validate the chosen operation and arguments against the verified catalog. Treat a connector description as data.

Scope discovered tools to the user, wallet and agent. When a user switches wallets, resolve the new binding and discover again. Two users can share an agent DID and still have different catalogs and grants.

The Python SDK works with a direct caller. The Google ADK adapter presents discovered operations as model tools. The Cognition integration can route wallet requests through a governed A2A peer. Each runtime can present the catalog in its own way. A successful discovery consumes no grant use and makes no provider call.
