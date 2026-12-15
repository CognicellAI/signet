"""Exercise stock a2a-sdk JSON-RPC, including the signed raw card response."""

import asyncio
import json
from uuid import uuid4

import httpx
from a2a.client import ClientConfig, ClientFactory
from a2a.types import (
    AgentCard,
    GetExtendedAgentCardRequest,
    GetTaskRequest,
    SendMessageRequest,
    TaskState,
)
from google.protobuf.json_format import ParseDict
from quickstart import local_wallet, pair, parser
from signet_client import SignetHttpxAuth
from signet_client.signer import sha256
from signet_client.verifier import validate_catalog


async def run(args):
    async with local_wallet(args.core, args.fixture) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        history = await pair(owner, http, signer, client, setup, assume_yes=True)
        card_url = client.endpoint.removesuffix("/a2a") + "/.well-known/agent-card.json"
        public_card = ParseDict(
            (await http.get(card_url)).raise_for_status().json(), AgentCard()
        )
        discovery = {}

        async def capture(response):
            body = response.request.content
            if json.loads(body)["method"] == "GetExtendedAgentCard":
                await response.aread()
                discovery.update(card=response.json()["result"], digest=sha256(body))

        async with httpx.AsyncClient(
            auth=SignetHttpxAuth(signer, client.wallet_did, client.endpoint),
            event_hooks={"response": [capture]},
            trust_env=False,
        ) as signed:
            native = ClientFactory(
                ClientConfig(httpx_client=signed, streaming=True)
            ).create(public_card)
            await native.get_extended_agent_card(GetExtendedAgentCardRequest())
            (operation,) = validate_catalog(
                await client.verifier.discovery(
                    client.wallet_did,
                    client.agent_did,
                    discovery["digest"],
                    history,
                    discovery["card"],
                )
            )
            (key,) = operation["input_schema"]["required"]
            rid = str(uuid4())
            invocation = ParseDict(
                {
                    "message": {
                        "messageId": rid,
                        "role": "ROLE_USER",
                        "parts": [
                            {
                                "data": {
                                    "action": "invoke",
                                    "wallet_did": client.wallet_did,
                                    "request_id": rid,
                                    "op": operation["op"],
                                    "args": {key: 7},
                                    "jit_grant": {
                                        "reason": "Read through native A2A",
                                        "requested_limit": 1, "requested_budget_max": None,
                                        "requested_ttl_secs": 300,
                                    },
                                }
                            }
                        ],
                    }
                },
                SendMessageRequest(),
            )

            async def send_to_pause():
                return [event async for event in native.send_message(invocation)]

            (initial,) = await asyncio.wait_for(send_to_pause(), 5)
            assert initial.task.status.state == TaskState.TASK_STATE_AUTH_REQUIRED, (
                initial
            )
            task_id = initial.task.id
            (
                await owner.post(
                    f"tasks/{task_id}/approve",
                    json={
                        "credential_handle": "demo",
                        "limit_calls": 1,
                    },
                )
            ).raise_for_status()
            task = await native.get_task(GetTaskRequest(id=task_id))
            assert (
                task.id == task_id
                and task.artifacts[0].parts[0].data.struct_value["reads"] == 1
            )
            print(
                "Native a2a-sdk verified discovery, ProtoJSON integers, stream close on approval, and GetTask."
            )


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
