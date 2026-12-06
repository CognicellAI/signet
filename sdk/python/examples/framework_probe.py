"""Measure the native chat-wrapper boundary with the same local wallet."""

import asyncio
import json

import httpx
from quickstart import local_wallet, pair, parser
from signet_client import SignetHttpxAuth


async def run(args):
    from a2a.types import AgentCard
    from agent_framework.a2a import A2AAgent
    from google.protobuf.json_format import ParseDict

    async with local_wallet(args.core, args.fixture) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        await pair(owner, http, signer, client, setup, assume_yes=True)
        base = client.endpoint.removesuffix("/a2a")
        card = ParseDict(
            (await http.get(base + "/.well-known/agent-card.json")).json(), AgentCard()
        )
        observed = []

        async def observe(response):
            request = json.loads(response.request.content)
            await response.aread()
            observed.append((request, response.status_code, response.json()))

        async with httpx.AsyncClient(
            auth=SignetHttpxAuth(signer, client.wallet_did, client.endpoint),
            event_hooks={"response": [observe]},
            trust_env=False,
        ) as signed:
            async with A2AAgent(agent_card=card, http_client=signed) as agent:
                # Shield the probe from wrapper-specific exception presentation.
                try:
                    await agent.run("Read resource 7")
                except Exception:
                    if not observed:
                        raise
            request, status, response = observed[-1]
            assert request["method"] in {"SendMessage", "SendStreamingMessage"}
            assert "text" in request["params"]["message"]["parts"][0]
            assert status == 400 and response["error"]["code"] == -32602
            print(
                "Microsoft A2AAgent reached Signet with a valid proof. The text-only request returned -32602."
            )

    try:
        from strands.agent.a2a_agent import A2AAgent as StrandsA2AAgent  # noqa: F401
    except ImportError as error:
        if "DataPart" not in str(error):
            raise
        print(
            "Strands A2AAgent could not import with a2a-sdk 1.4.0 because it expects the 0.3 DataPart type."
        )
    else:
        raise RuntimeError(
            "Re-evaluate Strands now that its A2A wrapper imports against v1"
        )


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
