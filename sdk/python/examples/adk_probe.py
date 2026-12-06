"""Run the SDK through stock Google ADK with a scripted, offline model."""

import asyncio
import json
from contextlib import AsyncExitStack

from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types
from quickstart import local_wallet, pair, parser
from signet_adk import SignetToolset, WalletBinding, result_for_tool


class DiscoveringModel(BaseLlm):
    """Select the operation and field only from the declarations ADK supplies."""

    async def generate_content_async(self, llm_request, stream=False):
        last = llm_request.contents[-1].parts[0]
        if last.function_response:
            part = types.Part(text=json.dumps(last.function_response.response))
        else:
            (declaration,) = llm_request.config.tools[0].function_declarations
            (field,) = declaration.parameters_json_schema["required"]
            part = types.Part(
                function_call=types.FunctionCall(
                    name=declaration.name,
                    args={field: int(last.text)},
                )
            )
        yield LlmResponse(content=types.Content(role="model", parts=[part]))


async def run(args):
    async with AsyncExitStack() as stack:
        wallets = [
            await stack.enter_async_context(local_wallet(args.core, args.fixture))
            for _ in range(2)
        ]
        bindings = {}
        for user, (setup, owner, http, signer, client) in zip(
            ("alice", "carol"), wallets, strict=True
        ):
            history = await pair(owner, http, signer, client, setup, assume_yes=True)
            bindings[user, "test"] = WalletBinding(client, history)

        toolset = SignetToolset(
            lambda user, session: bindings.get((user, session)), jit_limit=2
        )
        runner = InMemoryRunner(
            app_name="signet",
            agent=LlmAgent(
                name="sdk_demo",
                model=DiscoveringModel(model="offline"),
                tools=[toolset],
            ),
        )
        for user in ("alice", "carol"):
            await runner.session_service.create_session(
                app_name="signet", user_id=user, session_id="test"
            )

        async def send(user, part):
            return [
                event
                async for event in runner.run_async(
                    user_id=user,
                    session_id="test",
                    new_message=types.Content(role="user", parts=[part]),
                )
            ]

        def function_response(events):
            return next(
                response
                for event in events
                for response in event.get_function_responses()
            )

        alice_events, carol_events = await asyncio.gather(
            send("alice", types.Part(text="7")),
            send("carol", types.Part(text="7")),
        )
        alice = function_response(alice_events)
        carol = function_response(carol_events)
        assert (
            alice.response["state"]
            == carol.response["state"]
            == "TASK_STATE_AUTH_REQUIRED"
        )
        assert alice.id and alice.response["task_id"] != carol.response["task_id"]

        setup, owner, http, signer, client = wallets[0]
        task_id = alice.response["task_id"]
        (
            await owner.post(
                f"tasks/{task_id}/approve",
                json={
                    "credential_handle": "demo",
                    "limit_calls": 2,
                    "step_up": False,
                },
            )
        ).raise_for_status()
        completed = await client.get_task(task_id)
        result = result_for_tool(completed)
        resumed = await send(
            "alice",
            types.Part(
                function_response=types.FunctionResponse(
                    id=alice.id,
                    name=alice.name,
                    response=result,
                )
            ),
        )
        assert any(
            event.content
            and any(
                part.text and '"reads": 1' in part.text
                for part in event.content.parts or []
            )
            for event in resumed
        )
        second = function_response(await send("alice", types.Part(text="7")))
        assert second.response["artifact"] == {"reads": 2, "status": "available"}
        (await owner.post(f"grants/{completed.grant_id}/revoke")).raise_for_status()
        after = function_response(await send("alice", types.Part(text="7")))
        assert after.response["state"] == "TASK_STATE_AUTH_REQUIRED"
        assert (
            await wallets[1][-1].get_task(carol.response["task_id"])
        ).state == "TASK_STATE_AUTH_REQUIRED"
        print(
            "ADK verified discovery, original-task approval and resume, unattended read, revocation and wallet isolation."
        )


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
