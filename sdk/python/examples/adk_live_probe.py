"""Check discovery with stock ADK and OpenRouter GLM 5.3 Flash."""

import asyncio
import json
import os

from google.adk.agents import LlmAgent
from google.adk.models.lite_llm import LiteLlm, LiteLLMClient
from google.adk.runners import InMemoryRunner
from google.genai import types
from quickstart import local_wallet, pair, parser
from signet_adk import SignetToolset, WalletBinding, result_for_tool

MODEL = "z-ai/glm-5.3-flash"
QUESTION = "What is the current status of resource 7?"
FOLLOW_UP = "Can you check the current status of resource 7 again?"


class ObservedModelClient(LiteLLMClient):
    """Capture public response IDs and the tools ADK supplies on each call."""

    def __init__(self):
        self.calls = []

    async def acompletion(self, model, messages, tools, **kwargs):
        response = await super().acompletion(model, messages, tools, **kwargs)
        self.calls.append(
            {
                "id": response.id,
                "model": response.model,
                "user_inputs": [
                    item["content"] for item in messages if item["role"] == "user"
                ],
                "tools": [item["function"]["name"] for item in tools or []],
            }
        )
        return response


def model_call(events):
    (call,) = [call for event in events for call in event.get_function_calls()]
    return {"name": call.name, "args": call.args}


def tool_response(events):
    (response,) = [
        response for event in events for response in event.get_function_responses()
    ]
    return response


def answer(events):
    replies = [
        part.text
        for event in events
        if event.author == "wallet_reader" and event.content
        for part in event.content.parts or []
        if part.text and not part.thought
    ]
    assert replies, "The model returned no answer"
    final = replies[-1]
    assert "resource 7" in final.lower() and "available" in final.lower(), final
    assert "TASK_STATE_" not in final and "task id" not in final.lower(), final
    return final


async def run(args):
    if not os.environ.get("OPENROUTER_API_KEY"):
        raise SystemExit("Set OPENROUTER_API_KEY before running the live probe")
    async with local_wallet(args.core, args.fixture) as (
        setup,
        owner,
        http,
        signer,
        wallet,
    ):
        history = await pair(owner, http, signer, wallet, setup, assume_yes=True)
        exchanges = []
        verified_tools = []

        async def observe_wallet(request):
            if request.method != "POST" or str(request.url) != wallet.endpoint:
                return
            frame = json.loads(request.content)
            method = frame["method"]
            evidence = {
                "method": method,
                "signed": request.headers["authorization"].startswith("Bearer "),
            }
            if method == "SendMessage":
                data = frame["params"]["message"]["parts"][0]["data"]
                evidence.update(
                    op=data["op"], args=data["args"], request_id=data["request_id"]
                )
            exchanges.append(evidence)

        http.event_hooks["request"].append(observe_wallet)
        model_client = ObservedModelClient()

        async def observe_tools(callback_context, llm_request):
            if not verified_tools:
                verified_tools.extend(
                    declaration.model_dump(exclude_none=True)
                    for tool in llm_request.config.tools
                    for declaration in tool.function_declarations or []
                )

        runner = InMemoryRunner(
            app_name="signet",
            agent=LlmAgent(
                name="wallet_reader",
                instruction="Use available wallet tools for current information. "
                "If a call awaits owner approval, wait for the result. "
                "Answer the user's question using the data in the tool artifact. "
                "Keep task IDs and workflow states out of the user-facing answer.",
                model=LiteLlm(
                    model=f"openrouter/{MODEL}",
                    llm_client=model_client,
                    temperature=0,
                    max_tokens=1536,
                    timeout=60,
                    num_retries=0,
                ),
                tools=[
                    SignetToolset(
                        lambda user, session: (
                            WalletBinding(wallet, history)
                            if (user, session) == ("demo", "test")
                            else None
                        ),
                        jit_limit=2,
                    )
                ],
                before_model_callback=observe_tools,
            ),
        )
        await runner.session_service.create_session(
            app_name="signet", user_id="demo", session_id="test"
        )

        async def send(part):
            return [
                event
                async for event in runner.run_async(
                    user_id="demo",
                    session_id="test",
                    new_message=types.Content(role="user", parts=[part]),
                )
            ]

        first_events = await send(types.Part(text=QUESTION))
        first_call = model_call(first_events)
        pending = tool_response(first_events)
        assert pending.response["state"] == "TASK_STATE_AUTH_REQUIRED"
        assert model_client.calls[0]["user_inputs"] == [QUESTION]
        assert exchanges[0]["method"] == "GetExtendedAgentCard"
        (discovered_tool,) = verified_tools
        assert (
            first_call["name"]
            == discovered_tool["name"]
            == model_client.calls[0]["tools"][0]
        )
        task_id = pending.response["task_id"]
        if not args.yes:
            await asyncio.to_thread(
                input,
                "Approve two bounded reads of resource 7? Press Enter to approve. ",
            )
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
        completed = await wallet.get_task(task_id)
        assert completed.task_id == task_id and completed.artifact == {
            "status": "available",
            "reads": 1,
        }
        resumed = await send(
            types.Part(
                function_response=types.FunctionResponse(
                    id=pending.id,
                    name=pending.name,
                    response=result_for_tool(completed),
                )
            )
        )
        first_answer = answer(resumed)

        second_events = await send(types.Part(text=FOLLOW_UP))
        second_call = model_call(second_events)
        second = tool_response(second_events)
        assert second.response["state"] == "TASK_STATE_COMPLETED"
        assert second.response["task_id"] != task_id
        assert second.response["artifact"] == {"status": "available", "reads": 2}
        second_answer = answer(second_events)

        first_send, second_send = [
            entry for entry in exchanges if entry["method"] == "SendMessage"
        ]
        assert (
            first_call == second_call
            and first_call["args"] == first_send["args"] == second_send["args"]
        )
        assert first_send["request_id"] != second_send["request_id"]
        assert all(entry["signed"] for entry in exchanges)
        assert all(MODEL in call["model"] for call in model_client.calls)
        print(
            json.dumps(
                {
                    "question": QUESTION,
                    "follow_up": FOLLOW_UP,
                    "model_responses": model_client.calls,
                    "wallet_methods": [entry["method"] for entry in exchanges],
                    "discovered_operation": first_send["op"],
                    "model_tool_call": first_call,
                    "first_task": {
                        "initial_state": pending.response["state"],
                        "artifact": completed.artifact,
                        "answer": first_answer,
                    },
                    "second_task": {
                        "state": second.response["state"],
                        "artifact": second.response["artifact"],
                        "answer": second_answer,
                    },
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
