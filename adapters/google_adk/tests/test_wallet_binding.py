"""An ADK tool can run only with the session destination it discovered."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from signet_adk import SignetToolset, WalletBinding
from signet_client import TaskOutcome


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changed", [None, "endpoint", "wallet_did", "agent_did", "user_id"]
)
async def test_reloaded_binding_is_checked_by_destination(changed):
    entry = {
        "op": "demo.status",
        "description": "Read status",
        "input_schema": {"type": "object", "additionalProperties": False},
        "access_hint": "grant_present",
    }
    initial = {
        "endpoint": "https://wallet.example/a2a",
        "wallet_did": "did:webvh:example:wallet",
        "agent_did": "did:webvh:example:agent",
    }
    original = SimpleNamespace(**initial, discover=AsyncMock(return_value=[entry]))
    echo = TaskOutcome(
        "test-task", "test-context", "TASK_STATE_COMPLETED", None, None, {}
    )
    current = SimpleNamespace(**initial, invoke=AsyncMock(return_value=echo))
    selected = original

    def resolve(user, session):
        assert (user, session) == ("alice", "test")
        return WalletBinding(selected, "history")

    context = SimpleNamespace(
        user_id="alice", session=SimpleNamespace(id="test"), function_call_id="call"
    )
    (tool,) = await SignetToolset(resolve).get_tools(context)
    selected = current
    if changed == "user_id":
        context.user_id = "carol"
    elif changed:
        setattr(current, changed, "different")

    result = await tool.run_async(args={}, tool_context=context)
    if changed is None:
        assert result["state"] == "TASK_STATE_COMPLETED"
        current.invoke.assert_awaited_once()
    else:
        assert result == {"error": "The active wallet selection changed"}
        current.invoke.assert_not_awaited()
