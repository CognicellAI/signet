"""Project a caller-specific wallet catalog into a stock ADK toolset."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from uuid import NAMESPACE_URL, uuid5

from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.tools.base_toolset import BaseToolset
from google.adk.tools.long_running_tool import LongRunningFunctionTool
from google.genai.types import FunctionDeclaration
from signet_client import RpcError, SignetClient, TaskOutcome
from signet_client.signer import json_bytes
from signet_client.verifier import operation_schema


@dataclass(frozen=True)
class WalletBinding:
    client: SignetClient
    history: str

    @property
    def destination(self) -> tuple[str, str, str]:
        return self.client.wallet_did, self.client.endpoint, self.client.agent_did


def result_for_tool(task: TaskOutcome) -> dict:
    result = {"state": task.state, "task_id": task.task_id}
    if task.artifact is not None:
        result["artifact"] = task.artifact
    if task.message:
        result["message"] = task.message
    return result


class WalletOperation(LongRunningFunctionTool):
    def __init__(self, name, entry, destination, scope, resolver, jit_limit):
        async def invoke():
            raise RuntimeError("Use the schema-aware wallet operation")

        super().__init__(invoke)
        self.name = name
        self.description = entry["description"]
        self.entry = entry
        self.destination = destination
        self.scope = scope
        self.resolve = resolver
        self.jit_limit = jit_limit
        self.validator = operation_schema(entry)

    def _get_declaration(self):
        return FunctionDeclaration(
            name=self.name,
            description=self.description,
            parameters_json_schema=self.entry["input_schema"],
        )

    async def run_async(self, *, args, tool_context):
        scope = (tool_context.user_id, tool_context.session.id)
        binding = self.resolve(*scope) if scope == self.scope else None
        if binding is None or binding.destination != self.destination:
            return {"error": "The active wallet selection changed"}
        if not tool_context.function_call_id or not self.validator.is_valid(args):
            return {"error": "Invalid arguments or missing tool call ID"}
        client = binding.client
        business_key = [
            *self.scope,
            client.wallet_did,
            client.agent_did,
            tool_context.function_call_id,
        ]
        request_id = str(uuid5(NAMESPACE_URL, json_bytes(business_key).decode()))
        jit = None
        if self.entry["access_hint"] == "approval_required":
            jit = {
                "reason": "Run the selected operation",
                "requested_limit": self.jit_limit,
                "requested_budget_max": None,
                "requested_ttl_secs": 900,
            }
        try:
            task = await client.invoke(
                self.entry["op"], args, request_id=request_id, jit_grant=jit
            )
        except RpcError as error:
            return {"error": str(error)}
        return result_for_tool(task)


class SignetToolset(BaseToolset):
    def __init__(
        self,
        resolve: Callable[[str, str], WalletBinding | None],
        *,
        reserved_names=(),
        jit_limit: int = 1,
    ):
        super().__init__(disable_invocation_cache=True)
        self.resolve = resolve
        self.reserved_names = frozenset(reserved_names)
        self.jit_limit = jit_limit

    async def get_tools(self, readonly_context: ReadonlyContext | None = None):
        if readonly_context is None:
            return []
        scope = (readonly_context.user_id, readonly_context.session.id)
        binding = self.resolve(*scope)
        if binding is None:
            return []
        destination = binding.destination
        operations = await binding.client.discover(binding.history)
        names = set(self.reserved_names)
        tools = []
        for entry in operations:
            name = "peer_" + re.sub(r"[^a-zA-Z0-9_]", "_", entry["op"])
            if name in names or len(name) > 64:
                raise ValueError(
                    "Discovered operation shadows a tool or exceeds its name limit"
                )
            names.add(name)
            tools.append(
                WalletOperation(
                    name, entry, destination, scope, self.resolve, self.jit_limit
                )
            )
        return tools

    async def close(self):
        # The host owns the caller sessions and their HTTP client lifetimes.
        pass
