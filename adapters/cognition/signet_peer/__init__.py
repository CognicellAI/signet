"""Task-local projection of a wallet's verified A2A operation catalog."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from dataclasses import dataclass

from jsonschema import Draft202012Validator
from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage


async def _verify(command, *options, evidence=None):
    proc = await asyncio.create_subprocess_exec(
        "signet-core",
        "--dir",
        ".",
        command,
        *options,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        data = json.dumps(evidence).encode() if evidence is not None else b""
        output, _ = await asyncio.wait_for(proc.communicate(data), 20)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if proc.returncode:
        raise ValueError("Wallet identity or discovery verification failed")
    return json.loads(output)


@dataclass(frozen=True)
class Action:
    op: str
    function: dict
    validator: Draft202012Validator
    needs_approval: bool


def _tool_name(tool):
    if isinstance(tool, dict):
        return tool.get("function", tool).get("name")
    return getattr(tool, "name", None)


def project(operations, reserved):
    actions = {}
    for entry in operations:
        op = entry["op"]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", op):
            raise ValueError("Invalid operation ID")
        name = "peer_" + re.sub(r"[^a-zA-Z0-9_]", "_", op)
        if len(name) > 64 or name in reserved or name in actions:
            raise ValueError("Ambiguous or unsupported operation tool name")
        schema = entry["input_schema"]
        if (
            schema.get("type") != "object"
            or schema.get("additionalProperties") is not False
        ):
            raise ValueError("Expected a closed operation schema")
        Draft202012Validator.check_schema(schema)
        hint = entry["access_hint"]
        if hint not in {"grant_present", "approval_required"}:
            raise ValueError("Unknown access hint")
        function = {
            "name": name,
            "description": entry["description"],
            "parameters": schema,
        }
        actions[name] = Action(
            op, function, Draft202012Validator(schema), hint == "approval_required"
        )
    return actions


class WalletActions(AgentMiddleware):
    """One instance per wallet-bound runtime invocation, including each resumed run."""

    requires_bounded_files = False

    def __init__(self, ctx, caller, peer_send, denied):
        self.ctx = ctx
        self.caller = caller
        self.target = ctx.outbound_a2a_target
        self.peer_send = peer_send
        self.denied = denied
        self.history = None
        self.actions = {}
        self.expires_at = 0
        self.fetches = 0
        self.lock = asyncio.Lock()

    async def _catalog(self, ctx):
        if ctx is not self.ctx or ctx.outbound_a2a_target != self.target:
            raise ValueError("Peer invocation context changed")
        async with self.lock:
            if self.expires_at > time.time():
                return self.actions
            if self.fetches >= 2:
                raise ValueError("Peer discovery limit reached for this run")
            self.fetches += 1
            if self.history is None:
                self.history = await _verify(
                    "inspect-discovery-peer",
                    "--wallet",
                    self.target.did,
                    "--endpoint",
                    self.target.url,
                )
            result = await ctx.outbound_a2a_transport.get_extended_agent_card(
                target=self.target,
                agent_name=ctx.agent_name,
                run_id=ctx.run_id,
                effective_scope=ctx.effective_scope,
            )
            ops = await _verify(
                "verify-discovery",
                "--wallet",
                self.target.did,
                "--caller",
                self.caller,
                "--request-sha256",
                result.request_sha256,
                evidence={"history": self.history, "card": result.card},
            )
            if result.card["supportedInterfaces"][0]["url"] != self.target.url:
                raise ValueError("Extended card refers to a different endpoint")
            params = next(
                e["params"]
                for e in result.card["capabilities"]["extensions"]
                if e["uri"] == "urn:signet:operation-discovery:v1"
            )
            self.actions = project(ops, self.denied)
            self.expires_at = params["expires_at"]
            return self.actions

    async def awrap_model_call(self, request, handler):
        names = {_tool_name(t) for t in request.tools}
        if self.peer_send.name not in names:
            return await handler(request)
        actions = await self._catalog(request.runtime.context)
        if names.intersection(actions):
            raise ValueError("Peer tool shadows a registered tool")
        tools = [t for t in request.tools if _tool_name(t) != self.peer_send.name]
        tools.extend(
            {"type": "function", "function": action.function}
            for action in actions.values()
        )
        return await handler(request.override(tools=tools))

    async def awrap_tool_call(self, request, handler):
        call = request.tool_call
        name = call["name"]
        if request.tool is not None or not name.startswith("peer_"):
            return await handler(request)
        ctx = request.runtime.context
        actions = await self._catalog(ctx)
        action = actions.get(name)
        if action is None or not action.validator.is_valid(call["args"]):
            return ToolMessage(
                content="Unknown operation or invalid arguments for this wallet.",
                tool_call_id=call["id"],
                name=name,
                status="error",
            )
        request_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                json.dumps(
                    [ctx.thread_id, self.caller, self.target.did, call["id"]],
                    separators=(",", ":"),
                ),
            )
        )
        envelope = {
            "action": "invoke",
            "wallet_did": self.target.did,
            "request_id": request_id,
            "op": action.op,
            "args": call["args"],
        }
        if action.needs_approval:
            envelope["jit_grant"] = {
                "reason": "Perform the requested operation once.",
                "requested_limit": 1,
                "requested_ttl_secs": 900,
                "step_up": True,
            }
        delegated = {**call, "name": self.peer_send.name, "args": {"data": envelope}}
        result = await handler(
            request.override(tool=self.peer_send, tool_call=delegated)
        )
        if isinstance(result, ToolMessage):
            return result.model_copy(update={"name": name})
        return result


def make_middleware(context, peer_send, denied_tools):
    """Look up only the caller identity in trusted deployment configuration."""
    identities = json.loads(os.environ.get("SIGNET_AGENT_IDENTITIES", "{}"))
    caller = identities.get(context.effective_scope.get("agent_id"))
    if not caller:
        return None
    if not context.outbound_a2a_target.did or not context.thread_id:
        raise ValueError(
            "Wallet discovery requires a verified peer DID and an agent session"
        )
    return WalletActions(context, caller, peer_send, denied_tools)
