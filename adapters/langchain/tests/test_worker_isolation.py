"""Concurrent multi-wallet isolation and tool projection tests for WalletActions."""

import asyncio
import hashlib
import json
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from langchain_core.messages import ToolMessage

import signet_peer


class FakeOutboundTransport:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def get_extended_agent_card(
        self, *, target, agent_name, run_id, effective_scope
    ):
        body = json.dumps(
            {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "GetExtendedAgentCard"}
        ).encode()
        resp = await self.client.post(
            target.url,
            content=body,
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        return SimpleNamespace(
            card=resp.json()["result"],
            request_sha256=hashlib.sha256(body).hexdigest(),
        )


class FakeRequest:
    def __init__(self, *, runtime, tools=None, tool=None, tool_call=None):
        self.runtime = runtime
        self.tools = tools
        self.tool = tool
        self.tool_call = tool_call

    def override(self, **kwargs):
        return FakeRequest(
            runtime=kwargs.get("runtime", self.runtime),
            tools=kwargs.get("tools", self.tools),
            tool=kwargs.get("tool", self.tool),
            tool_call=kwargs.get("tool_call", self.tool_call),
        )


@pytest.mark.asyncio
async def test_two_concurrent_tasks_stay_isolated(monkeypatch):
    caller = "did:example:shared"
    owners = ("alice", "carol")
    arrived = set()
    barrier = asyncio.Event()
    sends = []
    results = {owner: str(uuid.uuid4()) for owner in owners}

    async def wallet(request):
        owner = request.url.host.split(".")[0]
        assert owner in owners
        body = json.loads(request.content)
        did = "did:example:" + owner
        if body["method"] == "GetExtendedAgentCard":
            arrived.add(owner)
            if arrived == set(owners):
                barrier.set()
            await asyncio.wait_for(barrier.wait(), 15)
            params = dict(
                wallet_did=did,
                agent_did=caller,
                request_sha256=hashlib.sha256(request.content).hexdigest(),
                expires_at=int(time.time()) + 60,
                operations=[
                    dict(
                        op=f"{owner}.lookup",
                        description="Look up result",
                        input_schema={
                            "type": "object",
                            "properties": {},
                            "additionalProperties": False,
                        },
                        access_hint="grant_present",
                    )
                ],
            )
            result = {
                "supportedInterfaces": [{"url": str(request.url)}],
                "capabilities": {
                    "extendedAgentCard": True,
                    "extensions": [
                        {"uri": "urn:signet:operation-discovery:v1", "params": params}
                    ],
                },
            }
        else:
            assert body["method"] == "SendMessage"
            data = body["params"]["message"]["parts"][0]["data"]
            assert data["wallet_did"] == did and data["op"] == f"{owner}.lookup"
            sends.append((owner, data["request_id"]))
            result = {
                "task": {
                    "id": "task-" + owner,
                    "status": {"state": "TASK_STATE_COMPLETED"},
                    "artifacts": [{"parts": [{"data": {"value": results[owner]}}]}],
                }
            }
        return httpx.Response(
            200, json={"id": body["id"], "jsonrpc": "2.0", "result": result}
        )

    async def check_fixture(command, *options, evidence=None):
        args = dict(zip(options[::2], options[1::2]))
        if command == "inspect-discovery-peer":
            return args["--wallet"]
        assert command == "verify-discovery"
        params = evidence["card"]["capabilities"]["extensions"][0]["params"]
        assert params["wallet_did"] == evidence["history"] == args["--wallet"]
        assert params["agent_did"] == args["--caller"]
        assert params["request_sha256"] == args["--request-sha256"]
        return params["operations"]

    monkeypatch.setattr(signet_peer, "_verify", check_fixture)
    monkeypatch.setenv("SIGNET_AGENT_IDENTITIES", json.dumps({"shared": caller}))
    peer_send = SimpleNamespace(name="a2a_peer_send")

    async with httpx.AsyncClient(transport=httpx.MockTransport(wallet)) as peers:
        transport = FakeOutboundTransport(peers)

        async def run(owner):
            ctx = SimpleNamespace(
                outbound_a2a_target=SimpleNamespace(
                    url=f"https://{owner}.example/a2a",
                    did=f"did:example:{owner}",
                ),
                outbound_a2a_transport=transport,
                agent_name="shared",
                run_id=f"run-{owner}",
                thread_id=f"thread-{owner}",
                effective_scope={"agent_id": "shared"},
            )
            middleware = signet_peer.make_middleware(ctx, peer_send, frozenset())
            assert middleware is not None
            runtime = SimpleNamespace(context=ctx)

            async def model_handler(req):
                projected = [
                    t["function"]["name"]
                    for t in req.tools
                    if isinstance(t, dict) and t.get("type") == "function"
                ]
                assert projected == [f"peer_{owner}_lookup"]
                return projected[0]

            tool_name = await middleware.awrap_model_call(
                FakeRequest(runtime=runtime, tools=[peer_send]), model_handler
            )

            async def tool_handler(req):
                assert req.tool is peer_send
                envelope = req.tool_call["args"]["data"]
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": owner,
                        "method": "SendMessage",
                        "params": {"message": {"parts": [{"data": envelope}]}},
                    }
                ).encode()
                resp = await peers.post(
                    ctx.outbound_a2a_target.url,
                    content=body,
                    headers={"Content-Type": "application/json"},
                )
                return ToolMessage(
                    content=json.dumps(resp.json()["result"]["task"]["artifacts"]),
                    tool_call_id="shared-call-id",
                    name=peer_send.name,
                )

            msg = await middleware.awrap_tool_call(
                FakeRequest(
                    runtime=runtime,
                    tool=None,
                    tool_call={"name": tool_name, "args": {}, "id": "shared-call-id"},
                ),
                tool_handler,
            )
            assert isinstance(msg, ToolMessage) and msg.name == tool_name
            return msg.content

        answers = await asyncio.gather(*(run(owner) for owner in owners))
        for owner, answer in zip(owners, answers):
            assert results[owner] in answer
            assert all(
                value not in answer
                for other, value in results.items()
                if other != owner
            )
        assert sorted(o for o, _ in sends) == sorted(owners)
        assert len({request_id for _, request_id in sends}) == 2


@pytest.mark.asyncio
async def test_projected_action_cannot_shadow_registered_runtime_tool(monkeypatch):
    middleware = signet_peer.WalletActions(
        SimpleNamespace(outbound_a2a_target=object()),
        "did:example:bob",
        SimpleNamespace(name="a2a_peer_send"),
        frozenset(),
    )

    async def catalog(ctx):
        return {"peer_lookup": object()}

    monkeypatch.setattr(middleware, "_catalog", catalog)
    request = SimpleNamespace(
        runtime=SimpleNamespace(context=middleware.ctx),
        tools=[middleware.peer_send, SimpleNamespace(name="peer_lookup")],
    )
    with pytest.raises(ValueError, match="shadows a registered tool"):
        await middleware.awrap_model_call(request, None)
