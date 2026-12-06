"""Two A2A tasks on one Cognition worker. Wallet HTTP and the model are fixtures."""

import asyncio
import hashlib
import json
import time
import uuid
from importlib import metadata
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessageChunk, ToolMessage
from langchain_core.outputs import ChatGenerationChunk

import signet_peer
from server.app.agent.outbound_a2a import HttpA2aTransport
from server.app.llm.deep_agent_service import (
    DeepAgentStreamingService,
    SessionAgentManager,
)
from server.app.protocols.a2a.outbound_peer import OUTBOUND_PEER_EXTENSION_URI as PEER
from server.app.protocols.a2a.routes import mount_a2a_routes
from server.app.settings import Settings
from server.app.storage.artifact_store import MemoryArtifactStore
from server.app.storage.config_registry import MemoryConfigRegistry
from server.app.storage.config_store import DefaultConfigStore
from server.app.storage.memory import MemoryStorageBackend
from server.app.storage.sqlite import SqliteStorageBackend


class MenuModel(GenericFakeChatModel):
    """Select the one projected tool and echo only what the tool returned."""

    menu: tuple[str, ...] = ()

    def bind_tools(self, tools, **kwargs):
        names = [
            t["function"]["name"]
            for t in tools
            if isinstance(t, dict)
            and t.get("function", {}).get("name", "").startswith("peer_")
        ]
        assert len(names) == 1
        return self.model_copy(update={"menu": tuple(names)})

    def _stream(self, messages, stop=None, run_manager=None, **kwargs):
        result = next(
            (m for m in reversed(messages) if isinstance(m, ToolMessage)), None
        )
        if result:
            assert (
                result.name == self.menu[0] and result.tool_call_id == "shared-call-id"
            )
            chunk = AIMessageChunk(content=str(result.content), chunk_position="last")
        else:
            chunk = AIMessageChunk(
                content="",
                chunk_position="last",
                tool_call_chunks=[
                    {
                        "name": self.menu[0],
                        "args": "{}",
                        "id": "shared-call-id",
                        "index": 0,
                    }
                ],
            )
        yield ChatGenerationChunk(message=chunk)


@pytest.mark.asyncio
@pytest.mark.parametrize("storage", ["memory", "sqlite"])
async def test_two_concurrent_tasks_on_one_worker(tmp_path, monkeypatch, storage):
    scope = {"agent_id": "shared", "api_client_id": "test-app"}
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
                    ]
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

    # Cryptographic verification is exercised in the real-wallet Rust suite. Here
    # the fixture checks the same caller, wallet and fresh request-digest binding.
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
    original = metadata.entry_points

    def plugins(**kw):
        if kw == {"group": "cognition.outbound_peer", "name": "signet"}:
            return [SimpleNamespace(load=lambda: signet_peer.make_middleware)]
        return original(**kw)

    monkeypatch.setattr(metadata, "entry_points", plugins)

    async def model(self, **kwargs):
        return MenuModel(messages=iter(())), "mock", "menu-model", 25

    monkeypatch.setattr(DeepAgentStreamingService, "_resolve_model", model)
    store = (
        MemoryStorageBackend(workspace_path=str(tmp_path))
        if storage == "memory"
        else SqliteStorageBackend(str(tmp_path / "worker.db"), str(tmp_path))
    )
    await store.initialize()
    try:
        config = DefaultConfigStore(MemoryConfigRegistry())
        await config.upsert_agent(
            "shared",
            scope,
            {
                "name": "shared",
                "system_prompt": "Look up a result.",
                "mode": "primary",
                "a2a": {
                    "exposed": True,
                    "outbound_peer": {
                        "enabled": True,
                        "allowed_api_clients": ["test-app"],
                    },
                },
            },
        )
        settings = Settings.model_validate(
            dict(
                workspace_path=tmp_path,
                unsafe_local_execution=True,
                scoping_enabled=True,
                scope_keys=list(scope),
                outbound_a2a_enabled=True,
                outbound_a2a_middleware="signet",
            )
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(wallet)) as peers:
            manager = SessionAgentManager(
                settings=settings,
                storage_backend=store,
                config_store=config,
                artifact_store=MemoryArtifactStore(),
                outbound_a2a_transport=HttpA2aTransport(http_client=peers),
            )
            app = FastAPI()
            await mount_a2a_routes(
                app,
                settings=settings,
                config_store=config,
                session_agent_manager=manager,
                store=store,
                version="1.0",
                artifact_store=MemoryArtifactStore(),
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://runtime",
                headers={
                    "A2A-Version": "1.0",
                    "A2A-Extensions": PEER,
                    "X-Cognition-Scope-Agent-Id": "shared",
                    "X-Cognition-Scope-Api-Client-Id": "test-app",
                },
            ) as client:

                async def run(owner):
                    message = {
                        "messageId": str(uuid.uuid4()),
                        "contextId": str(uuid.uuid4()),
                        "role": "ROLE_USER",
                        "metadata": {
                            PEER: {
                                "url": f"https://{owner}.example/a2a",
                                "did": f"did:example:{owner}",
                            }
                        },
                        "extensions": [PEER],
                        "parts": [{"text": "Look up my result."}],
                    }
                    response = await client.post(
                        "/a2a/shared",
                        json={
                            "jsonrpc": "2.0",
                            "id": owner,
                            "method": "SendMessage",
                            "params": {"message": message},
                        },
                    )
                    task = response.json()["result"]["task"]
                    assert (
                        task["contextId"] == message["contextId"]
                        and task["status"]["state"] == "TASK_STATE_COMPLETED"
                    ), task
                    return json.dumps(task["artifacts"])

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
    finally:
        await store.close()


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
