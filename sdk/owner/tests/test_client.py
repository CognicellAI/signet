import asyncio
from pathlib import Path

import httpx
import pytest

from signet_owner import InstallConflict, OwnerClient, OwnerError, PolicyDenied


def test_owner_credentials_are_loopback_only(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ALL_PROXY", "http://example.invalid:8080")
    token_file = tmp_path / "owner.token"
    token_file.write_text("first\n")
    seen = []

    async def owner(request):
        seen.append(request.headers["authorization"])
        assert request.headers["host"] == "127.0.0.1:8091"
        assert "origin" not in request.headers
        assert "sec-fetch-site" not in request.headers
        return httpx.Response(409, json={"error": "pack version conflict"})

    async def run():
        async with OwnerClient(wallet_dir=tmp_path, transport=httpx.MockTransport(owner)) as client:
            for token in ("first", "second"):
                token_file.write_text(token + "\n")
                with pytest.raises(InstallConflict, match="pack version conflict"):
                    await client.install_pack({"bundle": {"index": {}, "manifests": {}}})

    asyncio.run(run())
    assert seen == ["Bearer first", "Bearer second"]
    for bad_origin in ("https://example.test", "http://localhost.example.test", "http://local@127.0.0.1"):
        with pytest.raises(ValueError, match="loopback"):
            OwnerClient("private", base_url=bad_origin)


def test_reconnect_opens_stream_before_reconciliation():
    requests = []

    async def owner(request):
        requests.append(request.url.path)
        match request.url.path:
            case "/api/v1/events":
                return httpx.Response(
                    200, text='event: task_updated\ndata: {"kind":"task_updated","task_id":"new"}\n\n',
                    headers={"Content-Type": "text/event-stream"},
                )
            case "/api/v1/tasks":
                return httpx.Response(200, json={"tasks": [{"id": "missed"}]})
            case "/api/v1/events/recent":
                return httpx.Response(200, json={"events": []})
        raise AssertionError(request.url)

    async def run():
        async with OwnerClient("private", transport=httpx.MockTransport(owner)) as client:
            stream = client.events()
            assert (await anext(stream))["tasks"] == [{"id": "missed"}]
            assert (await anext(stream))["task_id"] == "new"
            assert (await anext(stream))["tasks"] == [{"id": "missed"}]
            await stream.aclose()

    asyncio.run(run())
    assert requests == ["/api/v1/events", "/api/v1/tasks", "/api/v1/events/recent"] * 2


def test_approval_overrides_require_pending_new_grant():
    submitted = []

    async def owner(request):
        if request.method == "GET":
            assert request.url.params["state"] == "TASK_STATE_AUTH_REQUIRED"
            return httpx.Response(200, json={"tasks": [{"id": "existing", "grant_id": "old"}]})
        submitted.append(request.url.path)
        return httpx.Response(200, json={"id": "existing", "state": "TASK_STATE_COMPLETED"})

    async def run():
        async with OwnerClient("private", transport=httpx.MockTransport(owner)) as client:
            with pytest.raises(OwnerError, match="Standing grant"):
                await client.approve("existing", {"limit_calls": 1})
            with pytest.raises(OwnerError, match="no longer awaiting"):
                await client.approve("stale", {"limit_calls": 1})
            assert (await client.approve("existing"))["state"] == "TASK_STATE_COMPLETED"

    asyncio.run(run())
    assert submitted == ["/api/v1/tasks/existing/approve"]


def test_flat_rejected_approval_returns_reason_and_associated_grant():
    async def owner(request):
        return httpx.Response(200, json={
            "id": "refund", "state": "TASK_STATE_REJECTED", "error": "narrowed_out_of_grant",
            "grant_id": "created-grant",
        })

    async def run():
        async with OwnerClient("private", transport=httpx.MockTransport(owner)) as client:
            with pytest.raises(PolicyDenied) as raised:
                await client.approve("refund")
            assert raised.value.reason == "narrowed_out_of_grant"
            assert raised.value.grant_id == "created-grant"
            assert "created-grant" in str(raised.value)

    asyncio.run(run())
