import asyncio
import httpx
import pytest
from aiohttp import web
from test_slack import Wallet
from signet_bridge.core import Bridge, BridgeError
from signet_bridge.ipc import RemoteBridge, origin, server


def test_ipc_restricts_origin():
    for url in ("http://example.com:8093", "https://127.0.0.1:8093", "http://127.0.0.1.evil:8093", "http://user@localhost:8093"):
        with pytest.raises(ValueError): origin(url)


def test_ipc_auth_and_decision(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        runner = web.AppRunner(server(bridge, "a" * 40, "slack"), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        remote = RemoteBridge(url, "a" * 40)
        async with httpx.AsyncClient(trust_env=False) as client:
            response = await client.post(url + "/bridge", json={"op": "status"})
            assert response.status_code == 401
        await remote.refresh()
        assert remote.mode == "full"
        token, _, _, _, _ = await remote.issue("slack", "channel", "owner", "task", "approve_one")
        with pytest.raises(BridgeError): await remote.decide(token, "slack", "channel", "intruder")
        await remote.decide(token, "slack", "channel", "owner")
        assert len(wallet.calls) == 1
        await remote.close()
        await runner.cleanup()
        bridge.close()
    asyncio.run(run())


def test_ipc_hides_token_and_wallet_failure(caplog, tmp_path):
    class Broken(Wallet):
        async def tasks(self, **kwargs):
            raise RuntimeError("wallet-secret-must-not-appear")
    async def run():
        bridge = Bridge(Broken(), tmp_path / "state")
        secret = "ipc-secret-that-must-not-appear-123456789"
        runner = web.AppRunner(server(bridge, secret, "slack"), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        async with httpx.AsyncClient(trust_env=False) as client:
            response = await client.post(f"http://127.0.0.1:{port}/bridge", headers={"Authorization": "Bearer " + secret}, json={"op": "tasks"})
            assert response.status_code == 503
            assert secret not in response.text
            assert "wallet-secret-must-not-appear" not in response.text
        await runner.cleanup()
        bridge.close()
        assert secret not in caplog.text
        assert "wallet-secret-must-not-appear" not in caplog.text
    asyncio.run(run())


def test_ipc_filters_unbound_tasks_and_raw_payload(tmp_path):
    class Mixed(Wallet):
        async def tasks(self, **kwargs):
            own = self.task.copy() | {"payload": {"artifact": "https://secret-capability.example/secret", "args": {"secret": "raw-secret"}}}
            other = own | {"id": "other", "iss": "did:webvh:other:example.test"}
            return [own, other]
        async def agents(self):
            return [{"did": self.task["iss"], "connected": True}, {"did": "did:webvh:other:example.test", "connected": True}]
    async def run():
        wallet = Mixed()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        bridge.bind("discord", "another", "owner", "did:webvh:other:example.test", "account")
        runner = web.AppRunner(server(bridge, "a" * 40, "slack"), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        remote = RemoteBridge(f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}", "a" * 40)
        try:
            await remote.refresh()
            tasks = await remote.tasks()
            assert [t["id"] for t in tasks] == ["task"]
            assert "raw-secret" not in repr(tasks) and "secret-capability" not in repr(tasks)
            assert all(b[0] == "slack" for b in remote.bindings())
            issued = await remote.issue("slack", "channel", "owner", "task", "deny")
            assert "raw-secret" not in repr(issued) and "secret-capability" not in repr(issued)
            with pytest.raises(BridgeError):
                await remote.issue("discord", "another", "owner", "other", "deny")
        finally:
            await remote.close(); await runner.cleanup(); bridge.close()
    asyncio.run(run())
