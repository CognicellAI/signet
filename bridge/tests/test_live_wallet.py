"""Disposable wallet + local IPC + mocked Slack; no platform network calls."""

import asyncio
import importlib.util
import os
from pathlib import Path
import pytest
from aiohttp import web
from signet_bridge.core import Bridge
from signet_bridge.ipc import RemoteBridge, server
from signet_bridge.slack import SlackSink, install_actions
from signet_bridge.feed import ApprovalFeed

spec = importlib.util.spec_from_file_location(
    "owner_live_fixture",
    Path(__file__).resolve().parents[2] / "sdk/owner/tests/test_live.py",
)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def test_wallet_approval_through_ipc_and_mocked_slack(tmp_path):
    binary = os.environ.get("SIGNET_BIN")
    if not binary:
        pytest.skip("Set SIGNET_BIN for the disposable wallet integration")
    wallet = fixture.WalletFixture(tmp_path, str(Path(binary).resolve()))
    wallet.start()

    class Api:
        def __init__(self):
            self.messages = []
            self.edits = []

        async def chat_postMessage(self, **message):
            self.messages.append(message)
            return {"ts": str(len(self.messages))}

        async def chat_update(self, **message):
            self.edits.append(message)

    class App:
        def view(self, name):
            def register(fn):
                self.view_handler = fn
                return fn

            return register

        def action(self, name):
            def register(fn):
                self.handler = fn
                return fn

            return register

    async def run():
        async with wallet.owner() as owner:
            await owner.add_account("fixture", fixture.CREDENTIAL)
            await owner.connect(wallet.envelope())
            result = await asyncio.to_thread(wallet.invoke)
            task = result.json()["result"]["task"]
            assert task["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"
            bridge = Bridge(owner, tmp_path / "bridge.sqlite", "full")
            bridge.bind("slack", "channel", "owner", wallet.agent_did, "fixture")
            runner = web.AppRunner(server(bridge, "a" * 40, "slack"), access_log=None)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            remote = RemoteBridge(f"http://127.0.0.1:{port}", "a" * 40)
            try:
                await remote.refresh()
                api, app = Api(), App()
                await SlackSink(remote, api).pending(task["id"], [])
                buttons = [
                    m["blocks"][1]["elements"][0] for m in api.messages if "blocks" in m
                ]
                button = next(
                    b for b in buttons if b["text"]["text"] == "Approve 1 call"
                )
                install_actions(app, remote)

                async def ack():
                    pass

                async def respond(**kwargs):
                    pass

                body = {
                    "actions": [button],
                    "channel": {"id": "channel"},
                    "user": {"id": "owner"},
                }
                await app.handler(ack, body, respond)
                tasks = await owner.tasks()
                stored = next(t for t in tasks if t["id"] == task["id"])
                assert stored["state"] == "TASK_STATE_COMPLETED"
                grants = await owner.grants()
                assert any(g["limit_calls"] == 1 for g in grants)
                grant_id = stored["grant_id"]
                feed = ApprovalFeed(remote, SlackSink(remote, api))
                feed.seen[task["id"]] = ("", 0)
                await feed.reconcile(await remote.tasks())
                await owner.revoke(grant_id)
                await feed.reconcile(await remote.tasks())
                assert any(
                    edit["text"] == "Signet grant revoked." for edit in api.edits
                )
                assert not await SlackSink(remote, api).tracked()
            finally:
                await remote.close()
                await runner.cleanup()
                bridge.close()

    try:
        asyncio.run(run())
    finally:
        wallet.stop()
