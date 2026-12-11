"""Exercise an actual disconnected owner SSE stream with persistent card references."""

import asyncio
import time
from aiohttp import web
from signet_owner import OwnerClient
from signet_bridge.core import Bridge
from signet_bridge.feed import ApprovalFeed
from signet_bridge.slack import SlackSink


def test_sse_disconnect_reconciles_terminal_card_with_durable_ref(tmp_path):
    async def run():
        state = {"connections": 0, "decisions": 0}
        task = {
            "id": "task",
            "iss": "did:webvh:test:agent.example",
            "state": "TASK_STATE_AUTH_REQUIRED",
            "action": "invoke",
            "op": "read",
            "payload": {},
            "approval_summary": {"resource": "report"},
            "expires_at": int(time.time()) + 300,
            "expires_utc": "soon",
        }

        async def events(request):
            state["connections"] += 1
            response = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
            await response.prepare(request)
            await asyncio.sleep(0.1)
            await response.write_eof()
            return response

        async def tasks(request):
            current = dict(task)
            if state["connections"] >= 2:
                current["state"] = "TASK_STATE_REJECTED"
            return web.json_response({"tasks": [current]})

        async def recent(request):
            return web.json_response({"events": []})

        async def agents(request):
            return web.json_response({"agents": []})

        async def grants(request):
            return web.json_response({"grants": []})

        app = web.Application()
        for path, handler in [
            ("events", events),
            ("tasks", tasks),
            ("events/recent", recent),
            ("agents", agents),
            ("grants", grants),
        ]:
            app.router.add_get("/api/v1/" + path, handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        class Api:
            def __init__(self):
                self.posts = []
                self.edits = []
                self.done = asyncio.Event()

            async def chat_postMessage(self, **data):
                self.posts.append(data)
                return {"ts": "1"}

            async def chat_update(self, **data):
                self.edits.append(data)
                self.done.set()

        api = Api()
        async with OwnerClient(
            "owner-token-test", base_url=f"http://127.0.0.1:{port}"
        ) as client:
            bridge = Bridge(client, tmp_path / "state", "readonly")
            bridge.bind("slack", "channel", "owner", task["iss"], None)
            work = asyncio.create_task(
                ApprovalFeed(client, SlackSink(bridge, api)).run()
            )
            try:
                await asyncio.wait_for(api.done.wait(), 5)
                assert (
                    state["connections"] >= 2
                    and len(api.posts) == 1
                    and len(api.edits) == 1
                )
                assert await SlackSink(bridge, api).tracked() == set()
                assert state["decisions"] == 0
            finally:
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)
                bridge.close()
        await runner.cleanup()

    asyncio.run(run())
