"""Live counterpart to the Rust visual client's disposable travel wallet."""
import asyncio
import json
import secrets
import socket
import sys

import uvicorn
from playwright.async_api import async_playwright, expect

from signet_owner import OwnerClient
from signet_owner.web import make_app


async def exercise(data):
    def client():
        return OwnerClient(token=data["token"], base_url=data["url"])

    change = data["change"]
    async with client() as sdk:
        suite = await sdk.simulate(change, data["cases"])
        assert suite["review_digest"] == data["digest"]
        assert [case["candidate"]["verdict"] for case in suite["results"]] == [
            "allow", "deny", "step_up", "deny", "deny", "deny", "invalid", "invalid",
        ]
        assert suite["results"][2]["candidate"]["step_up_policy_ids"] == ["business-review@1"]
        receipt = await sdk.confirm(change, suite["review_digest"])

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        secret = secrets.token_urlsafe()
        app = make_app(client(), port, secret)
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False, proxy_headers=False))
        serving = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with async_playwright() as driver:
                browser = await driver.chromium.launch(channel="chrome")
                page = await browser.new_page()
                await page.goto(f"http://127.0.0.1:{port}/login#{secret}")
                await page.get_by_role("link", name="Policy Studio").click()
                await page.locator("#operation").select_option(change["grant"]["op"])
                await page.locator("#mode").select_option("Native Cedar")
                await page.locator("#revision").select_option("business-review@1")
                await expect(page.locator("#source")).to_be_visible()
                assert await page.locator("#source").input_value() == change["policy"]["source"]
                await browser.close()
        finally:
            server.should_exit = True
            await serving
    return receipt


if __name__ == "__main__":
    print(json.dumps(asyncio.run(exercise(json.load(sys.stdin)))))
