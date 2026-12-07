import re

import httpx
import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
from starlette.testclient import TestClient

from signet_owner import OwnerClient
from signet_owner.web import make_app

ORIGIN = "http://127.0.0.1:8092"


def test_session_origin_csrf_and_typed_confirmation():
    wallet_calls = []

    async def owner(request):
        assert request.headers["authorization"] == "Bearer test-wallet-token"
        assert "origin" not in request.headers
        wallet_calls.append((request.method, request.url.path))
        if request.url.path.endswith("wallet"):
            return httpx.Response(200, json={
                "wallet_did": "<script>bad</script>", "wallet_scid": "test", "public_base_url": "",
                "operations": [], "authorization": {},
            })
        if request.url.path.endswith("events/recent"):
            return httpx.Response(200, json={"events": []})
        if request.url.path.endswith("grants/grant-id/revoke"):
            return httpx.Response(200, json={"revoked": "grant-id"})
        if request.url.path.endswith("policies"):
            return httpx.Response(200, json={"policies": []})
        raise AssertionError(request.url)

    sdk = OwnerClient("test-wallet-token", transport=httpx.MockTransport(owner))
    with TestClient(make_app(sdk, 8092, "test-login"), base_url=ORIGIN) as browser:
        assert browser.get("/wallet", follow_redirects=False).status_code == 303
        assert browser.post("/login", data={"login": "test-login"}, headers={"Origin": "http://elsewhere.test"}).status_code == 403
        headers = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
        login = browser.post("/login", data={"login": "test-login"}, headers=headers)
        assert login.status_code == 204
        assert "HttpOnly" in login.headers["set-cookie"]
        assert "SameSite=strict" in login.headers["set-cookie"]
        assert "no-store" == login.headers["cache-control"]
        assert browser.post("/login", data={"login": "test-login"}, headers=headers).status_code == 403
        page = browser.get("/wallet")
        assert "test-wallet-token" not in page.text
        assert "&lt;script&gt;bad" in page.text
        assert browser.get("/wallet", headers={"Host": "other.test"}).status_code == 403
        assert browser.post("/actions/revoke", data={"identifier": "grant-id"}, headers=headers).status_code == 403
        connect = browser.get("/connect")
        csrf = re.search(r'name="csrf" value="([^"]+)"', connect.text)[1]
        context = {"identifier": "grant-id", "csrf": csrf}
        assert browser.post("/actions/revoke", data=context, headers=headers).status_code == 400
        assert browser.post("/actions/revoke", data=context | {"confirmation": "grant-id"}, headers=headers, follow_redirects=False).status_code == 303
        assert wallet_calls.count(("POST", "/api/v1/grants/grant-id/revoke")) == 1
