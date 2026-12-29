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
        if request.url.path.endswith("policies/rule/revisions/3"):
            return httpx.Response(204)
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
        for identifier, expected in [("rule", 404), ("rule@3", 404)]:
            delete = {"identifier": identifier, "csrf": csrf, "confirmation": identifier}
            response = browser.post("/actions/delete-policy", data=delete, headers=headers, follow_redirects=False)
            assert response.status_code == expected
        assert [path for method, path in wallet_calls if method == "DELETE"] == []
        assert browser.post("/studio/confirm", data={"body": "{}"}, headers=headers).status_code == 403


def test_steps_with_existing_grants_discovery_listings_and_revocation_notice():
    agent = {"did": "did:example:agent", "app_origin": "https://app.example", "account_label": "Example", "connected": True}
    grant = {
        "id": "grant-id", "op": "s3.presign.get.v1", "agent_did": agent["did"], "revoked": False,
        "credential_handle": "fixture", "target": {"bucket": "finance"}, "used_calls": 2, "limit_calls": 3,
        "budget_spent": 20, "budget_max": 100, "expires_at": 9999999999, "expires_utc": "grant expiry",
    }
    task = {
        "id": "task-id", "state": "TASK_STATE_AUTH_REQUIRED", "action": "invoke", "iss": agent["did"],
        "op": grant["op"], "grant_id": grant["id"], "payload": {}, "expires_utc": "approval expiry",
        "approval_summary": {"key": "tax-return.pdf"}, "jit_grant": {"requested_limit": 999},
    }
    operations = [
        {"operation": grant["op"], "meta": {"boundary": {"type": "target_enforced"}}, "discovery_eligible": True},
        {"operation": "stripe.refund.create.v1", "input_schema": {"enum": ["usd"]},
         "meta": {"boundary": {"type": "wallet_executed"}}, "discovery_eligible": True},
        {"operation": "ineligible.op", "meta": {"boundary": {"type": "wallet_executed"}}, "discovery_eligible": False},
    ]
    rows = {"tasks": [task], "grants": [grant], "agents": [agent], "accounts": []}

    async def owner(request):
        assert request.method == "GET"
        path = request.url.path.removeprefix("/api/v1/")
        if path == "wallet":
            return httpx.Response(200, json={"operations": operations})
        if path == "events/recent":
            return httpx.Response(200, json={"events": [{"task_id": task["id"], "target_ref": "s3:finance"}]})
        if path.endswith("/operation-listings"):
            return httpx.Response(200, json={"operations": []})
        return httpx.Response(200, json={path: rows[path]})

    sdk = OwnerClient("test-token", transport=httpx.MockTransport(owner))
    with TestClient(make_app(sdk, 8092, "test-login"), base_url=ORIGIN) as browser:
        headers = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
        assert browser.post("/login", data={"login": "test-login"}, headers=headers).status_code == 204
        inbox = browser.get("/approvals").text
        assert "Approve this invocation once" in inbox
        assert "Narrow request" not in inbox
        assert "s3:finance" in inbox and "tax-return.pdf" in inbox
        assert "Unknown" in inbox and "999" not in inbox and "2 / 3" not in inbox
        csrf = re.search(r'name="csrf" value="([^"]+)"', inbox)[1]
        response = browser.post("/actions/narrow", headers=headers,
                                data={"csrf": csrf, "identifier": task["id"], "limit_calls": "1", "reviewed_at": "1"})
        assert response.status_code == 400 and "Standing grants" in response.text
        picker = browser.get("/agents", params={"did": agent["did"]}).text
        assert "stripe.refund.create.v1" in picker and "ineligible.op" not in picker
        active = browser.get("/grants").text
        assert "Remaining calls</dt><dd>1</dd>" in active
        assert "Remaining budget</dt><dd>80" in active
        for changes, reason in [
            ({"revoked": True}, "revoked"),
            ({"revoked": True, "limit_calls": None, "budget_max": None}, "revoked"),
            ({"expires_at": 1}, "expired"),
            ({"limit_calls": 2}, "exhausted"),
            ({"budget_max": 20}, "exhausted"),
        ]:
            rows["grants"] = [{**grant, **changes}]
            card = browser.get("/grants").text
            assert "Previously issued capabilities remain usable until they expire" in card
            for label in ("Remaining calls", "Remaining budget"):
                assert f"{label}</dt><dd>Unavailable ({reason})</dd>" in card
            assert "Calls used</dt><dd>2 /" in card


def test_network_review_requires_explicit_confirmation_and_supports_revocation():
    import json

    approved = False
    calls = []

    async def owner(request):
        nonlocal approved
        path = request.url.path.removeprefix("/api/v1/")
        if request.method == "GET" and path == "accounts":
            return httpx.Response(200, json={"accounts": [
                {"handle": "home", "provider": "git", "operations": [], "network_approved": approved},
            ]})
        calls.append((request.method, path))
        if path == "accounts/home/network/preview":
            return httpx.Response(200, json={
                "provider": "git", "handle": "home", "origin": "https://git.example:8443",
                "access": "private", "addresses": ["10.0.0.7"], "ca_sha256": "fingerprint", "review_id": "abc",
            })
        assert path == "accounts/home/network"
        if request.method == "POST":
            assert json.loads(request.content) == {"review_id": "abc"}
            approved = True
        else:
            assert request.method == "DELETE"
            approved = False
        return httpx.Response(200, json={"network_approved": approved})

    sdk = OwnerClient("test-token", transport=httpx.MockTransport(owner))
    with TestClient(make_app(sdk, 8092, "test-login"), base_url=ORIGIN) as browser:
        headers = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
        assert browser.post("/login", data={"login": "test-login"}, headers=headers).status_code == 204
        page = browser.get("/accounts")
        assert "Blocked pending review" in page.text
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        data = {"identifier": "home", "csrf": csrf}
        review = browser.post("/actions/review-network", data=data, headers=headers)
        assert all(term in review.text for term in ["https://git.example:8443", "10.0.0.7", "fingerprint", "Trust this connection"])
        assert calls == [("POST", "accounts/home/network/preview")]
        assert 'name="review_id" value="abc"' in review.text
        page = browser.post("/actions/trust-network", data=data | {"review_id": "abc"}, headers=headers)
        assert "Revoke network access" in page.text and approved
        assert browser.post("/actions/revoke-network", data=data, headers=headers).status_code == 400
        assert approved
        page = browser.post("/actions/revoke-network", data=data | {"confirmation": "home"}, headers=headers)
        assert "Blocked pending review" in page.text and not approved


def test_approval_refresh_removes_stale_action_while_evidence_is_open():
    import asyncio
    from importlib.resources import files
    from unittest.mock import AsyncMock
    from signet_owner import pages
    from signet_owner.review import PENDING

    playwright = pytest.importorskip("playwright.sync_api")
    client = AsyncMock()
    client.agents.return_value = client.accounts.return_value = client.recent_events.return_value = []
    client.grants.return_value = [{"id": "g", "target": {}, "expires_utc": "later"}]

    def render(current):
        client.tasks.return_value = [{
            "id": "t", "iss": "agent", "grant_id": "g", "action": "invoke", "payload": {},
            "state": PENDING, "expires_utc": "soon", "decision": {"verdict": "step_up"},
            "approval_current": current,
        }]
        return asyncio.run(pages.approvals_page(client, "csrf", "wallet"))

    initial, refreshed = render(True), render(False)
    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome")
        page = browser.new_page()
        page.route("**/approvals", lambda route: route.fulfill(content_type="text/html", body=refreshed))
        page.route("**/approvals", lambda route: route.fulfill(content_type="text/html", body=initial), times=1)
        page.goto(ORIGIN + "/approvals")
        page.evaluate("() => { window.EventSource = class extends EventTarget { constructor() { super(); window.events = this; } }; }")
        page.add_script_tag(content=files("signet_owner").joinpath("app.js").read_text())
        page.get_by_text("Decision evidence", exact=True).click()
        approve = page.get_by_role("button", name="Approve this invocation once")
        playwright.expect(approve).to_be_visible()
        page.evaluate("events.dispatchEvent(new Event('refresh'))")
        playwright.expect(page.get_by_text("Refresh this view")).to_be_visible()
        playwright.expect(approve).to_have_count(0)
        playwright.expect(page.locator("details[open]")).to_be_visible()
        browser.close()
