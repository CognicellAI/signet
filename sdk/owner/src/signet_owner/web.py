"""Run the Signet Owner Companion on the local machine."""

import argparse
import asyncio
import json
import secrets
import time
import webbrowser
from contextlib import asynccontextmanager
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from . import OwnerClient, OwnerError
from . import pages, authoring
from .review import present_suite
from starlette.responses import JSONResponse

COOKIE = "signet_owner_session"
SESSION_TTL = 15 * 60
LOGIN_TTL = 5 * 60
FORM_LIMIT = 3 * 1024 * 1024

DESTINATIONS = {
    "review-network": "accounts", "trust-network": "accounts", "revoke-network": "accounts",
    "inspect": "connect", "confirm": "connect", "oauth": "accounts", "add-account": "accounts",
    "delete-account": "accounts", "install-pack": "packs", "disconnect": "agents",
    "listings": "agents", "revoke": "grants", "approve": "approvals", "narrow": "approvals",
    "deny": "approvals", "settings": "policies",
}


@dataclass
class Session:
    cookie: str
    csrf: str
    expires: float
    connect_request: dict[str, Any] | None = None


class CompanionMiddleware:
    """Apply the browser perimeter and response headers, including redirects and errors."""

    def __init__(self, app: Any, host: str):
        self.app = app
        self.host = host.encode()
        self.origin = b"http://" + self.host

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def respond(message: dict) -> None:
            if message["type"] == "http.response.start":
                message["headers"] += [
                    (b"cache-control", b"no-store"),
                    (b"referrer-policy", b"same-origin"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"content-security-policy", b"default-src 'none'; script-src 'self'; style-src 'self'; "
                                                b"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
                ]
            await send(message)

        headers = scope["headers"]
        hosts = [value for name, value in headers if name == b"host"]
        origins = [value for name, value in headers if name == b"origin"]
        sites = [value for name, value in headers if name == b"sec-fetch-site"]
        safe = hosts == [self.host] and all(site in {b"none", b"same-origin"} for site in sites)
        if scope["method"] == "POST":
            safe = safe and origins == [self.origin]
        elif origins:
            safe = safe and origins == [self.origin]
        if not safe:
            await Response("Forbidden browser origin", status_code=403)(scope, receive, respond)
            return
        await self.app(scope, receive, respond)


async def read_form(request: Request, cap: int = FORM_LIMIT) -> dict[str, list[str]]:
    if request.headers.get("content-type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
        raise ValueError("Unexpected form encoding")
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > cap:
            raise ValueError("Form exceeds the size limit")
        payload.extend(chunk)
    return parse_qs(payload.decode("utf-8"), keep_blank_values=True, max_num_fields=80, errors="strict")


def json_object(value: str) -> dict[str, Any]:
    document = authoring.read_json(value)
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object")
    return document


def same_secret(supplied: str, expected: str) -> bool:
    return secrets.compare_digest(supplied.encode(), expected.encode())


def make_app(client: OwnerClient, port: int, login_secret: str) -> Starlette:
    session: Session | None = None
    bootstrap_available = True
    bootstrap_expires = time.monotonic() + LOGIN_TTL

    def get_session(request: Request) -> Session | None:
        if session is None or session.expires <= time.monotonic():
            return None
        if same_secret(request.cookies.get(COOKIE, ""), session.cookie):
            return session
        return None

    async def assets(request: Request) -> Response:
        name = request.url.path[1:]
        content_type = "text/css" if name == "style.css" else "text/javascript"
        return Response(files("signet_owner").joinpath(name).read_bytes(), media_type=content_type)

    async def login(request: Request) -> Response:
        nonlocal bootstrap_available, session
        if request.method == "GET":
            if get_session(request):
                return RedirectResponse("/wallet", status_code=303)
            return HTMLResponse(pages.page(
                "Open Signet",
                '<p id="login-status" role="status">Open the sign-in link printed when you started the companion.</p>',
                signed_in=False,
            ))
        try:
            supplied = (await read_form(request, 1024)).get("login", [""])[0]
        except ValueError:
            supplied = ""
        if not bootstrap_available or time.monotonic() >= bootstrap_expires or not same_secret(supplied, login_secret):
            return Response("Sign-in link is invalid or expired. Restart the companion for a fresh link.", status_code=403)
        bootstrap_available = False
        session = Session(secrets.token_urlsafe(32), secrets.token_urlsafe(32), time.monotonic() + SESSION_TTL)
        response = Response(status_code=204)
        response.set_cookie(COOKIE, session.cookie, httponly=True, samesite="strict", max_age=SESSION_TTL)
        return response

    async def view(request: Request) -> Response:
        current = get_session(request)
        if not current:
            return RedirectResponse("/login", status_code=303)
        key = request.url.path[1:] or "wallet"
        try:
            content = await pages.RENDER[key](client, current.csrf, request.query_params.get("did", ""))
        except (OwnerError, httpx.HTTPError):
            return HTMLResponse(pages.page(pages.PAGES[key], "<p>The owner API is unavailable. Check that the wallet is running.</p>", key), status_code=503)
        return HTMLResponse(pages.page(pages.PAGES[key], content, key))

    async def event_feed(request: Request) -> Response:
        owner = get_session(request)
        if owner is None:
            return Response(status_code=401)

        async def stream():
            try:
                async with asyncio.timeout(max(0, owner.expires - time.monotonic())):
                    async for event in client.events():
                        # A notification refreshes the view. Raw task and audit payloads remain server-side.
                        yield b"event: refresh\ndata: {}\n\n"
            except (TimeoutError, OwnerError):
                return

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    async def studio(request: Request) -> Response:
        current = get_session(request)
        if not current:
            return JSONResponse({"error": "Session expired"}, status_code=401)
        try:
            form = await read_form(request)
            if not same_secret(form.get("csrf", [""])[0], current.csrf):
                return JSONResponse({"error": "Invalid form token"}, status_code=403)
            body = json_object(form.get("body", ["{}"])[0])
            match request.path_params["method"]:
                case "load":
                    description, agents, accounts, grants, policies = await asyncio.gather(
                        client.describe(), client.agents(), client.accounts(), client.grants(), client.policies())
                    return JSONResponse(dict(description, agents=agents, accounts=accounts, grants=grants, policies=policies))
                case "cutoff":
                    return JSONResponse(authoring.cutoff(body["local"], body["zone"]))
                case "amount":
                    return JSONResponse({"amount": authoring.minor_units(body["value"], body["digits"])})
                case "validate":
                    return JSONResponse(await client.validate(body))
                case "prepare":
                    return JSONResponse(await client.prepare(body))
                case "simulate":
                    return JSONResponse(present_suite(await client.simulate(body["change"], body["scenarios"])))
                case "confirm":
                    return JSONResponse(await client.confirm(body["change"], body["review_digest"],
                                                             confirm_delete=body.get("confirm_delete"), acknowledgements=body.get("acknowledgements", {})))
                case _:
                    return JSONResponse({"error": "Unknown action"}, status_code=404)
        except OwnerError as exc:
            return JSONResponse(exc.details or {"error": str(exc)}, status_code=exc.status)
        except (ValueError, TypeError, KeyError, httpx.HTTPError) as exc:
            return JSONResponse({"error": str(exc) if isinstance(exc, ValueError) else "Unable to read request"},
                                status_code=400)

    async def action(request: Request) -> Response:
        current = get_session(request)
        if current is None:
            return Response("Session expired", status_code=401)
        name = request.path_params["name"]
        if name not in DESTINATIONS:
            return Response(status_code=404)
        destination = DESTINATIONS[name]
        data: dict[str, list[str]] = {}

        def get(key: str, default: str = "") -> str:
            return data.get(key, [default])[0]

        try:
            data = await read_form(request)
            if not same_secret(get("csrf"), current.csrf):
                return Response("Invalid form token", status_code=403)
            identifier = get("identifier")
            if name in {"disconnect", "revoke", "delete-account", "revoke-network"}:
                if not identifier or get("confirmation") != identifier:
                    raise ValueError("Confirmation must match the identifier exactly.")
            match name:
                case "inspect":
                    current.connect_request = None
                    envelope = json_object(get("envelope"))
                    verified = await client.inspect_connect(envelope)
                    body = pages.details([
                        ("App origin", verified["app_origin"]), ("Agent DID", verified["agent_did"]),
                        ("Account", verified["account_label"]),
                        ("Pre-rotation", "Yes" if verified["pre_rotation"] else "No"),
                        ("Portable DID", "Yes" if verified["portable"] else "No"),
                    ])
                    confirmation_id = secrets.token_urlsafe(24)
                    # Stash the review ID separately from the exact signed envelope sent upstream.
                    current.connect_request = {"id": confirmation_id, "envelope": envelope}
                    body += pages.form("confirm", current.csrf, pages.hidden("review_id", confirmation_id), "Confirm pairing")
                    return HTMLResponse(pages.page("Review pairing", body, "connect"))
                case "confirm":
                    reviewed = current.connect_request
                    if not reviewed or reviewed["id"] != get("review_id"):
                        raise ValueError("Inspect the signed Connect envelope before confirming.")
                    current.connect_request = None
                    result = await client.connect(reviewed["envelope"])
                    body = (
                        '<p>Return this proof to the app that initiated the pairing.</p>'
                        + pages.details([("Callback", result["callback_url"])])
                        + pages.textarea("connect_proof", "Connect proof", result["connect_proof"])
                    )
                    return HTMLResponse(pages.page("Agent paired", body, "connect"))
                case "oauth":
                    setup = {key: get(key) for key in ("handle", "provider", "issuer", "resource", "client_id", "client_auth_method")}
                    if get("client_secret"):
                        setup["client_secret"] = get("client_secret")
                    setup["scopes"] = get("scopes").split()
                    setup["oauth20_token_redirect_uri"] = "oauth20_token_redirect_uri" in data
                    url = await client.start_oauth(setup)
                    parsed = urlsplit(url)
                    if parsed.scheme != "https" or not parsed.hostname:
                        raise ValueError("Provider authorization requires an HTTPS URL.")
                    body = (f'<p><a href="{pages.e(url)}" target="_blank" rel="noopener noreferrer">Authorize provider</a></p>'
                            '<p>After the provider callback completes, return to Accounts and refresh.</p>')
                    return HTMLResponse(pages.page("Authorize provider", body, "accounts"))
                case "add-account":
                    credential = json_object(get("credential"))
                    access = get("access", "public")
                    if "network" in credential:
                        raise ValueError("Use the provider network fields below the credential.")
                    if access in {"private", "loopback"}:
                        credential["network"] = {
                            "access": access, "allowed_addresses": get("addresses").split(),
                            "ca_pem": get("ca_pem").strip() or None,
                        }
                    elif access != "public" or get("addresses") or get("ca_pem"):
                        raise ValueError("Select private or loopback access for a pinned provider.")
                    await client.add_account(get("handle"), credential)
                case "review-network":
                    review = await client.review_network(identifier)
                    return HTMLResponse(pages.page("Review network access", pages.network_review(review, current.csrf), "accounts"))
                case "trust-network":
                    await client.trust_network(identifier, get("review_id"))
                case "revoke-network":
                    await client.revoke_network(identifier)
                case "delete-account":
                    await client.delete_account(identifier)
                case "install-pack":
                    pack = {"bundle": json_object(get("bundle")), "allow_unsigned": "allow_unsigned" in data}
                    if get("expected_publisher"):
                        pack["expected_publisher"] = get("expected_publisher")
                    await client.install_pack(pack)
                case "disconnect":
                    await client.disconnect_agent(identifier)
                case "listings":
                    await client.put_listings(identifier, data.get("operation", []))
                    return RedirectResponse(f"/agents?did={quote(identifier, safe='')}", status_code=303)
                case "revoke":
                    await client.revoke(identifier)
                case "approve" | "narrow":
                    approval = {}
                    if get("credential_handle"):
                        approval["credential_handle"] = get("credential_handle")
                    if name == "narrow":
                        bounds = {key: int(get(key)) for key in ("limit_calls", "budget_max", "expires_in") if get(key)}
                        if not bounds:
                            raise ValueError("Enter a narrower bound.")
                        approval.update(bounds)
                    if "unattended" in data:
                        approval["step_up"] = False
                    if approval:
                        await client.approve(identifier, approval, acknowledgements=data.get("acknowledge", []),
                                             reviewed_at=int(get("reviewed_at")))
                    else:
                        await client.approve(identifier)
                case "deny":
                    await client.deny(identifier)
                case "settings":
                    settings = {key: json_object(get(key)) for key in ("wallet_labels", "agent_labels")}
                    settings["pdp_mode"] = get("pdp_mode")
                    if settings["pdp_mode"] == "authzen":
                        settings.update({
                            "pdp_url": get("pdp_url"), "pdp_discover": "pdp_discover" in data,
                        })
                        settings["pdp_credential_handle"] = get("pdp_credential_handle")
                    await client.update_settings(settings)
            return RedirectResponse(f"/{destination}", status_code=303)
        except (ValueError, OwnerError, httpx.HTTPError) as error:
            message = "The owner API is unavailable." if isinstance(error, httpx.HTTPError) else str(error)
            body = f'<p role="alert">{pages.e(message)}</p><p><a href="/{destination}">Return to {pages.PAGES[destination]}</a></p>'
            status = 503 if isinstance(error, httpx.HTTPError) else 400
            return HTMLResponse(pages.page("Action failed", body, destination), status_code=status)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        yield
        await client.aclose()

    app = Starlette(routes=[
        Route("/login", login, methods=["GET", "POST"]), Route("/style.css", assets), Route("/app.js", assets),
        Route("/studio.js", assets), Route("/studio/{method}", studio, methods=["POST"]),
        Route("/events", event_feed), Route("/actions/{name}", action, methods=["POST"]),
        Route("/", view), *(Route(f"/{key}", view) for key in pages.RENDER),
    ], lifespan=lifespan)
    app.add_middleware(CompanionMiddleware, host=f"127.0.0.1:{port}")
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path.home() / ".signet" / "wallet")
    parser.add_argument("--owner-url", default="http://127.0.0.1:8091")
    parser.add_argument("--port", type=int, default=8092)
    parser.add_argument("--no-open", action="store_true", help="Print the sign-in URL without opening a browser")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    client = OwnerClient(wallet_dir=args.dir.expanduser(), base_url=args.owner_url)
    secret = secrets.token_urlsafe(32)
    url = f"http://127.0.0.1:{args.port}/login#{secret}"
    print(f"Signet Owner Companion sign-in link (single use)\n{url}", flush=True)
    app = make_app(client, args.port, secret)

    class Server(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets)
            if self.started and not args.no_open:
                webbrowser.open_new_tab(url)

    config = uvicorn.Config(app, host="127.0.0.1", port=args.port, proxy_headers=False, access_log=False)
    Server(config).run()


if __name__ == "__main__":
    main()
