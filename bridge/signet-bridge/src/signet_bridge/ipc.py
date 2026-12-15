"""Loopback-only bridge IPC; the bearer token authorizes a trusted adapter process."""

import hmac
import ipaddress
from typing import Any
from urllib.parse import urlsplit

import httpx
from aiohttp import web
from .core import BridgeError


def origin(value: str) -> str:
    p = urlsplit(value)
    try:
        loopback = (
            p.hostname == "localhost"
            or ipaddress.ip_address(p.hostname or "").is_loopback
        )
    except ValueError:
        loopback = False
    if (
        p.scheme != "http"
        or not loopback
        or p.username
        or p.password
        or p.path.strip("/")
        or p.query
        or p.fragment
    ):
        raise ValueError("IPC must use a loopback HTTP origin")
    return value.rstrip("/")


def _fields(value: dict, names: tuple[str, ...]) -> dict:
    return {k: value[k] for k in names if k in value}


def display_task(task: dict) -> dict:
    safe = _fields(
        task,
        (
            "id",
            "iss",
            "state",
            "action",
            "op",
            "approval_summary",
            "metered",
            "artifact_ttl_cap",
            "grant_id",
            "credential_handle",
            "expires_at",
            "expires_utc",
            "updated_at",
        ),
    )
    request = task.get("jit_grant") or task.get("payload", {}).get("jit_grant") or {}
    safe["jit_grant"] = _fields(
        request, ("requested_limit", "requested_budget_max", "requested_ttl_secs")
    )
    safe["payload"] = {}
    return safe


def display_grant(grant: dict | None) -> dict | None:
    return (
        None
        if grant is None
        else _fields(
            grant,
            (
                "id",
                "credential_handle",
                "target",
                "used_calls",
                "limit_calls",
                "budget_spent",
                "budget_max",
                "expires_utc",
                "revoked",
                "version",
            ),
        )
    )


def display_agent(agent: dict | None) -> dict | None:
    return (
        None
        if agent is None
        else _fields(agent, ("did", "app_origin", "account_label", "connected"))
    )


def server(bridge: Any, token: str, platform: str) -> web.Application:
    if platform not in {"slack", "discord", "telegram"}:
        raise ValueError("IPC platform must be explicitly scoped")
    app = web.Application(client_max_size=65536)

    async def dispatch(request: web.Request) -> web.Response:
        auth = request.headers.get("Authorization", "")
        if not hmac.compare_digest(
            auth.encode("utf-8"), ("Bearer " + token).encode("utf-8")
        ):
            return web.json_response({"error": "unauthorized"}, status=401)
        if request.content_type != "application/json":
            return web.json_response({"error": "invalid request"}, status=400)
        try:
            body = await request.json()
            op = body["op"]
            if "platform" in body and body["platform"] != platform:
                return web.json_response({"error": "request rejected"}, status=403)
            bindings = [b for b in bridge.bindings() if b[0] == platform]
            dids = {b[3] for b in bindings}
            if op == "status":
                result = {"mode": bridge.current_mode(), "bindings": bindings}
            elif op == "tasks":
                result = [
                    display_task(t)
                    for t in await bridge.client.tasks()
                    if t["iss"] in dids
                ]
            elif op == "grants":
                tasks = await bridge.client.tasks()
                ids = {t.get("grant_id") for t in tasks if t["iss"] in dids}
                result = [
                    display_grant(g)
                    for g in await bridge.client.grants()
                    if g["id"] in ids
                ]
            elif op == "accounts":
                handles = {b[4] for b in bindings}
                result = [
                    _fields(a, ("handle", "operations"))
                    for a in await bridge.client.accounts()
                    if a["handle"] in handles
                ]
            elif op == "agents":
                result = [
                    display_agent(a)
                    for a in await bridge.client.agents()
                    if a["did"] in dids
                ]
            elif op == "issue":
                result = await bridge.issue(
                    body["platform"],
                    body["channel"],
                    body["user"],
                    body["task"],
                    body["action"],
                )
                result = (
                    result[0],
                    display_task(result[1]),
                    display_grant(result[2]),
                    display_agent(result[3]),
                    result[4],
                )
            elif op == "decide":
                result = await bridge.decide(
                    body["token"], body["platform"], body["channel"], body["user"]
                )
            elif op == "confirm":
                result = await bridge.confirm(
                    body["token"],
                    body["platform"],
                    body["channel"],
                    body["user"],
                    body.get("limits"),
                )
                result = (
                    result[0],
                    display_task(result[1]),
                    display_grant(result[2]),
                    display_agent(result[3]),
                    result[4],
                )
            elif op == "record_ref":
                bridge.record_ref(
                    body["platform"], body["channel"], body["task"], body["message"]
                )
                result = None
            elif op == "references":
                result = bridge.references(body["platform"], body.get("task"))
            elif op == "remove_ref":
                bridge.remove_ref(
                    body["platform"], body["channel"], body["task"], body["message"]
                )
                result = None
            elif op == "snapshots":
                result = bridge.snapshots(body["platform"])
            elif op == "save_snapshot":
                bridge.save_snapshot(
                    body["platform"], body["task"], body["digest"], body["refresh_at"]
                )
                result = None
            elif op == "remove_snapshot":
                bridge.remove_snapshot(body["platform"], body["task"])
                result = None
            else:
                return web.json_response({"error": "invalid request"}, status=400)
            return web.json_response({"result": result})
        except (BridgeError, KeyError, TypeError, ValueError):
            return web.json_response({"error": "request rejected"}, status=403)
        except Exception:
            # Never expose provider errors, wallet responses, or credentials to the adapter.
            return web.json_response({"error": "unavailable"}, status=503)

    app.router.add_post("/bridge", dispatch)
    return app


class RemoteBridge:
    def __init__(self, url: str, token: str):
        self.http = httpx.AsyncClient(
            base_url=origin(url),
            headers={"Authorization": "Bearer " + token},
            follow_redirects=False,
            trust_env=False,
            timeout=15,
        )
        self.client = self
        self.mode = "readonly"
        self._bindings: list[tuple] = []

    async def close(self) -> None:
        await self.http.aclose()

    async def call(self, op: str, **data: Any) -> Any:
        try:
            response = await self.http.post("/bridge", json={"op": op, **data})
            if response.status_code != 200:
                raise BridgeError("Bridge IPC rejected the request")
            return response.json()["result"]
        except (httpx.HTTPError, KeyError, ValueError):
            raise BridgeError("Bridge IPC is unavailable") from None

    async def refresh(self) -> None:
        status = await self.call("status")
        self.mode, self._bindings = (
            status["mode"],
            [tuple(x) for x in status["bindings"]],
        )

    def bindings(self) -> list[tuple]:
        return self._bindings

    async def tasks(self, **kwargs: Any) -> list:
        tasks = await self.call("tasks")
        return [t for t in tasks if all(t.get(k) == v for k, v in kwargs.items())]

    async def agents(self) -> list:
        return await self.call("agents")

    async def grants(self) -> list:
        return await self.call("grants")

    async def accounts(self) -> list:
        return await self.call("accounts")

    async def issue(
        self, platform: str, channel: str, user: str, task: str, action: str
    ) -> Any:
        return await self.call(
            "issue",
            platform=platform,
            channel=channel,
            user=user,
            task=task,
            action=action,
        )

    async def decide(self, token: str, platform: str, channel: str, user: str) -> Any:
        return await self.call(
            "decide", token=token, platform=platform, channel=channel, user=user
        )

    async def confirm(
        self,
        token: str,
        platform: str,
        channel: str,
        user: str,
        limits: dict | None = None,
    ) -> Any:
        return await self.call(
            "confirm",
            token=token,
            platform=platform,
            channel=channel,
            user=user,
            limits=limits,
        )

    async def record_ref(
        self, platform: str, channel: str, task: str, message: str
    ) -> None:
        await self.call(
            "record_ref", platform=platform, channel=channel, task=task, message=message
        )

    async def references(self, platform: str, task: str | None = None) -> list:
        return await self.call("references", platform=platform, task=task)

    async def remove_ref(
        self, platform: str, channel: str, task: str, message: str
    ) -> None:
        await self.call(
            "remove_ref", platform=platform, channel=channel, task=task, message=message
        )

    async def snapshots(self, platform: str) -> list:
        return await self.call("snapshots", platform=platform)

    async def save_snapshot(
        self, platform: str, task: str, digest: str, refresh_at: int
    ) -> None:
        await self.call(
            "save_snapshot",
            platform=platform,
            task=task,
            digest=digest,
            refresh_at=refresh_at,
        )

    async def remove_snapshot(self, platform: str, task: str) -> None:
        await self.call("remove_snapshot", platform=platform, task=task)

    async def events(self):
        """Polling is a reconnect-safe snapshot; adapters do not hold the owner SSE token."""
        import asyncio

        delay = 0.5
        while True:
            try:
                await self.refresh()
                tasks = await self.tasks()
            except BridgeError:
                await asyncio.sleep(delay)
                delay = min(5, delay * 2)
                continue
            delay = 0.5
            yield {"kind": "reconcile", "tasks": tasks, "recent_events": []}
            await asyncio.sleep(2)
