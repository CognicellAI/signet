"""Async client for the loopback Owner Control API."""

import asyncio
from copy import copy
import hashlib
import time
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from . import models as m


def reviewed_approval(task: m.Task, choices: m.Approval, acknowledgements: list[str], reviewed_at: int) -> m.Approval:
    """Commit to the reviewed task, owner choices and absolute time anchor."""
    if "consent" in choices:
        raise ValueError("Supply owner choices separately from consent")
    if choices.get("attachments") == []:
        choices = choices.copy()
        del choices["attachments"]
    decision = task.get("decision")
    if not decision:
        raise ValueError("Missing reviewed decision")
    material = [task["id"], task["canonical_request_digest"], decision["decision_id"],
                reviewed_at, acknowledgements, choices]
    raw = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return {**choices, "consent": {"reviewed_at": reviewed_at, "acknowledgements": acknowledgements,
            "review_digest": hashlib.sha256(raw.encode()).hexdigest()}}


class OwnerError(Exception):
    def __init__(self, status: int, reason: str, *, grant_id: str | None = None):
        self.details: dict[str, Any] = {}
        self.status = status
        self.reason = reason
        self.grant_id = grant_id
        super().__init__(f"{reason}. Associated grant: {grant_id}" if grant_id else reason)


class InstallConflict(OwnerError):
    """The manifest pack conflicts with the installed registry."""


class PolicyDenied(OwnerError):
    """A task was rejected by the wallet's policy."""


def segment(value: str) -> str:
    if not value or value in {".", ".."} or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid path identifier")
    return quote(value, safe="")


class PreparedConsent(Exception):
    """Interrupt form submission before sending any mutation."""

    def __init__(self, challenge: dict):
        self.challenge = challenge


class OwnerClient:
    def __init__(
        self, token: str | None = None, *, wallet_dir: Path | None = None,
        base_url: str | None = None, transport: httpx.AsyncBaseTransport | None = None,
    ):
        if base_url is None:
            if wallet_dir is not None and transport is None:
                from .local_transport import LocalTransport
                transport = LocalTransport(wallet_dir)
            base_url = "http://127.0.0.1:8091"
        url = urlsplit(base_url)
        if (
            url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1", "::1"}
            or url.username is not None or url.password is not None or url.path.strip("/")
            or url.query or url.fragment
        ):
            raise ValueError("Owner API must use a loopback HTTP origin")
        if (token is None) == (wallet_dir is None):
            raise ValueError("Provide an owner token or wallet directory")
        self._origin = base_url.rstrip("/")
        self._token_value = token
        self._wallet_dir = wallet_dir
        self._http = httpx.AsyncClient(
            base_url=self._origin, follow_redirects=False, trust_env=False, transport=transport,
        )

    async def __aenter__(self) -> "OwnerClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    def _headers(self) -> dict[str, str]:
        token = self._token_value
        if self._wallet_dir is not None:
            try:
                token = (self._wallet_dir / "owner.token").read_text().strip()
            except OSError:
                raise OwnerError(503, "Owner token is unavailable") from None
        if not token or not token.isascii() or any(c.isspace() for c in token):
            raise OwnerError(503, "Owner token is invalid")
        return {"Authorization": f"Bearer {token}"}

    @staticmethod
    async def _check(response: httpx.Response) -> None:
        if response.is_success:
            return
        await response.aread()
        try:
            reason = response.json().get("error")
        except (ValueError, AttributeError):
            reason = None
        if not isinstance(reason, str):
            reason = f"Owner API returned HTTP {response.status_code}"
        error = InstallConflict if response.status_code == 409 and response.url.path == "/api/v1/packs" else OwnerError
        failure = error(response.status_code, reason)
        try:
            details = response.json()
            if isinstance(details, dict):
                failure.details = details
                if details.get("diagnostic"):
                    failure.args = (details["diagnostic"]["message"],)
        except ValueError:
            pass
        raise failure

    _prepare_only = False
    _proof: dict | None = None

    def with_consent(self, *, prepare_only: bool = False, proof: dict | None = None) -> "OwnerClient":
        """Scope proof handling to one form submission, never the shared session."""
        scoped = copy(self)
        scoped._prepare_only = prepare_only
        scoped._proof = proof
        return scoped

    async def _prepare_consent(self, method: str, path: str, body: Any) -> None:
        from urllib.parse import unquote

        parts = path.split("/")
        action = {
            "accounts": "account.connect", "settings": "settings.update",
            "packs": "pack.install", "connect/confirm": "connect.confirm",
            "oauth/start": "oauth.start",
        }.get(path)
        payload = body
        if action is None:
            identifier = unquote(parts[1]) if len(parts) > 1 else ""
            if parts[0] == "agents" and parts[-1] == "operation-listings":
                action, payload = "agent.listings", {"did": identifier, **body}
            elif parts[0] == "accounts" and parts[-1] == "network" and len(parts) == 3:
                action = "account.network"
                payload = {"handle": identifier, "review_id": (body or {}).get("review_id")}
            elif parts[0] == "accounts" and len(parts) == 2 and method == "DELETE":
                action, payload = "account.disconnect", {"handle": identifier}
            elif parts[0] == "tasks" and parts[-1] == "approve":
                pending = await self.tasks(state="TASK_STATE_AUTH_REQUIRED")
                task = next((t for t in pending if t["id"] == identifier), None)
                if task is None:
                    raise ValueError("Task is no longer awaiting approval")
                if task.get("grant_id") and task.get("approval_request_jws"):
                    raise PreparedConsent({"approval_request_jws": task["approval_request_jws"]})
                action = "task.approve_step_up" if task.get("grant_id") else "task.approve_jit"
                payload = {"task_id": identifier, "approval": body}
            else:
                raise ValueError("This action does not support a signing challenge.")
        challenge = await self.with_consent()._json("POST", "owner/challenge",
                                                     body={"action": action, "input": payload})
        raise PreparedConsent(challenge)

    async def _request(
        self, method: str, path: str, *, body: m.Document | list[m.GrantRebind] | None = None,
        params: dict[str, str] | None = None,
    ) -> httpx.Response:
        headers = self._headers()
        if method != "GET":
            if self._prepare_only:
                await self._prepare_consent(method, path, body)
            if self._proof is not None:
                headers["x-signet-owner-proof"] = json.dumps(self._proof, separators=(",", ":"))
        response = await self._http.request(
            method, f"/api/v1/{path}", headers=headers, json=body, params=params,
        )
        await self._check(response)
        return response

    async def _json(self, method: str, path: str, **kwargs: Any) -> Any:
        return (await self._request(method, path, **kwargs)).json()

    async def draft(self, draft: dict) -> dict:
        return await self._json("POST", "authorization/draft", body=draft)

    async def wallet(self) -> m.Wallet:
        return await self._json("GET", "wallet")

    async def update_settings(self, settings: m.Settings) -> m.WalletSettings:
        return await self._json("PUT", "settings", body=settings)

    async def packs(self) -> list[m.PackReceipt]:
        return (await self._json("GET", "packs"))["packs"]

    async def install_pack(self, pack: m.PackInstall) -> m.PackReceipt:
        return await self._json("POST", "packs", body=pack)

    async def policies(self) -> list[m.Policy]:
        return (await self._json("GET", "policies"))["policies"]

    async def describe(self) -> m.Document:
        return await self._json("GET", "authorization/describe")

    async def validate(self, policy: m.Document) -> m.Document:
        return await self._json("POST", "authorization/validate", body=policy)

    async def prepare(self, change: m.Document) -> m.Document:
        return await self._json("POST", "authorization/prepare", body=change)

    async def simulate(self, change: m.Document, scenarios: list[m.Document]) -> m.Document:
        return await self._json("POST", "policies/simulate", body={"change": change, "scenarios": scenarios})

    async def confirm(self, change: m.Document, review_digest: str, *, confirm_delete: str | None = None, acknowledgements: dict[str, list[str]] | None = None, proof: dict | None = None) -> m.Document:
        if not review_digest:
            raise ValueError("Supply the reviewed digest")
        return await self._json("POST", "authorization/confirm", body={
            **({"proof": proof} if proof is not None else {}),
            "change": change, "review_digest": review_digest, "confirm_delete": confirm_delete,
            "acknowledgements": acknowledgements if acknowledgements is not None else {},
        })

    async def export_policy(self, policy_id: str, revision: str) -> m.Policy:
        for row in await self.policies():
            if row["policy_id"] == policy_id and row["policy_revision"] == revision:
                return row
        raise ValueError("Unknown policy revision")

    async def put_policy(self, policy: m.Policy, *, review_digest: str) -> m.Policy:
        return (await self.confirm({"policy": policy}, review_digest))["published"]

    async def delete_policy(self, policy_id: str, *, review_digest: str, confirm_delete: str) -> None:
        await self.confirm({"delete": policy_id}, review_digest, confirm_delete=confirm_delete)

    async def simulate_policy(self, input_document: m.Document, source: str | None = None) -> m.Document:
        body = {"input": input_document}
        if source is not None:
            body["policy_source"] = source
        return await self._json("POST", "policies/simulate", body=body)

    async def accounts(self) -> list[m.Account]:
        return (await self._json("GET", "accounts"))["accounts"]

    async def add_account(self, handle: str, credential: m.Document) -> m.Account:
        return await self._json("POST", "accounts", body={"handle": handle, "credential": credential})

    async def review_network(self, handle: str) -> m.Document:
        return await self._json("POST", f"accounts/{segment(handle)}/network/preview")

    async def trust_network(self, handle: str, review_id: str) -> m.Document:
        return await self._json("POST", f"accounts/{segment(handle)}/network", body={"review_id": review_id})

    async def revoke_network(self, handle: str) -> m.Document:
        return await self._json("DELETE", f"accounts/{segment(handle)}/network")

    async def delete_account(self, handle: str) -> None:
        await self._request("DELETE", f"accounts/{segment(handle)}")

    async def start_oauth(self, setup: m.OAuthSetup) -> str:
        return (await self._json("POST", "oauth/start", body=setup))["authorization_url"]

    async def agents(self) -> list[m.Agent]:
        return (await self._json("GET", "agents"))["agents"]

    async def disconnect_agent(self, did: str) -> None:
        await self._request("POST", f"agents/{segment(did)}/disconnect")

    async def inspect_connect(self, request: m.ConnectRequest) -> m.ConnectInspection:
        return await self._json("POST", "connect/inspect", body=request)

    async def connect(self, request: m.ConnectRequest) -> m.ConnectResult:
        return await self._json("POST", "connect/confirm", body=request)

    async def listings(self, did: str) -> list[str]:
        return (await self._json("GET", f"agents/{segment(did)}/operation-listings"))["operations"]

    async def put_listings(self, did: str, operations: list[str]) -> list[str]:
        return (await self._json(
            "PUT", f"agents/{segment(did)}/operation-listings", body={"operations": operations},
        ))["operations"]

    async def grants(self) -> list[m.Grant]:
        return (await self._json("GET", "grants"))["grants"]

    async def create_grant(self, grant: m.NewGrant, *, review_digest: str, acknowledgements: dict[str, list[str]] | None = None) -> m.Grant:
        return (await self.confirm({"grant": grant}, review_digest, acknowledgements=acknowledgements))["issued"]

    async def grant_revisions(self, grant_id: str) -> list[m.Grant]:
        return (await self._json("GET", f"grants/{segment(grant_id)}/revisions"))["revisions"]

    async def rebind_grants(self, changes: list[m.GrantRebind], *, review_digest: str, acknowledgements: dict[str, list[str]] | None = None) -> list[m.Grant]:
        return (await self.confirm({"rebind": changes}, review_digest, acknowledgements=acknowledgements))["rebound"]

    async def revoke(self, grant_id: str) -> None:
        await self._request("POST", f"grants/{segment(grant_id)}/revoke")

    async def tasks(self, *, state: str | None = None, iss: str | None = None) -> list[m.Task]:
        params = {key: value for key, value in {"state": state, "iss": iss}.items() if value is not None}
        return (await self._json("GET", "tasks", params=params))["tasks"]

    async def approve(self, task_id: str, approval: m.Approval | None = None, *,
                      acknowledgements: list[str] | None = None, reviewed_at: int | None = None) -> m.Task:
        if approval:
            pending = await self.tasks(state="TASK_STATE_AUTH_REQUIRED")
            task = next((row for row in pending if row["id"] == task_id), None)
            if task is None:
                raise OwnerError(409, "Task is no longer awaiting approval")
            if task.get("grant_id"):
                raise OwnerError(400, "Standing grants only accept approval with their existing limits")
            approval = reviewed_approval(task, approval, acknowledgements or [],
                                         int(time.time()) if reviewed_at is None else reviewed_at)
        result = await self._json("POST", f"tasks/{segment(task_id)}/approve", body=approval or {})
        state = result["state"]
        if state in {"TASK_STATE_REJECTED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED"}:
            error_type = PolicyDenied if state == "TASK_STATE_REJECTED" else OwnerError
            raise error_type(200, result.get("error") or state, grant_id=result.get("grant_id"))
        return result

    async def deny(self, task_id: str) -> m.Document:
        return await self._json("POST", f"tasks/{segment(task_id)}/deny")

    async def recent_events(self, category: str | None = None) -> list[m.AuditEvent]:
        params = {"category": category} if category is not None else None
        return (await self._json("GET", "events/recent", params=params))["events"]

    async def metrics(self) -> str:
        return (await self._request("GET", "metrics")).text

    async def events(self) -> AsyncIterator[m.WalletEvent | m.Reconciliation]:
        """Reconcile after opening each stream so notifications during the snapshot are buffered."""
        delay = 0.25
        timeout = httpx.Timeout(40, connect=5)
        while True:
            try:
                async with self._http.stream(
                    "GET", "/api/v1/events", headers=self._headers() | {"Accept": "text/event-stream"},
                    timeout=timeout,
                ) as response:
                    await self._check(response)
                    if not response.headers.get("content-type", "").startswith("text/event-stream"):
                        raise OwnerError(502, "Owner API returned an invalid event stream")
                    tasks, recent = await asyncio.gather(self.tasks(), self.recent_events())
                    yield {"kind": "reconcile", "tasks": tasks, "recent_events": recent}
                    delay = 0.25
                    data: list[str] = []
                    async for line in response.aiter_lines():
                        if line == "" and data:
                            event = json.loads("\n".join(data))
                            data.clear()
                            yield event
                        elif line.startswith("data:"):
                            data.append(line[5:].removeprefix(" "))
            except httpx.TransportError:
                pass
            except OwnerError as error:
                # A disk-backed token can briefly disappear or rotate during wallet restart.
                retryable = error.status >= 500 or error.status == 401 and self._wallet_dir is not None
                if not retryable:
                    raise
            await asyncio.sleep(delay)
            delay = min(5, delay * 2)
