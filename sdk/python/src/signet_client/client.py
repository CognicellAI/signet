"""Caller-scoped Signet discovery, invocation and task retrieval."""

import json
from collections.abc import AsyncIterator
from contextlib import aclosing
from dataclasses import dataclass
from uuid import uuid4
from typing import TypedDict, NotRequired

import httpx

from .signer import json_bytes
from .transport import A2aTransport, read_bounded
from .verifier import (
    CardVerifier,
    RustCliVerifier,
    discovery_extension,
    validate_catalog,
)


class GrantRequest(TypedDict):
    reason: str
    requested_limit: int | None
    requested_budget_max: int | None
    requested_ttl_secs: int | None
    step_up: NotRequired[bool]


class RpcError(Exception):
    def __init__(self, status: int, code: int):
        self.status = status
        self.code = code
        super().__init__(f"Signet returned HTTP {status} / JSON-RPC {code}")


@dataclass(frozen=True)
class TaskOutcome:
    task_id: str
    context_id: str
    state: str
    grant_id: str | None
    message: str | None
    artifact: dict | None

    @classmethod
    def from_task(cls, task):
        status = task["status"]
        messages = status.get("message", {}).get("parts", [])
        artifacts = task.get("artifacts", [])
        return cls(
            task["id"],
            task["contextId"],
            status["state"],
            task.get("metadata", {}).get("grant_id"),
            messages[0].get("text") if messages else None,
            artifacts[0]["parts"][0].get("data") if artifacts else None,
        )

    @property
    def outcome_unknown(self):
        return self.state == "TASK_STATE_FAILED" and self.message == "outcome_unknown"


class SignetClient:
    def __init__(
        self,
        *,
        endpoint: str,
        wallet_did: str,
        agent_did: str,
        transport: A2aTransport,
        verifier: CardVerifier | None = None,
    ):
        self.endpoint = endpoint
        self.wallet_did = wallet_did
        self.agent_did = agent_did
        self.transport = transport
        self.verifier = verifier or RustCliVerifier()
        self._selected = None

    async def verify_peer(self):
        if httpx.URL(self.endpoint).scheme != "https":
            raise ValueError("Hosted wallet discovery requires an HTTPS endpoint")
        history = await self.verifier.inspect(self.wallet_did, self.endpoint)
        self._selected = (self.wallet_did, self.endpoint)
        return history

    async def verify_local_peer(self, http: httpx.AsyncClient):
        """Opt in to HTTP for a numeric loopback development wallet."""
        url = httpx.URL(self.endpoint)
        if (
            url.scheme != "http"
            or url.host not in {"127.0.0.1", "::1"}
            or url.userinfo
            or url.fragment
            or url.query
        ):
            raise ValueError("Expected a numeric HTTP loopback wallet endpoint")

        async def fetch(path, limit):
            async with http.stream(
                "GET", url.copy_with(path=path), follow_redirects=False
            ) as response:
                response.raise_for_status()
                return await read_bounded(response, limit)

        history = (await fetch("/.well-known/did.jsonl", 1024 * 1024)).decode()
        card = json.loads(await fetch("/.well-known/agent-card.json", 64 * 1024))
        verified = await self.verifier.wallet(self.wallet_did, history, card)
        if verified["endpoint"] != self.endpoint:
            raise ValueError("The wallet DID does not bind this endpoint")
        discovery_extension(card, self.endpoint)
        self._selected = (self.wallet_did, self.endpoint)
        return history

    async def _exchange(
        self, method, params, *, streaming=False
    ) -> AsyncIterator[tuple[dict, str]]:
        if self._selected != (self.wallet_did, self.endpoint):
            raise ValueError(
                "Verify the selected wallet before sending signed requests"
            )
        rpc_id = str(uuid4())
        body = json_bytes(
            {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
        )
        async with self.transport.exchange(
            self.endpoint,
            self.wallet_did,
            body,
            streaming=streaming,
        ) as response:
            async for frame in response.messages:
                error = frame.get("error")
                # A wallet can reject a request before parsing its JSON-RPC ID.
                early_rejection = (
                    400 <= response.status < 600
                    and "id" in frame
                    and frame["id"] is None
                    and isinstance(error, dict)
                    and type(error.get("code")) is int
                    and "result" not in frame
                )
                if frame.get("jsonrpc") != "2.0" or (
                    frame.get("id") != rpc_id and not early_rejection
                ):
                    raise ValueError("Invalid A2A response envelope or request ID")
                if "error" in frame or not 200 <= response.status < 300:
                    code = error.get("code", -1) if isinstance(error, dict) else -1
                    raise RpcError(response.status, code)
                yield frame["result"], response.request_sha256

    async def _rpc(self, method, params):
        # Finish consuming the response in its transport context, even under cancellation.
        async with aclosing(self._exchange(method, params)) as results:
            try:
                return await anext(results)
            except StopAsyncIteration:
                raise ValueError("Empty A2A response") from None

    async def discover(self, history: str):
        card, digest = await self._rpc("GetExtendedAgentCard", {})
        ops = await self.verifier.discovery(
            self.wallet_did, self.agent_did, digest, history, card
        )
        discovery_extension(card, self.endpoint)
        return validate_catalog(ops)

    async def invoke(
        self,
        op: str,
        args: dict,
        *,
        request_id: str,
        jit_grant: GrantRequest | None = None,
        grant_id: str | None = None,
    ) -> TaskOutcome:
        return await self._send("invoke", op, args, request_id, jit_grant, grant_id)

    async def request_grant(self, op: str, target: dict, *, request_id: str,
                            jit_grant: GrantRequest) -> TaskOutcome:
        return await self._send("request_grant", op, target, request_id, jit_grant, None)

    async def _send(self, action, op, args, request_id, jit_grant, grant_id):
        data = {
            "wallet_did": self.wallet_did,
            "request_id": request_id,
            "action": action,
            "op": op,
            "args": args,
        }
        if jit_grant is not None:
            data["jit_grant"] = jit_grant
        if grant_id is not None:
            data["grant_id"] = grant_id
        result, _ = await self._rpc(
            "SendMessage",
            {
                "message": {
                    "messageId": request_id,
                    "role": "ROLE_USER",
                    "parts": [{"data": data}],
                }
            },
        )
        return TaskOutcome.from_task(result["task"])

    async def get_task(self, task_id):
        result, _ = await self._rpc("GetTask", {"id": task_id})
        return TaskOutcome.from_task(result)

    async def cancel_task(self, task_id):
        result, _ = await self._rpc("CancelTask", {"id": task_id})
        return TaskOutcome.from_task(result)

    async def subscribe(self, task_id):
        async with aclosing(
            self._exchange("SubscribeToTask", {"id": task_id}, streaming=True)
        ) as results:
            async for result, _ in results:
                yield result
