"""Reconcile owner events with a read-only notification sink."""

import json
import inspect
import time
import hashlib
from typing import Any, Protocol

from signet_owner.review import PENDING, review_task
from .core import fingerprint


class Sink(Protocol):
    async def pending(self, task_id: str, lines: list[tuple[str, str]]) -> None: ...
    async def closed(self, task_id: str, state: str) -> None: ...


def format_lines(lines: list[tuple[str, str]]) -> str:
    """Escape control characters so task content cannot forge card rows."""
    return "\n".join(
        f"{json.dumps(k, ensure_ascii=True)}: {json.dumps(v, ensure_ascii=True)}"
        for k, v in lines
    )


def parse_limits(values: dict[str, str]) -> dict[str, int]:
    allowed = {"limit_calls", "budget_max", "expires_in"}
    if set(values) - allowed:
        raise ValueError("Unsupported limit")
    result = {}
    for key, value in values.items():
        if value:
            if not value.isascii() or not value.isdecimal() or len(value) > 18:
                raise ValueError("Limits must be positive integers")
            number = int(value)
            if number < 1:
                raise ValueError("Limits must be positive integers")
            result[key] = number
    if not result:
        raise ValueError("Select at least one limit")
    return result


async def ref_call(bridge: Any, method: str, *args: Any) -> Any:
    result = getattr(bridge, method)(*args)
    return await result if inspect.isawaitable(result) else result


def render(
    task: dict[str, Any], agent: dict[str, Any] | None, grant: dict[str, Any] | None
) -> list[tuple[str, str]]:
    """Use the wallet's summary, never fall back to raw request arguments."""
    safe_task = dict(task)
    safe_task["payload"] = {}
    safe_task.pop("proposed_target", None)
    if task.get("jit_grant"):
        safe_task["jit_grant"] = {
            k: v for k, v in task["jit_grant"].items() if k != "reason"
        }
    return review_task(safe_task, agent, grant)


class ApprovalFeed:
    def __init__(self, client: Any, sink: Sink):
        self.client = client
        self.sink = sink
        self.seen: dict[str, tuple[str, int]] = {}
        self.closed_grants: dict[str, str] = {}

    async def reconcile(self, tasks: list[dict[str, Any]]) -> None:
        pending = {t["id"]: t for t in tasks if t["state"] == PENDING}
        by_id = {t["id"]: t for t in tasks}
        for task_id in sorted(self.seen.keys() - pending.keys()):
            task = by_id.get(task_id, {})
            state = task.get("state", "unavailable")
            grant_id = task.get("grant_id") if state == "TASK_STATE_COMPLETED" else None
            if grant_id and hasattr(self.sink, "platform"):
                await self.sink.closed(task_id, state, retain=True)
                self.closed_grants[task_id] = grant_id
            else:
                await self.sink.closed(task_id, state)
            if hasattr(self.sink, "platform"):
                await ref_call(
                    self.sink.bridge, "remove_snapshot", self.sink.platform, task_id
                )
            del self.seen[task_id]
        grants = await self.client.grants() if pending or self.closed_grants else []
        for task_id, grant_id in list(self.closed_grants.items()):
            grant = next((g for g in grants if g["id"] == grant_id), None)
            if grant and grant.get("revoked"):
                await self.sink.closed(task_id, "GRANT_REVOKED")
                del self.closed_grants[task_id]
        agents = await self.client.agents() if pending else []

        def grant_for(task: dict[str, Any]) -> dict[str, Any] | None:
            return next((g for g in grants if g["id"] == task.get("grant_id")), None)

        def digest_for(task: dict[str, Any]) -> str:
            agent = next((a for a in agents if a["did"] == task["iss"]), None)
            base = fingerprint(task, grant_for(task), agent)
            if not hasattr(self.sink, "platform"):
                return base
            context = [base, self.sink.bridge.mode, self.sink.bridge.bindings()]
            return hashlib.sha256(
                json.dumps(context, sort_keys=True).encode()
            ).hexdigest()

        now = int(time.time())
        fresh = [
            t
            for task_id, t in pending.items()
            if self.seen.get(task_id, ("", 0))[0] != digest_for(t)
            or self.seen.get(task_id, ("", 0))[1] <= now
        ]
        if not fresh:
            return
        for task in fresh:
            agent = next((a for a in agents if a["did"] == task["iss"]), None)
            grant = grant_for(task)
            await self.sink.pending(task["id"], render(task, agent, grant))
            digest = digest_for(task)
            refresh_at = min(now + 240, task["expires_at"])
            if hasattr(self.sink, "platform"):
                await ref_call(
                    self.sink.bridge,
                    "save_snapshot",
                    self.sink.platform,
                    task["id"],
                    digest,
                    refresh_at,
                )
            self.seen[task["id"]] = (digest, refresh_at)

    async def run(self) -> None:
        tracked = getattr(self.sink, "tracked", None)
        if tracked:
            self.seen.update({task_id: ("", 0) for task_id in await tracked()})
        if hasattr(self.sink, "platform"):
            for task_id, digest, refresh_at in await ref_call(
                self.sink.bridge, "snapshots", self.sink.platform
            ):
                self.seen[task_id] = (digest, refresh_at)
        async for event in self.client.events():
            tasks = (
                event["tasks"]
                if event["kind"] == "reconcile"
                else await self.client.tasks()
            )
            await self.reconcile(tasks)
