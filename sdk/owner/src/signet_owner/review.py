"""Owner-facing task summaries shared by the CLI and browser."""

from typing import Any

from .models import Agent, AuditEvent, Grant, Task, WalletEvent

PENDING = "TASK_STATE_AUTH_REQUIRED"


def fields(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Display structured values as labeled scalar fields."""
    if isinstance(value, dict):
        return [item for key, child in value.items() for item in fields(child, f"{prefix}.{key}".lstrip("."))]
    if isinstance(value, list):
        return [item for i, child in enumerate(value) for item in fields(child, f"{prefix}[{i + 1}]")]
    if value is None:
        return []
    return [(prefix or "Value", str(value))]


def review_task(
    task: Task, agent: Agent | None, grant: Grant | None,
    audit: AuditEvent | None = None, live: WalletEvent | None = None,
) -> list[tuple[str, str]]:
    request = task.get("jit_grant") or task["payload"].get("jit_grant") or {}
    target = (live or {}).get("summary") or (audit or {}).get("target_ref")
    if target is None:
        target = task["payload"].get("args") or (grant or {}).get("target")
    calls = request.get("requested_limit", (grant or {}).get("limit_calls"))
    budget = request.get("requested_budget_max", (grant or {}).get("budget_max"))
    ttl = request.get("requested_ttl_secs")
    return [
        ("Agent DID", task["iss"]),
        ("App origin", (agent or {}).get("app_origin") or "Unavailable"),
        ("Account label", (agent or {}).get("account_label") or "Unavailable"),
        ("Credential", task.get("credential_handle") or (grant or {}).get("credential_handle") or "Select on approval"),
        ("Operation", task.get("op") or "Unavailable"),
        *(fields(target, "Target") or [("Target", "Unavailable")]),
        ("Call limit", str(calls) if calls is not None else "No call limit supplied"),
        ("Budget maximum", str(budget) if budget is not None else "No budget supplied"),
        ("Requested duration", f"{ttl} seconds" if ttl is not None else (grant or {}).get("expires_utc") or "Unavailable"),
        ("Decision expires", task["expires_utc"]),
        *(fields(request.get("reason"), "Request reason") if request.get("reason") else []),
    ]
