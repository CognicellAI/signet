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
    summary = task.get("approval_summary") or (live or {}).get("summary") or task["payload"].get("args")
    target_ref = (audit or {}).get("target_ref")
    if task.get("grant_id"):
        credential = task.get("credential_handle") or (grant or {}).get("credential_handle") or "Unavailable"
        bounds = [("Standing grant", task["grant_id"])]
        if grant:
            budget = grant.get("budget_max")
            bounds.extend(fields(grant["target"], "Grant target"))
            bounds.extend([
                ("Calls used / limit", f'{grant["used_calls"]} / {grant["limit_calls"]}'),
                ("Budget spent / maximum", f'{grant["budget_spent"]} / {budget if budget is not None else "Uncapped"}'),
                ("Grant expires", grant["expires_utc"]),
            ])
        else:
            bounds.append(("Grant limits", "Unavailable"))
    else:
        credential = "Select on approval"
        budget = request.get("requested_budget_max")
        bounds = [
            ("Requested call limit", str(request.get("requested_limit", 1))),
            ("Requested budget maximum", str(budget) if budget is not None else "Uncapped"),
            ("Requested duration", f'{request.get("requested_ttl_secs", 900)} seconds'),
        ]
    step_ups = (task.get("decision") or {}).get("step_up_policy_ids") or []
    return [
        ("Agent DID", task["iss"]),
        ("App origin", (agent or {}).get("app_origin") or "Unavailable"),
        ("Account label", (agent or {}).get("account_label") or "Unavailable"),
        ("Credential", credential),
        ("Operation", task.get("op") or "Unavailable"),
        *([("Target", target_ref)] if target_ref else []),
        *(fields(summary, "Grant request" if task["action"] == "request_grant" else "Action")
          or [("Action details", "Unavailable")]),
        *bounds,
        *([("Approval required by", ", ".join(step_ups))] if step_ups else []),
        ("Decision expires", task["expires_utc"]),
        *(fields(request.get("reason"), "Request reason") if request.get("reason") else []),
    ]
