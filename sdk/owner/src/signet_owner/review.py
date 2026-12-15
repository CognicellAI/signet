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
            snapshot = (task.get("decision") or {}).get("evidence")
            budget = (snapshot or {}).get("budget_max")
            bounds.extend(fields(grant["target"], "Grant target"))
            bounds.extend([
                ("Calls used / limit", f'{snapshot["used_calls"]} / {snapshot["limit_calls"] or "No call limit"}' if snapshot else "Unknown"),
                ("Budget spent / maximum", f'{snapshot["budget_spent"]} / {budget if budget is not None else ("No budget limit" if task.get("metered") else "Not metered")}'
                 + (f' {snapshot["grant_unit"]}' if snapshot.get("grant_unit") else "") if snapshot else "Unknown"),
                ("Grant expires", grant["expires_utc"] or "Until revoked"),
            ])
        else:
            bounds.append(("Grant limits", "Unavailable"))
    else:
        credential = "Select on approval"
        budget = request.get("requested_budget_max")
        bounds = [
            *fields(task.get("proposed_target"), "Future access"),
            ("Future approvals", "Recurring use requires approval unless you explicitly choose unattended use"),
            ("Requested call limit", str(request.get("requested_limit") or "No call limit")),
            ("Requested budget maximum", str(budget) if budget is not None else ("No budget limit" if task.get("metered") else "Not metered")),
            ("Requested duration", f'{request["requested_ttl_secs"]} seconds' if request.get("requested_ttl_secs") else "Until revoked"),
            ("Artifact lifetime", f'At most {task["artifact_ttl_cap"]} seconds' if task.get("artifact_ttl_cap") else "Wallet executed"),
        ]
    step_ups = (task.get("decision") or {}).get("step_up_policy_ids") or []
    return [
        *explain(task.get("decision")),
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
        ("Approval deadline", task["expires_utc"]),
        *(fields(request.get("reason"), "Request reason") if request.get("reason") else []),
    ]


def amount(value: int, facts: dict[str, Any]) -> str:
    money = facts.get("money")
    if not money:
        return f"{value} {facts['unit']}"
    digits = money["digits"]
    whole, fraction = divmod(abs(value), 10 ** digits)
    decimal = f".{fraction:0{digits}d}" if digits else ""
    return f"{'-' if value < 0 else ''}{whole:,}{decimal} {money['currency']}"


def explain(decision: dict[str, Any] | None) -> list[tuple[str, str]]:
    """Format only facts recorded by the wallet. An owner can choose any @reason."""
    if not decision:
        return [("Local decision", "Unknown · no recorded evidence")]
    remote = decision.get("external_check")
    verdict = "allow" if remote else decision.get("verdict")
    outcome = {"allow": "Allowed locally", "step_up": "Needs your approval", "deny": "Blocked",
               "invalid": "Invalid request"}.get(verdict, "Unknown")
    rows = [("Local decision", outcome)]
    if remote:
        rows.append(("External check", {"denied": "Denied", "allowed": "Allowed", "timeout": "Timed out",
                                       "invalid_or_unavailable": "Invalid response or unavailable"}.get(remote, "Unknown")))
    if verdict == "deny" and not decision.get("selected_grant_id"):
        next_action = {
            "ambiguous_grant_selection": "Select a single grant ID. Balances cannot be combined.",
            "no_matching_grant": "Check the agent, operation and active grants.",
        }.get(decision.get("reason_code"))
        if next_action:
            rows.append(("Next", next_action))
    facts = decision.get("evidence")
    if facts:
        calls = facts["limit_calls"] - facts["used_calls"] if facts["limit_calls"] is not None else None
        cost = facts["cost"]
        rows.append(("Calls remaining at evaluation", str(calls) if calls is not None else "No call limit"))
        if facts["expires_at"] is None:
            rows.append(("Deadline", "Until revoked"))
        elif facts["evaluated_at"] >= facts["expires_at"]:
            rows.append(("Deadline", "Access expired. Review a new grant."))
        if calls is not None and calls <= 0:
            rows.append(("Call limit", "All calls used. View usage."))
        grant_unit = facts.get("grant_unit")
        if grant_unit != facts["unit"]:
            rows.append(("Budget", f"Request unit {facts['unit']} · grant unit {grant_unit or 'unknown'}. Cannot compare amounts."))
        elif facts["budget_max"] is not None:
            left = facts["budget_max"] - facts["budget_spent"]
            rows.append(("Cost", f"{amount(cost, facts)} · {amount(left, facts)} remaining"))
            if cost > left:
                rows.append(("Total limit", f"Approval cannot cover the extra {amount(cost-left, facts)}. View usage."))
            elif verdict in ("allow", "step_up") and remote in (None, "allowed"):
                rows.append(("If executed", f"{amount(left-cost, facts)} would remain · {str(calls - 1) + ' calls' if calls is not None else 'No call limit'}"))
        elif facts["metered"]:
            rows.append(("Cost", amount(cost, facts)))
            rows.append(("Budget", f'{amount(facts["budget_spent"], facts)} used · No budget limit'))
        else:
            rows.append(("Budget", "Not metered"))
    for key, title in (("step_up_policy_ids", "Required approvals"), ("firing_policy_ids", "Firing rules"),
                       ("evaluated_policy_revisions", "Evaluated revisions")):
        if decision.get(key) and (key != "step_up_policy_ids" or verdict == "step_up"):
            rows.append((title, ", ".join(decision[key])))
    skipped = set(decision.get("applicable_policy_revisions", [])) - set(decision.get("evaluated_policy_revisions", []))
    if skipped:
        rows.append(("Skipped revisions", ", ".join(sorted(skipped))))
    rows.extend(fields(decision.get("effective_bounds") or decision.get("mandatory_bounds"), "Effective bounds"))
    if decision.get("reason_code"):
        rows.append(("Wallet reason", decision["reason_code"]))
    if verdict == "step_up":
        rows.append(("Next", "Review the proposed grant. Issuance alone cannot dispatch." if
                     decision.get("reason_code") == "grant_review" and not decision.get("step_up_policy_ids")
                     else "Review this request once. Approval cannot extend the grant."))
    elif verdict == "deny" and decision.get("selected_grant_id"):
        rows.append(("Next", "Review the grant, usage and firing restrictions. Approval cannot override a denial."))
    return rows


def present_suite(result: dict[str, Any]) -> dict[str, Any]:
    for case in result["results"]:
        for side in ("current", "candidate"):
            decision = case[side]
            case[side + "_summary"] = explain(decision)
            if "if_approved" in decision:
                case[side + "_summary"].extend(("If approved · " + k, v) for k, v in explain(decision["if_approved"]))
    return result
