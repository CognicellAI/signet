"""Server-rendered owner controls. Wallet-supplied values are escaped at rendering."""

import asyncio
import json
import time
from html import escape
from typing import Any
from urllib.parse import quote

from .client import OwnerClient
from .review import PENDING, review_task, explain
from .studio import workspace

PAGES = {
    "wallet": "Wallet", "approvals": "Approvals", "connect": "Connect",
    "accounts": "Accounts", "packs": "Manifest packs", "agents": "Agents",
    "grants": "Give access", "policies": "Policy Studio", "migration": "Backup and migration",
}


def e(value: Any) -> str:
    return escape(str(value), quote=True)


def page(title: str, content: str, selected: str = "", *, signed_in: bool = True) -> str:
    nav = "".join(
        f'<a href="/{key}" {"aria-current=page" if key == selected else ""}>{label}</a>'
        for key, label in PAGES.items()
    ) if signed_in else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} · Signet</title><link rel="stylesheet" href="/style.css">
<script src="/app.js" defer></script></head><body>
<header><a class="brand" href="/wallet">Signet <span>Owner Companion</span></a><nav aria-label="Owner controls">{nav}</nav></header>
<main><h1>{e(title)}</h1>{content}</main></body></html>"""


def form(action: str, csrf: str, content: str, submit: str, *, scope: str = "") -> str:
    if action in {"confirm", "oauth", "connect-bearer", "add-account", "trust-network",
                  "revoke-network", "delete-account", "install-pack", "listings", "approve", "narrow", "settings"}:
        content += ('<details><summary>Protected wallet · sign this change</summary>'
                    '<p>Review the details above. Prepare a challenge, then sign it on your trusted device '
                    'with <code>signet wallet sign-consent --key PRIVATE_FILE --challenge -</code>. '
                    'Paste only the resulting proof here. Keep your private key separate.</p>'
                    '<button type="button" data-prepare-owner>Prepare challenge</button>'
                    '<pre data-owner-challenge aria-live="polite"></pre>'
                    + textarea("owner_proof", "Signed owner proof") + '</details>')
    return (
        f'<form method="post" action="/actions/{action}">'
        f'<input type="hidden" name="csrf" value="{e(csrf)}">{scope}{content}'
        f'<button type="submit">{e(submit)}</button></form>'
    )


def hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{e(name)}" value="{e(value)}">'


def field(name: str, label: str, value: Any = "", *, kind: str = "text", required: bool = False) -> str:
    return (
        f'<label>{e(label)}<input name="{e(name)}" type="{e(kind)}" value="{e(value)}" '
        f'{"required" if required else ""}></label>'
    )


def textarea(name: str, label: str, value: str = "", *, required: bool = False) -> str:
    return f'<label>{e(label)}<textarea name="{e(name)}" spellcheck="false" {"required" if required else ""}>{e(value)}</textarea></label>'


def checkbox(name: str, label: str, checked: bool = False) -> str:
    return f'<label class="check"><input type="checkbox" name="{e(name)}" {"checked" if checked else ""}>{e(label)}</label>'


def select(name: str, label: str, choices: list[str], current: str = "") -> str:
    options = "".join(f'<option value="{e(value)}" {"selected" if value == current else ""}>{e(value)}</option>' for value in choices)
    return f'<label>{e(label)}<select name="{e(name)}">{options}</select></label>'


def details(rows: list[tuple[str, Any]]) -> str:
    return '<dl>' + "".join(f'<dt>{e(key)}</dt><dd>{e(value)}</dd>' for key, value in rows) + '</dl>'


def destructive(action: str, csrf: str, identifier: str, label: str) -> str:
    return (
        f'<details><summary>{e(label)}</summary>'
        + form(action, csrf, field("confirmation", f"Type {identifier} to confirm", required=True),
               label, scope=hidden("identifier", identifier))
        + "</details>"
    )


def provenance(decision: dict | None) -> str:
    if not decision:
        return ""
    links = "".join(f'<li><a href="/policies?policy={quote(key)}">{e(key)}</a></li>'
                    for key in decision.get("applicable_policy_revisions", decision.get("evaluated_policy_revisions", [])))
    grant = decision.get("selected_grant_id")
    retry = f'<a href="/policies?grant={quote(grant)}">Try a new simulation</a>' if grant else ""
    return (f'<details><summary>Decision evidence</summary><pre>{e(json.dumps(decision, indent=2))}</pre>'
            f'<ul>{links}</ul>{retry}</details>')


async def wallet_page(client: OwnerClient, csrf: str, did: str) -> str:
    wallet, events = await asyncio.gather(client.wallet(), client.recent_events())
    info = details([
        ("Wallet DID", wallet["wallet_did"]), ("SCID", wallet["wallet_scid"]),
        ("A2A base URL", wallet["public_base_url"]), ("Installed operations", len(wallet["operations"])),
    ])
    if wallet.get("protected") is False:
        info = '<p role="alert">Unprotected wallet. Anyone with the local session token can grant authority.</p>' + info
    elif wallet.get("protected") is True:
        info = '<p>Protected wallet · Owner Key required for changes to authority.</p>' + info
    rows = "".join(
        f'<li><time>{e(row.get("occurred_utc", ""))}</time> {e(row["event_type"])} '
        f'{e(row.get("reason_code") or row["outcome"])}'
        + (details(explain(row["authorization"])) + provenance(row["authorization"]) if row.get("authorization") else "")
        + "</li>"
        for row in reversed(events)
    )
    return f'{info}<h2>Recent wallet activity</h2><p id="live-status" data-live="audit" role="status"></p><div id="live-content"><ol>{rows or "<li>No recent events</li>"}</ol></div>'


async def approvals_page(client: OwnerClient, csrf: str, did: str) -> str:
    tasks, agents, accounts, grants, events = await asyncio.gather(
        client.tasks(), client.agents(), client.accounts(), client.grants(), client.recent_events("task"),
    )
    by_did = {agent["did"]: agent for agent in agents}
    by_grant = {grant["id"]: grant for grant in grants}
    by_task = {row.get("task_id"): row for row in events if row.get("target_ref")}
    pending = []
    history = []
    for task in tasks:
        task_id = task["id"]
        if task["state"] != PENDING:
            state = task["state"]
            dispatch = "Outcome unknown · check the provider before retrying" if task.get("error") == "outcome_unknown" else state
            history.append(f'<li>{e(task.get("op") or task["action"])} · {e(dispatch)} · <code>{e(task_id)}</code>'
                           f'{details(explain(task.get("decision")))}{provenance(task.get("decision"))}</li>')
            continue
        grant = by_grant.get(task.get("grant_id"))
        review = review_task(task, by_did.get(task["iss"]), grant, by_task.get(task_id))

        scope = hidden("identifier", task_id)
        handles = [account["handle"] for account in accounts if task.get("op") in account["operations"]]
        if task.get("grant_id"):
            approve = form("approve", csrf, "", "Approve this invocation once", scope=scope) if grant else ""
            narrow = ""
        else:
            credential = select("credential_handle", "Provider credential", ["", *handles])
            credential += hidden("reviewed_at", str(int(time.time())))
            for key in task["required_acknowledgements"]:
                label = {"no_expiry":"Until revoked", "no_call_limit":"No call limit", "no_budget_limit":"No budget limit"}[key]
                credential += f'<label><input type="checkbox" name="acknowledge" value="{e(key)}"> I accept {e(label)} if retained</label>'
            credential += '<label><input type="checkbox" name="unattended"> Allow future calls without a routine approval prompt</label>'
            credential += '<p>Only check limits you leave uncapped. Revocation cannot undo writes or recall issued artifacts.</p>'
            bounds = (
                field("limit_calls", "Call limit", kind="number")
                + field("budget_max", "Budget maximum", kind="number")
                + field("expires_in", "Expiry in seconds", kind="number")
            )
            approve = form("approve", csrf, credential, "Approve a grant" if task["action"] == "request_grant" else "Issue grant and execute this request", scope=scope)
            narrow_form = form("narrow", csrf, credential + bounds, "Approve narrower limits", scope=scope)
            narrow = f'<details><summary>Narrow request</summary>{narrow_form}</details>'
        if task.get("approval_current") is False:
            approve = "<p>Request expired or authorization changed. Ask the agent for a fresh signed request.</p>"
            narrow = ""
        deny = form("deny", csrf, "", "Deny", scope=scope)
        pending.append(
            f'<article><h2>{e(task.get("op") or task["action"])}</h2>{details(review)}'
            f'<a href="/grants?did={quote(task["iss"])}&op={quote(task.get("op") or "")}">Give future access separately</a>'
            f'{provenance(task.get("decision"))}{approve}{narrow}{deny}</article>'
        )
    return (
        '<p id="live-status" data-live role="status"></p><div id="live-content">'
        + ("".join(pending) or "<p>No requests are awaiting your decision.</p>")
        + f'<h2>Task history</h2><ol>{"".join(history) or "<li>No decisions yet</li>"}</ol></div>'
    )


async def connect_page(client: OwnerClient, csrf: str, did: str) -> str:
    return (
        "<p>Paste the signed Connect envelope supplied by the app. Review the verified app and account before confirming.</p>"
        + form("inspect", csrf, textarea("envelope", "Signed Connect envelope", required=True), "Inspect request")
    )


def network_controls(account: dict[str, Any], csrf: str) -> str:
    if "network_approved" not in account:
        return ""
    handle = account["handle"]
    approved = account["network_approved"]
    status = "Approved" if approved else "Blocked pending review"
    return (
        f"<p>Private network access · {status}</p>"
        + form("review-network", csrf, "<p>Check DNS and HTTPS without sending credentials.</p>",
               "Review connection", scope=hidden("identifier", handle))
        + (destructive("revoke-network", csrf, handle, "Revoke network access") if approved else "")
    )


def network_review(review: dict[str, Any], csrf: str) -> str:
    return (
        details([
            ("Account", review["handle"]), ("Provider", review["provider"]),
            ("HTTPS origin", review["origin"]), ("Network", review["access"]),
            ("Verified addresses", ", ".join(review["addresses"])),
            ("CA bundle SHA-256", review["ca_sha256"] or "System trust store"),
        ])
        + "<p>Approved operations can send this account’s credentials to this destination. "
          "Existing grants may become usable immediately.</p>"
        + form("trust-network", csrf, "", "Trust this connection",
               scope=hidden("identifier", review["handle"]) + hidden("review_id", review["review_id"]))
        + '<p><a href="/accounts">Cancel</a></p>'
    )


async def accounts_page(client: OwnerClient, csrf: str, did: str) -> str:
    accounts = await client.accounts()
    cards = "".join(
        f'<article><h2>{e(account["handle"])}</h2><p>{e(account["provider"])}</p>'
        f'<p>{e(", ".join(account["operations"]))}</p><p>Removal revokes this account’s linked grants.</p>'
        + f'{network_controls(account, csrf)}'
        f'{destructive("delete-account", csrf, account["handle"], "Remove account")}</article>'
        for account in accounts
    )
    oauth = "".join(field(key, label, required=True) for key, label in (
        ("handle", "Account handle"), ("provider", "Provider"), ("issuer", "Issuer HTTPS URL"),
        ("resource", "Resource HTTPS URL"), ("client_id", "OAuth client ID"),
    ))
    oauth += (
        select("client_auth_method", "Client authentication", ["none", "client_secret_post", "client_secret_basic"])
        + field("client_secret", "OAuth client secret", kind="password")
        + field("scopes", "Scopes separated by spaces")
        + checkbox("oauth20_token_redirect_uri", "Include redirect URI in token exchange")
    )
    return (
        cards + '<h2>Connect a bearer account</h2>'
        + form("connect-bearer", csrf, field("handle","Account handle",required=True) + field("provider","Provider",required=True) + field("origin","HTTPS origin",required=True) + field("token","API token",kind="password",required=True),"Seal credential")
        + '<h2>Connect OAuth account</h2>'  + form("oauth", csrf, oauth, "Start OAuth")
        + '<details><summary>Seal a provider credential</summary>'
        + form("add-account", csrf, field("handle", "Account handle", required=True)
               + textarea("credential", "Provider credential JSON", required=True)
               + select("access", "Provider network", ["public", "private", "loopback"])
               + field("addresses", "Exact private or loopback IP addresses separated by spaces")
               + textarea("ca_pem", "Optional private CA certificate (PEM)"), "Seal credential") + '</details>'
    )


async def packs_page(client: OwnerClient, csrf: str, did: str) -> str:
    packs, wallet = await asyncio.gather(client.packs(), client.wallet())
    names = {name for pack in packs for name in pack.get("operations", [])}
    cards = "".join(
        f'<article><h2>{e(pack["pack_id"])}</h2>' + details([
            ("Version", pack["version"]), ("Publisher", pack["publisher_did"] or "Unsigned"),
            ("Digest", pack["pack_sha256"]), ("Operations", ", ".join(pack.get("operations", []))),
        ]) + "</article>"
        for pack in packs
    )
    return (
        f'<p>{len(names)} operations in installed packs. The wallet can accept up to '
        f'{max(0, 128 - len(names))} more declarative manifests, depending on standalone installations. '
        f'It currently reports {len(wallet["operations"])} total operations and allows 32 operations per pack.</p>' + cards
        + form("install-pack", csrf, '<label>Load pack bundle from file<input type="file" id="pack-file" accept=".json,application/json"></label>'
               + textarea("bundle", "Pack bundle JSON", required=True)
               + field("expected_publisher", "Expected publisher DID")
               + checkbox("allow_unsigned", "Allow unsigned local pack"), "Install pack")
    )


async def agents_page(client: OwnerClient, csrf: str, did: str) -> str:
    agents, wallet = await asyncio.gather(client.agents(), client.wallet())
    cards = []
    for agent in agents:
        agent_did = agent["did"]
        identity = details([
            ("DID", agent_did), ("App origin", agent["app_origin"] or "Unavailable"),
            ("Connected", "Yes" if agent["connected"] else "No"),
        ])
        actions = ""
        if agent["connected"]:
            actions = (
                f'<p><a href="/agents?did={quote(agent_did, safe="")}">Edit discovery listings</a></p>'
                + destructive("disconnect", csrf, agent_did, "Disconnect agent")
            )
        if agent["connected"] and agent_did == did:
            current = await client.listings(did)
            # Older wallets advertise no eligibility flag and validate the selection on save.
            eligible = {op["operation"] for op in wallet["operations"] if op.get("discovery_eligible", True)}
            picks = "".join(f'<label class="check"><input type="checkbox" name="operation" value="{e(op)}"'
                            f' {"checked" if op in current else ""}>{e(op)}</label>' for op in sorted(eligible))
            unavailable = sorted(set(current) - eligible)
            if unavailable:
                actions += f'<p>Saving also removes these unavailable listings — {e(", ".join(unavailable))}.</p>'
            actions += form("listings", csrf, picks or "<p>No eligible operations.</p>",
                            "Save listings", scope=hidden("identifier", did))
        cards.append(f'<article><h2>{e(agent["account_label"] or "Agent")}</h2>{identity}{actions}</article>')
    return "".join(cards) or "<p>No agents have paired with this wallet.</p>"


async def grants_page(client: OwnerClient, csrf: str, did: str) -> str:
    grants, wallet = await asyncio.gather(client.grants(), client.wallet())
    target_enforced = {
        operation["operation"] for operation in wallet["operations"]
        if operation["meta"]["boundary"]["type"] == "target_enforced"
    }
    cards = []
    for grant in grants:
        maximum = grant.get("budget_max")
        status = "Revoked" if grant["revoked"] else "Expired" if grant["expires_at"] is not None and grant["expires_at"] <= time.time() else "Active"
        if status == "Active" and (
            (grant["limit_calls"] is not None and grant["used_calls"] >= grant["limit_calls"])
            or (maximum is not None and grant["budget_spent"] >= maximum)
        ):
            status = "Exhausted"
        budget = f'{grant["budget_spent"]} / {maximum}' if maximum is not None else ("No budget limit" if any(op["operation"]==grant["op"] and op["meta"].get("budget_field") for op in wallet["operations"]) else "Not metered")
        usage = details([
            ("Agent DID", grant["agent_did"]), ("Provider credential", grant["credential_handle"]),
            ("Calls used", f'{grant["used_calls"]} / {grant["limit_calls"] or "No call limit"}'),
            ("Budget used", budget), ("Expires", grant["expires_utc"] or "Until revoked"), ("Status", status),
        ])
        bar = "" if grant["limit_calls"] is None else f'<progress aria-label="Calls used" value="{e(grant["used_calls"])}" max="{e(max(1, grant["limit_calls"]))}"></progress>'
        if maximum is not None:
            bar += f'<progress aria-label="Budget used" value="{e(grant["budget_spent"])}" max="{e(max(1, maximum))}"></progress>'
        actions = "" if grant["revoked"] else destructive("revoke", csrf, grant["id"], "Revoke grant")
        if not grant["revoked"]:
            label = "Review renewal" if status in ("Expired", "Exhausted") else "Clone permission"
            actions += f'<p><a href="/grants?grant={quote(grant["id"])}&amp;clone=1">{label}</a></p>'
        if status == "Active":
            calls_left = grant["limit_calls"] - grant["used_calls"] if grant["limit_calls"] is not None else "Uncapped"
            budget_left = f'{maximum - grant["budget_spent"]} {grant.get("budget_unit", "")}' if maximum is not None else budget
        else:
            calls_left = budget_left = f"Unavailable ({status.lower()})"
        usage += details([
            ("Resource", json.dumps(grant.get("target", {}))),
            ("Remaining calls", calls_left),
            ("Remaining budget", budget_left),
            ("Approval", "Always ask" if grant.get("step_up") else "Apply policy rules"),
            ("Pinned rules", ", ".join(f'{b["policy_id"]}@{b["policy_revision"]}' for b in grant.get("attachments", [])) or "None"),
        ])
        notice = ""
        if grant["op"] in target_enforced:
            notice = "<p>Revocation stops future issuance. Previously issued capabilities remain usable until they expire.</p>"
        usage += '<details><summary>Grant permit and pinned policies</summary>'
        usage += f'<pre>{e(grant.get("permit_source", ""))}</pre>'
        usage += details([("Revision", grant.get("version")), ("Permit digest", grant.get("permit_digest")),
                          ("Unit", grant.get("budget_unit")), ("Attachments", json.dumps(grant.get("attachments", [])))])
        usage += "</details>"
        cards.append(f'<article><h2>{e(grant["op"])}</h2><code>{e(grant["id"])}</code>{usage}{bar}{notice}{actions}'
                     f'<a href="/policies?grant={quote(grant["id"])}">Try a request or change pins</a></article>')
    return workspace(csrf, True) + '<h2 id="issued">Issued grants</h2>' + "".join(cards)


async def policies_page(client: OwnerClient, csrf: str, did: str) -> str:
    wallet = await client.wallet()
    authorization = wallet["authorization"]
    authzen = authorization.get("authzen") or {}
    configured = (
        textarea("wallet_labels", "Wallet labels JSON", json.dumps(authorization["wallet_labels"], indent=2))
        + textarea("agent_labels", "Agent labels JSON", json.dumps(authorization["agent_labels"], indent=2))
        + select("pdp_mode", "Local Cedar or Cedar with AuthZEN veto", ["cedar", "authzen"], "authzen" if authzen else "cedar")
        + field("pdp_url", "AuthZEN endpoint", authzen.get("pdp_url", ""))
        + checkbox("pdp_discover", "Discover AuthZEN configuration", authzen.get("discover", False))
        + field("pdp_credential_handle", "AuthZEN credential handle", authzen.get("credential_handle") or "")
    )
    return workspace(csrf, False) + "<h2>Policy settings</h2>" + form("settings", csrf, configured, "Save settings")


async def migration_page(client: OwnerClient, csrf: str, did: str) -> str:
    return """<p>Stop the wallet first. Run the command for your move in a terminal with access to the wallet directory.
The wallet prompts for its passphrase. A planned handoff fences the old source.</p>
<h2>Back up a stopped wallet</h2><pre>signet --dir ./wallet export ./backup.signet
signet --dir ./wallet-new restore ./backup.signet</pre>
<h2>Hand off to another host</h2><pre>signet --dir ./wallet export ./handoff.signet --handoff
signet --dir ./wallet-new restore ./handoff.signet --resume-handoff
signet --dir ./wallet-new migrate-service --service-url https://new-box.example/a2a --rotate-key</pre>
<h2>Rename the DID domain</h2><pre>signet --dir ./wallet-new migrate-domain --new-address https://new-home.example --service-url https://new-home.example/a2a --rotate-key</pre>
<p>Publish the updated DID log before sending requests to the destination. Verify active and revoked grants there.</p>"""


RENDER = {
    "wallet": wallet_page, "approvals": approvals_page, "connect": connect_page, "accounts": accounts_page,
    "packs": packs_page, "agents": agents_page, "grants": grants_page, "policies": policies_page,
    "migration": migration_page,
}
