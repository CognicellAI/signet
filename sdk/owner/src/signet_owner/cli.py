"""Terminal owner commands built on the loopback client."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

import httpx

from . import OwnerClient, OwnerError
from .models import Approval, Document, Task
from .review import PENDING, review_task


def add_connection_options(parser: argparse.ArgumentParser, *, root: bool = False) -> None:
    default = None if root else argparse.SUPPRESS
    parser.add_argument("--dir", type=Path, default=default, help="Wallet directory containing owner.token")
    parser.add_argument("--owner-url", default=default, help="Loopback Owner Control API origin")


def command_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="signet-approve")
    add_connection_options(parser, root=True)
    commands = parser.add_subparsers(dest="resource", required=True)
    add_connection_options(commands.add_parser("watch"))
    definitions = {
        "tasks": {"ls": (), "approve": ("task_id",), "deny": ("task_id",)},
        "grants": {"ls": (), "revisions": ("grant_id",), "create": ("file",), "rebind": ("file",), "revoke": ("grant_id",)},
        "packs": {"ls": (), "add": ("file",)},
        "policies": {"ls": (), "put": ("policy_id", "file"), "rm": ("policy_id",)},
        "listings": {"get": ("did",), "set": ("did", "operations")},
        "accounts": {
            "ls": (), "add": ("handle", "file"), "rm": ("handle",), "oauth": ("file",),
            "review-network": ("handle",), "trust-network": ("handle",), "revoke-network": ("handle",),
        },
    }
    for resource, actions in definitions.items():
        group = commands.add_parser(resource)
        add_connection_options(group)
        operations = group.add_subparsers(dest="action", required=True)
        for action, names in actions.items():
            sub = operations.add_parser(action)
            add_connection_options(sub)
            for name in names:
                sub.add_argument(name, nargs="*" if name == "operations" else None)
            if resource == "accounts" and action == "trust-network":
                sub.add_argument("--review-id", required=True, help="ID returned by review-network")
            if resource == "tasks" and action == "approve":
                sub.add_argument("--approval", help="Path to approval overrides in JSON")
            if resource == "tasks" and action == "ls":
                sub.add_argument("--state")
                sub.add_argument("--iss")
            if resource == "packs" and action == "add":
                sub.add_argument("--expected-publisher")
                sub.add_argument("--allow-unsigned", action="store_true")
            if resource == "policies" and action == "rm":
                sub.add_argument("--revision", help="Delete only this revision, preserving other revisions")
            if resource == "policies" and action == "put":
                sub.add_argument("--disabled", action="store_true", help="Only apply where attached")
                sub.add_argument("--revision", help="Immutable revision used by step-up guards")
    return parser


def read_document(path: str) -> Document:
    value = json.loads(Path(path).read_text())
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=True))


def prompt(value: str) -> str:
    return input(value).strip()


async def prompt_decision(
    client: OwnerClient, task: Task, handles: list[str], *, grant_available: bool,
) -> str:
    standing = bool(task.get("grant_id"))
    choices = "[a] approve as asked  [n] narrow  " if not standing else "[a] approve under standing grant  "
    if standing and not grant_available:
        choices = ""
    while True:
        choice = prompt(choices + "[d] deny  [s] skip > ").lower()
        if choice == "s":
            return "skip"
        if choice == "d":
            await client.deny(task["id"])
            return "Denied"
        if choice not in {"a", "n"} or (standing and (choice == "n" or not grant_available)):
            print("Choose one of the displayed actions.", file=sys.stderr)
            continue
        approval: Approval = {}
        try:
            if not standing:
                print("Eligible credential handles:", ", ".join(repr(handle) for handle in handles))
                handle = prompt("Credential handle > ")
                if handle not in handles:
                    raise ValueError("Choose an eligible credential handle")
                approval["credential_handle"] = handle
            if choice == "n":
                for key, label in (("limit_calls", "Call limit"), ("budget_max", "Budget maximum"), ("expires_in", "Duration in seconds")):
                    value = prompt(f"{label} (Enter keeps request) > ")
                    if value:
                        approval[key] = int(value)
                if not any(key in approval for key in ("limit_calls", "budget_max", "expires_in")):
                    raise ValueError("Enter a narrower bound")
        except ValueError as error:
            print(f"Invalid input: {str(error)!r}", file=sys.stderr)
            continue
        await client.approve(task["id"], approval)
        return "Approved"


async def watch(client: OwnerClient) -> None:
    print("Watching Signet for owner decisions. Press Ctrl-C to exit.", flush=True)
    skipped: set[str] = set()
    async for event in client.events():
        if event["kind"] == "reconcile":
            tasks, timeline = event["tasks"], event["recent_events"]
            live = None
        else:
            tasks, timeline = await asyncio.gather(client.tasks(state=PENDING), client.recent_events("task"))
            live = event
        while pending := [task for task in tasks if task["state"] == PENDING and task["id"] not in skipped]:
            agents, grants, accounts = await asyncio.gather(client.agents(), client.grants(), client.accounts())
            try:
                for task in pending:
                    task_id = task["id"]
                    agent = next((row for row in agents if row["did"] == task["iss"]), None)
                    grant = next((row for row in grants if row["id"] == task.get("grant_id")), None)
                    audit = next((row for row in reversed(timeline) if row.get("task_id") == task_id and row.get("target_ref")), None)
                    summary = live if live and live.get("task_id") == task_id else None
                    print(f"\nAUTH REQUIRED  {task_id!r}")
                    for label, value in review_task(task, agent, grant, audit, summary):
                        print(f"  {label}  {value!r}")
                    if task.get("decision"):
                        print_json(task["decision"])
                    handles = [acc["handle"] for acc in accounts if task.get("op") in acc["operations"]]
                    outcome = await prompt_decision(client, task, handles, grant_available=grant is not None)
                    if outcome == "skip":
                        skipped.add(task_id)
                    else:
                        print(outcome)
                break
            except (OwnerError, httpx.TransportError) as error:
                print(f"Decision failed: {str(error)!r}", file=sys.stderr)
                # Another owner may already have acted. Reload before offering any further decisions.
                tasks, timeline = await asyncio.gather(client.tasks(state=PENDING), client.recent_events("task"))
                live = None


def review_change(change: object) -> bool:
    """Show the exact change on stderr so stdout remains machine-readable."""
    print(json.dumps(change, indent=2, ensure_ascii=True), file=sys.stderr)
    if not sys.stdin.isatty():
        return True
    print("Confirm this change? [y/N] ", file=sys.stderr, end="", flush=True)
    return input().strip().lower() == "y"


async def run(args: argparse.Namespace) -> None:
    root = args.dir or Path.home() / ".signet" / "wallet"
    url = args.owner_url or "http://127.0.0.1:8091"
    async with OwnerClient(wallet_dir=root.expanduser(), base_url=url) as client:
        if args.resource == "watch":
            await watch(client)
            return
        match (args.resource, args.action):
            case ("tasks", "ls"):
                print_json(await client.tasks(state=args.state, iss=args.iss))
            case ("tasks", "approve"):
                print_json(await client.approve(args.task_id, read_document(args.approval) if args.approval else None))
            case ("tasks", "deny"):
                print_json(await client.deny(args.task_id))
            case ("grants", "ls"):
                print_json(await client.grants())
            case ("grants", "revisions"):
                print_json(await client.grant_revisions(args.grant_id))
            case ("grants", "create"):
                print_json(await client.create_grant(read_document(args.file)))
            case ("grants", "rebind"):
                changes = json.loads(Path(args.file).read_text())
                if not isinstance(changes, list):
                    raise ValueError("Expected an array of grant revisions and attachments")
                if review_change({"replace_bindings": changes}):
                    print_json(await client.rebind_grants(changes))
            case ("grants", "revoke"):
                await client.revoke(args.grant_id)
            case ("packs", "ls"):
                print_json(await client.packs())
            case ("packs", "add"):
                pack = {"bundle": read_document(args.file), "allow_unsigned": args.allow_unsigned}
                if args.expected_publisher:
                    pack["expected_publisher"] = args.expected_publisher
                print_json(await client.install_pack(pack))
            case ("policies", "ls"):
                print_json(await client.policies())
            case ("policies", "put" | "rm"):
                grants, rules = await asyncio.gather(client.grants(), client.policies())
                revisions = [p for p in rules if p["policy_id"] == args.policy_id]
                publish = args.action == "put"
                deleting_revision = not publish and args.revision is not None
                if deleting_revision:
                    revisions = [p for p in revisions if p["policy_revision"] == args.revision]
                policy = None
                if publish:
                    policy = {
                        "policy_id": args.policy_id, "source": Path(args.file).read_text(),
                        "enabled": not args.disabled,
                        **({"policy_revision": args.revision} if args.revision else {}),
                    }
                wide = any(p["enabled"] for p in revisions) or (publish and not args.disabled)
                affected = [g["id"] for g in grants if wide or any(
                    b["policy_id"] == args.policy_id and (not deleting_revision or b["policy_revision"] == args.revision)
                    for b in g.get("attachments", []))]
                if review_change({"existing": revisions, "affected_grants": affected,
                                  "change": policy or {"delete": args.policy_id, "revision": args.revision}}):
                    if policy is None:
                        await client.delete_policy(args.policy_id, args.revision)
                    else:
                        print_json(await client.put_policy(policy))
            case ("listings", "get"):
                print_json(await client.listings(args.did))
            case ("listings", "set"):
                print_json(await client.put_listings(args.did, args.operations))
            case ("accounts", "ls"):
                print_json(await client.accounts())
            case ("accounts", "add"):
                print_json(await client.add_account(args.handle, read_document(args.file)))
            case ("accounts", "review-network"):
                print_json(await client.review_network(args.handle))
            case ("accounts", "trust-network"):
                print_json(await client.trust_network(args.handle, args.review_id))
            case ("accounts", "revoke-network"):
                print_json(await client.revoke_network(args.handle))
            case ("accounts", "rm"):
                await client.delete_account(args.handle)
            case ("accounts", "oauth"):
                print_json({"authorization_url": await client.start_oauth(read_document(args.file))})


def main() -> None:
    args = command_parser().parse_args()
    try:
        asyncio.run(run(args))
    except (KeyboardInterrupt, EOFError):
        return
    except (OwnerError, OSError, ValueError, httpx.HTTPError) as error:
        print(f"signet-approve: {str(error)!r}", file=sys.stderr)
        raise SystemExit(1) from None
