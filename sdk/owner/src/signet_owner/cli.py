"""Terminal owner commands built on the loopback client."""

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

import httpx

from . import OwnerClient, OwnerError
from .authoring import read_json
from .models import Approval, Document, Task
from .review import PENDING, review_task, present_suite, explain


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
        "authorization": {"describe": (), "activity": (), "validate": ("file",), "prepare": ("file",),
                          "simulate": ("file",), "confirm": ("file",), "export": ("policy_id", "revision", "file")},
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
                sub.add_argument("--acknowledge", action="append", default=[], metavar="DIMENSION")
                sub.add_argument("--approval", help="Path to approval overrides in JSON")
            if resource == "tasks" and action == "ls":
                sub.add_argument("--state")
                sub.add_argument("--iss")
            if resource == "packs" and action == "add":
                sub.add_argument("--expected-publisher")
                sub.add_argument("--allow-unsigned", action="store_true")
            if action in ("create", "rebind", "put", "confirm") or (resource == "policies" and action == "rm"):
                sub.add_argument("--review-digest", required=action == "confirm")
                sub.add_argument("--confirm-delete")
                sub.add_argument("--acknowledge", action="append", default=[], metavar="POSITION:DIMENSION")
            if resource == "policies" and action == "put":
                sub.add_argument("--wallet-wide", action="store_true", help="Apply to all current and future grants")
                sub.add_argument("--revision", help="Immutable revision used by step-up guards")
    return parser


def read_document(path: str) -> Document:
    value = read_json(Path(path).read_text())
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=True))


def prompt(value: str) -> str:
    return input(value).strip()


async def prompt_decision(
    client: OwnerClient, task: Task, handles: list[str], *, grant_available: bool, reviewed_at: int,
) -> str:
    standing = bool(task.get("grant_id"))
    choices = "[a] approve as asked  [n] narrow  " if not standing else "[a] approve under standing grant  "
    if task["action"] == "request_grant" and not standing:
        choices = "[a] approve future access  [n] narrow  "
    if task.get("approval_current") is False:
        print("Authorization changed or expired. Ask for a fresh signed request.")
        choices = ""
    if standing and not grant_available:
        choices = ""
    while True:
        choice = prompt(choices + "[d] deny  [s] skip > ").lower()
        if choice == "s":
            return "skip"
        if choice == "d":
            await client.deny(task["id"])
            return "Denied"
        if not choices or choice not in {"a", "n"} or (standing and (choice == "n" or not grant_available)):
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
        if not standing and approval.get("limit_calls", task["jit_grant"]["requested_limit"]) != 1:
            if prompt("Allow future calls without routine approval? [y/N] ").lower() == "y":
                approval["step_up"] = False
        acknowledgements = []
        for key in task["required_acknowledgements"]:
            field = {"no_call_limit":"limit_calls","no_expiry":"expires_in","no_budget_limit":"budget_max"}[key]
            if field not in approval:
                if prompt(f"Accept {key} despite repeated-use risk? [y/N] ").lower() != "y":
                    return "Skipped"
                acknowledgements.append(key)
        if standing:
            await client.approve(task["id"], approval)
        else:
            await client.approve(task["id"], approval, acknowledgements=acknowledgements,
                                 reviewed_at=reviewed_at)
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
                    reviewed_at = int(time.time())
                    print(f"\nAUTH REQUIRED  {task_id!r}")
                    for label, value in review_task(task, agent, grant, audit, summary):
                        print(f"  {label}  {value!r}")
                    if not task.get("grant_id") and (ttl := task["jit_grant"]["requested_ttl_secs"]) is not None:
                        print(f"  Requested expiry (Unix seconds)  {reviewed_at + ttl}")
                    if task.get("decision"):
                        print_json(task["decision"])
                    handles = [acc["handle"] for acc in accounts if task.get("op") in acc["operations"]]
                    outcome = await prompt_decision(client, task, handles, grant_available=grant is not None, reviewed_at=reviewed_at)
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
        return False
    print("Confirm this change? [y/N] ", file=sys.stderr, end="", flush=True)
    return input().strip().lower() == "y"


async def submit(client: OwnerClient, args: argparse.Namespace, change: Document) -> None:
    digest = args.review_digest
    typed = args.confirm_delete
    acks: dict[str, list[str]] = {}
    for item in args.acknowledge:
        position, dimension = item.split(":", 1)
        acks.setdefault(position, []).append(dimension)
    if not digest:
        review = await client.prepare(change)
        if not review_change(review):
            raise ValueError("No change confirmed. Unattended use requires --review-digest.")
        digest = review["review_digest"]
        for position, dimensions in review["required_acknowledgements"].items():
            for dimension in dimensions:
                if prompt(f"Accept {dimension} for grant {position}? [y/N] ").lower() != "y":
                    raise ValueError("Unlimited access declined")
                acks.setdefault(position, []).append(dimension)
        if change.get("delete"):
            typed = input("Type the entire policy ID to delete all revisions: ")
    print_json(await client.confirm(change, digest, confirm_delete=typed, acknowledgements=acks))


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
                print_json(await client.approve(args.task_id, read_document(args.approval) if args.approval else None,
                                                acknowledgements=args.acknowledge))
            case ("tasks", "deny"):
                print_json(await client.deny(args.task_id))
            case ("grants", "ls"):
                print_json(await client.grants())
            case ("grants", "revisions"):
                print_json(await client.grant_revisions(args.grant_id))
            case ("authorization", "activity"):
                print_json([dict(row, explanation=explain(row.get("authorization"))) for row in await client.recent_events()])
            case ("authorization", "describe"):
                print_json(await client.describe())
            case ("authorization", "validate"):
                print_json(await client.validate(read_document(args.file)))
            case ("authorization", "prepare"):
                print_json(await client.prepare(read_document(args.file)))
            case ("authorization", "confirm"):
                await submit(client, args, read_document(args.file))
            case ("authorization", "simulate"):
                suite = read_document(args.file)
                print_json(present_suite(await client.simulate(suite.get("change", {}), suite["scenarios"])))
            case ("authorization", "export"):
                policy = await client.export_policy(args.policy_id, args.revision)
                Path(args.file).write_bytes(policy["source"].encode())
                print_json(policy)
            case ("grants", "create"):
                await submit(client, args, {"grant": read_document(args.file)})
            case ("grants", "rebind"):
                await submit(client, args, {"rebind": read_json(Path(args.file).read_bytes())})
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
            case ("policies", "put"):
                await submit(client, args, {"policy": {
                    "policy_id": args.policy_id, "source": Path(args.file).read_bytes().decode(),
                    "policy_revision": args.revision, "enabled": args.wallet_wide,
                }})
            case ("policies", "rm"):
                await submit(client, args, {"delete": args.policy_id})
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
        if isinstance(error, OwnerError) and error.details:
            print(json.dumps(error.details, indent=2), file=sys.stderr)
        print(f"signet-approve: {str(error)!r}", file=sys.stderr)
        raise SystemExit(1) from None
