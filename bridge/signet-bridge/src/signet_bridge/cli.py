"""Administrative CLI for the experimental Slack bridge."""

import argparse
import asyncio
import os
import stat
from pathlib import Path

from signet_owner import OwnerClient
from .core import Bridge


def private_text(path: Path) -> str:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("Token files must be regular, owner-only files")
    value = path.read_text().strip()
    if not value or any(c.isspace() for c in value):
        raise ValueError("Invalid token file")
    return value


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="signet-bridge")
    p.add_argument("--dir", type=Path, required=True, help="Wallet directory")
    p.add_argument(
        "--state", type=Path, required=True, help="Private bridge SQLite path"
    )
    commands = p.add_subparsers(dest="command", required=True)
    for name in ("bind", "unbind"):
        b = commands.add_parser(name)
        for flag in ("platform", "channel", "user", "agent"):
            b.add_argument("--" + flag, required=True)
        if name == "bind":
            b.add_argument("--credential")
    bindings = commands.add_parser("bindings")
    binding_actions = bindings.add_subparsers(dest="binding_action")
    binding_actions.add_parser("ls")
    remove = binding_actions.add_parser("rm")
    for flag in ("platform", "channel", "user", "agent"):
        remove.add_argument("--" + flag, required=True)
    mode = commands.add_parser("mode")
    mode.add_argument("value", choices=("readonly", "deny-only", "full", "set"))
    mode.add_argument("set_value", nargs="?", choices=("readonly", "deny-only", "full"))
    start = commands.add_parser("start")
    start.add_argument(
        "--platform", choices=("slack", "discord", "telegram"), required=True
    )
    start.add_argument("--mode", choices=("readonly", "deny-only", "full"))
    start.add_argument("--ipc-url", default="http://127.0.0.1:8093")
    start.add_argument("--ipc-token-file", type=Path, required=True)
    start.add_argument("--bot-token-file", type=Path, required=True)
    start.add_argument("--app-token-file", type=Path)

    s = commands.add_parser("start-slack")
    s.add_argument("--ipc-url", default="http://127.0.0.1:8093")
    s.add_argument("--ipc-token-file", type=Path, required=True)
    s.add_argument("--bot-token-file", type=Path, required=True)
    s.add_argument("--app-token-file", type=Path, required=True)
    t = commands.add_parser("start-telegram")
    t.add_argument("--ipc-url", default="http://127.0.0.1:8093")
    t.add_argument("--ipc-token-file", type=Path, required=True)
    t.add_argument("--bot-token-file", type=Path, required=True)
    d = commands.add_parser("start-discord")
    d.add_argument("--ipc-url", default="http://127.0.0.1:8093")
    d.add_argument("--ipc-token-file", type=Path, required=True)
    d.add_argument("--bot-token-file", type=Path, required=True)
    core = commands.add_parser("serve-core")
    core.add_argument("--ipc-token-file", type=Path, required=True)
    core.add_argument(
        "--platform", choices=("slack", "discord", "telegram"), required=True
    )
    core.add_argument("--port", type=int, default=8093)
    return p


async def run(args: argparse.Namespace) -> None:
    if args.command == "start":
        args.command = "start-" + args.platform
        if args.platform == "slack" and not args.app_token_file:
            raise ValueError("Slack requires an app token file")
    if args.command.startswith("start-"):
        from .ipc import RemoteBridge

        bridge = RemoteBridge(args.ipc_url, private_text(args.ipc_token_file))
        try:
            await bridge.refresh()
            if getattr(args, "mode", None) and args.mode != bridge.mode:
                raise ValueError(
                    "Requested mode differs from core mode; set it on the core"
                )
            if args.command == "start-slack":
                from .slack import run_slack

                await run_slack(
                    bridge,
                    private_text(args.bot_token_file),
                    private_text(args.app_token_file),
                )
            elif args.command == "start-telegram":
                from .telegram import run_telegram

                await run_telegram(bridge, private_text(args.bot_token_file))
            else:
                from .discord import run_discord

                await run_discord(bridge, private_text(args.bot_token_file))
        finally:
            await bridge.close()
        return
    async with OwnerClient(wallet_dir=args.dir) as client:
        bridge = Bridge(client, args.state)
        try:
            if args.command == "mode":
                if args.value == "set":
                    if args.set_value is None:
                        raise ValueError("Expected mode value")
                    bridge.set_mode(args.set_value)
                else:
                    if args.set_value is not None:
                        raise ValueError("Unexpected mode value")
                    bridge.set_mode(args.value)
            elif args.command == "bind":
                bridge.bind(
                    args.platform, args.channel, args.user, args.agent, args.credential
                )
            elif args.command == "unbind":
                bridge.unbind(args.platform, args.channel, args.user, args.agent)
            elif args.command == "bindings":
                if args.binding_action == "rm":
                    bridge.unbind(args.platform, args.channel, args.user, args.agent)
                else:
                    for row in bridge.bindings():
                        print("\t".join(v or "" for v in row))
            else:
                from aiohttp import web
                from .ipc import server

                token = private_text(args.ipc_token_file)
                if len(token) < 32 or not token.isascii():
                    raise ValueError(
                        "IPC token must contain at least 32 ASCII characters"
                    )
                runner = web.AppRunner(
                    server(bridge, token, args.platform), access_log=None
                )
                await runner.setup()
                try:
                    await web.TCPSite(runner, "127.0.0.1", args.port).start()
                    await asyncio.Event().wait()
                finally:
                    await runner.cleanup()
        finally:
            bridge.close()


def main() -> None:
    args = parser().parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except Exception as error:
        # Platform client exceptions may contain credential-bearing URLs or payloads.
        raise SystemExit(f"signet-bridge: {type(error).__name__}") from None
