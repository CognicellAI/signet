"""Exercise a local MCP Inspector CLI against disposable enrolled wallet state."""

import argparse
import asyncio
import json
import os
import tempfile
from pathlib import Path
from uuid import uuid4

from quickstart import reviewed_approval, local_wallet, pair


async def run(args):
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
    core = str(target / "signet")
    async with local_wallet(core, str(target / "examples/sdk_fixture")) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        await pair(owner, http, signer, client, setup, assume_yes=True)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            config = dest / "bridge.json"
            config.write_text(
                json.dumps(
                    {
                        "wallet_did": setup["wallet_did"],
                        "wallet_endpoint": setup["endpoint"],
                        "agent_did": signer.agent_did,
                        "identity": {
                            "mode": "cli",
                            "path": setup["agent_dir"],
                            "passphrase_file": setup["passphrase_file"],
                        },
                        "verify": "loopback",
                        "signet": core,
                        "cache_dir": str(dest / "cache"),
                    }
                )
            )
            servers = dest / "mcp.json"
            servers.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "wallet": {
                                "command": str(args.bridge.resolve()),
                                "args": ["--config", str(config)],
                            }
                        }
                    }
                )
            )

            async def inspect(*options):
                proc = await asyncio.create_subprocess_exec(
                    args.inspector,
                    "--cli",
                    "--config",
                    str(servers),
                    "--server",
                    "wallet",
                    *options,
                    cwd=tmp,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    out, err = await asyncio.wait_for(proc.communicate(), 45)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                if proc.returncode:
                    raise RuntimeError(err.decode()[-500:])
                return json.loads(out)

            if args.opencode:
                config_path = dest / "opencode.json"
                config_path.write_text(
                    json.dumps(
                        {
                            "mcp": {
                                "wallet": {
                                    "type": "local",
                                    "enabled": True,
                                    "command": [
                                        str(args.bridge.resolve()),
                                        "--config",
                                        str(config),
                                    ],
                                }
                            }
                        }
                    )
                )
                environment = {
                    "PATH": os.environ["PATH"],
                    "NO_COLOR": "1",
                    "OPENCODE_CONFIG": str(config_path),
                    "OPENCODE_DISABLE_AUTOUPDATE": "1",
                    "OPENCODE_DISABLE_MODELS_FETCH": "1",
                    **{
                        f"XDG_{kind}_HOME": str(dest / kind.lower())
                        for kind in ("CONFIG", "DATA", "CACHE", "STATE")
                    },
                }
                proc = await asyncio.create_subprocess_exec(
                    args.opencode,
                    "mcp",
                    "list",
                    "--pure",
                    env=environment,
                    cwd=tmp,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
                try:
                    output, _ = await asyncio.wait_for(proc.communicate(), 60)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                assert (
                    proc.returncode == 0
                    and b"wallet" in output
                    and b"connected" in output.lower()
                ), output.decode()[-500:]
                print("OpenCode connected to the configured stdio wallet bridge.")
            op = "wallet." + setup["op_for_owner"]
            listed = await inspect("--method", "tools/list")
            assert op in [v["name"] for v in listed["tools"]]
            rid = str(uuid4())
            call = (
                "--method",
                "tools/call",
                "--tool-name",
                op,
                "--tool-arg",
                f"request_id={rid}",
                "--tool-arg",
                'args={"id":7}',
                "--tool-arg",
                'jit_grant={"reason":"Inspector fixture","requested_budget_max": None, "requested_limit":1,"requested_ttl_secs":300}',
            )
            pending = (await inspect(*call))["structuredContent"]
            assert pending["state"] == "TASK_STATE_AUTH_REQUIRED"
            (
                await owner.post(
                    f"tasks/{pending['task_id']}/approve",
                    json=await reviewed_approval(owner, pending['task_id'], {
                        "credential_handle": "demo",
                        "limit_calls": 1,
                        "step_up": False,
                    }),
                )
            ).raise_for_status()
            completed = await inspect(
                "--method",
                "tools/call",
                "--tool-name",
                "signet.get_task",
                "--tool-arg",
                "id=" + pending["task_id"],
            )
            assert completed["structuredContent"]["artifact"] == {
                "status": "available",
                "reads": 1,
            }
            same = (await inspect(*call))["structuredContent"]
            assert (
                same["task_id"] == pending["task_id"] and same["artifact"]["reads"] == 1
            )
            print(
                "MCP Inspector discovered the operation, paused for approval, completed and recovered the same provider result."
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--inspector", required=True)
    parser.add_argument("--bridge", required=True, type=Path)
    parser.add_argument(
        "--opencode",
        help="Also check an installed OpenCode CLI using an isolated disposable config",
    )
    asyncio.run(run(parser.parse_args()))
