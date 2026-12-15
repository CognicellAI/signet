"""Two caller implementations, one real wallet and a counted HTTP provider."""

import asyncio
import json
import os
import shutil
from pathlib import Path
from uuid import uuid4

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from quickstart import reviewed_approval, local_wallet, pair
from signet_client.signer import b64


def bridge_test_env():
    # The MCP SDK drops unrelated host variables before spawning a server.
    binary = os.environ.get("SIGNET_BRIDGE_UNDER_TEST")
    return {"SIGNET_BRIDGE_UNDER_TEST": binary} if binary else None


@pytest.mark.asyncio
async def test_mcp_and_typescript_share_grant_and_recover_same_task():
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
        bridge = os.getenv("SIGNET_MCP_BRIDGE") or shutil.which("signet-mcp-bridge")
        assert bridge, "Set SIGNET_MCP_BRIDGE to the standalone Rust executable"
        server = StdioServerParameters(
            command=bridge,
            env=bridge_test_env(),
            args=[
                "--wallet",
                setup["wallet_did"],
                "--endpoint",
                setup["endpoint"],
                "--agent-did",
                signer.agent_did,
                "--agent-dir",
                setup["agent_dir"],
                "--passphrase-file",
                setup["passphrase_file"],
                "--signet",
                core,
                "--allow-loopback",
            ],
        )

        async def invoke_node(request_id, resource_id=7, **options):
            sdk_dist = Path(__file__).with_name("..").resolve() / "sdk" / "typescript" / "dist" / "index.js"
            if not sdk_dist.exists():
                pytest.skip("TypeScript SDK not built (Proposal #3 merges separately)")
            process = await asyncio.create_subprocess_exec(
                "node",
                str(Path(__file__).with_name("invoke.mjs")),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
            )
            payload = {
                "core": core,
                "endpoint": setup["endpoint"],
                "walletDid": setup["wallet_did"],
                "agentDid": signer.agent_did,
                "requestId": request_id,
                "resourceId": resource_id,
                "options": options,
                "key": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": b64(signer.key.public_key().public_bytes_raw()),
                    "d": b64(signer.key.private_bytes_raw()),
                },
            }
            stdout, _ = await process.communicate(json.dumps(payload).encode())
            assert process.returncode == 0
            return json.loads(stdout)

        async with stdio_client(server) as streams, ClientSession(*streams) as session:
            await session.initialize()
            op = "wallet." + setup["op_for_owner"]
            assert op in [tool.name for tool in (await session.list_tools()).tools]
            rid = str(uuid4())
            jit = {
                "reason": "Read status twice",
                "requested_budget_max": None, "requested_limit": 3,
                "requested_ttl_secs": 300,
            }
            args = {"args": {"id": 7}, "request_id": rid, "jit_grant": jit}
            pending = (await session.call_tool(op, args)).structuredContent
            assert pending["state"] == "TASK_STATE_AUTH_REQUIRED"
            task = pending["task_id"]
            (
                await owner.post(
                    f"tasks/{task}/approve",
                    json=await reviewed_approval(owner, task, {
                        "credential_handle": "demo",
                        "limit_calls": 3,
                        "step_up": False,
                    }),
                )
            ).raise_for_status()
            completed = (
                await session.call_tool("signet.get_task", {"id": task})
            ).structuredContent
            assert completed["artifact"] == {"reads": 1, "status": "available"}

            recovered = await invoke_node(rid, jitGrant=jit)
            assert recovered["id"] == task
            assert recovered["artifacts"][0]["parts"][0]["data"]["reads"] == 1
            second = await invoke_node(str(uuid4()))
            assert second["artifacts"][0]["parts"][0]["data"]["reads"] == 2
            grant_id = completed["grant_id"]
            assert grant_id
            outside = await invoke_node(str(uuid4()), resource_id=9, grantId=grant_id)
            assert outside["httpStatus"] == 403
            conflict = await session.call_tool(op, {**args, "args": {"id": 8}})
            assert conflict.isError and "HTTP 409" in conflict.content[0].text
            (await owner.post(f"grants/{grant_id}/revoke")).raise_for_status()
            assert (await invoke_node(str(uuid4()), grantId=grant_id))[
                "httpStatus"
            ] == 403
            denied = await session.call_tool(
                op,
                {"request_id": str(uuid4()), "args": {"id": 7}, "grant_id": grant_id},
            )
            assert denied.isError and "HTTP 403" in denied.content[0].text


@pytest.mark.asyncio
async def test_mcp_task_approval_resume_against_wallet():
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
    core = str(target / "signet")
    bridge = os.getenv("SIGNET_MCP_BRIDGE") or shutil.which("signet-mcp-bridge")
    assert bridge
    async with local_wallet(core, str(target / "examples/sdk_fixture")) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        await pair(owner, http, signer, client, setup, assume_yes=True)
        process = await asyncio.create_subprocess_exec(
            bridge,
            "--wallet",
            setup["wallet_did"],
            "--endpoint",
            setup["endpoint"],
            "--agent-did",
            signer.agent_did,
            "--agent-dir",
            setup["agent_dir"],
            "--passphrase-file",
            setup["passphrase_file"],
            "--signet",
            core,
            "--allow-loopback",
            env={k: v for k, v in os.environ.items() if k in (
                "PATH", "HOME", "TMPDIR", "SIGNET_BRIDGE_UNDER_TEST"
            )},
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
        )

        private_markers = [setup["owner_token"].encode(), b"fixture-provider-secret",
                           b"disposable-sdk-test-signing-material"]
        async def assert_no_listener():
            probe = await asyncio.create_subprocess_exec(
                "lsof", "-nP", "-a", "-p", str(process.pid), "-iTCP", "-sTCP:LISTEN",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            listeners, error = await probe.communicate()
            assert process.returncode is None
            assert probe.returncode == 1 and not listeners and not error.strip(), (
                "The stdio bridge has a TCP listener or socket inspection failed"
            )

        async def request(rid, method, params):
            process.stdin.write(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "method": method,
                            "params": params,
                        }
                    )
                    + "\n"
                ).encode()
            )
            await process.stdin.drain()
            while True:
                line = await asyncio.wait_for(process.stdout.readline(), 30)
                assert line, "Bridge exited"
                assert all(marker not in line for marker in private_markers)
                frame = json.loads(line)
                if frame.get("id") == rid:
                    assert "error" not in frame, frame
                    return frame["result"]

        try:
            init = await request(
                1,
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "fixture", "version": "1"},
                },
            )
            assert "tasks" in init["capabilities"]
            listing = await request(2, "tools/list", {})
            op = "wallet." + setup["op_for_owner"]
            assert op in [entry["name"] for entry in listing["tools"]]
            await assert_no_listener()
            created = await request(
                3,
                "tools/call",
                {
                    "name": op,
                    "task": {},
                    "arguments": {
                        "request_id": str(uuid4()),
                        "args": {"id": 7},
                        "jit_grant": {
                            "reason": "Fixture task approval",
                            "requested_budget_max": None, "requested_limit": 1,
                            "requested_ttl_secs": 300,
                        },
                    },
                },
            )
            task_id = created["task"]["taskId"]

            async def wallet_id():
                while True:
                    task = await request(4, "tasks/get", {"taskId": task_id})
                    if task["status"] == "input_required":
                        # The bridge keeps the wallet task ID inside its process; find
                        # the pending owner task through the owner's task list.
                        tasks = (await owner.get("tasks")).raise_for_status().json()
                        return tasks
                    await asyncio.sleep(0.2)

            tasks = await asyncio.wait_for(wallet_id(), 30)
            # Resolve the paused wallet task from the owner API.
            candidates = tasks if isinstance(tasks, list) else tasks.get("tasks", [])
            pending = next(
                t
                for t in candidates
                if t.get("state") == "TASK_STATE_AUTH_REQUIRED"
                or t.get("status", {}).get("state") == "TASK_STATE_AUTH_REQUIRED"
            )
            wid = pending.get("id") or pending.get("task_id")
            (
                await owner.post(
                    f"tasks/{wid}/approve",
                    json=await reviewed_approval(owner, wid, {
                        "credential_handle": "demo",
                        "limit_calls": 1,
                        "step_up": False,
                    }),
                )
            ).raise_for_status()
            result = await request(5, "tasks/result", {"taskId": task_id})
            assert result["structuredContent"]["state"] == "TASK_STATE_COMPLETED"
            assert result["structuredContent"]["artifact"] == {
                "status": "available",
                "reads": 1,
            }
            exhausted = await request(6, "tools/call", {
                "name": op, "arguments": {"args": {"id": 7}, "request_id": str(uuid4()),
                    "grant_id": result["structuredContent"]["grant_id"]},
            })
            assert exhausted["isError"] and "HTTP 403" in exhausted["content"][0]["text"]
            await assert_no_listener()
        finally:
            if process.returncode is None:
                process.terminate()
            _, logs = await process.communicate()
            assert all(marker not in logs for marker in private_markers)


@pytest.mark.asyncio
async def test_claude_registration_config_drives_real_mcp_call():
    import tempfile

    sdk_dist = Path(__file__).with_name("..").resolve() / "sdk" / "typescript" / "dist" / "claude.js"
    if not sdk_dist.exists():
        pytest.skip("TypeScript SDK not built (Proposal #3 merges separately)")

    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
    core = str(target / "signet")
    bridge = os.getenv("SIGNET_MCP_BRIDGE") or shutil.which("signet-mcp-bridge")
    assert bridge
    async with local_wallet(core, str(target / "examples/sdk_fixture")) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        await pair(owner, http, signer, client, setup, assume_yes=True)
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "bridge.json"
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
                        "signet": core,
                        "verify": "loopback",
                    }
                )
            )
            process = await asyncio.create_subprocess_exec(
                "node",
                str(Path(__file__).with_name("claude-config.mjs")),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate(
                json.dumps({"bridge": bridge, "path": str(config)}).encode()
            )
            assert process.returncode == 0
            registration = json.loads(stdout)
            server = StdioServerParameters(
                command=registration["command"], args=registration["args"], env=bridge_test_env()
            )
            async with (
                stdio_client(server) as streams,
                ClientSession(*streams) as session,
            ):
                await session.initialize()
                name = "wallet." + setup["op_for_owner"]
                assert name in [
                    item.name for item in (await session.list_tools()).tools
                ]
                request_id = str(uuid4())
                args = {
                    "request_id": request_id,
                    "args": {"id": 7},
                    "jit_grant": {
                        "reason": "Claude registration probe",
                        "requested_budget_max": None, "requested_limit": 1,
                        "requested_ttl_secs": 300,
                    },
                }
                pending = (await session.call_tool(name, args)).structuredContent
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
                result = (
                    await session.call_tool(
                        "signet.get_task", {"id": pending["task_id"]}
                    )
                ).structuredContent
                assert result["artifact"] == {"reads": 1, "status": "available"}
                replay = (await session.call_tool(name, args)).structuredContent
                assert (
                    replay["task_id"] == pending["task_id"]
                    and replay["artifact"]["reads"] == 1
                )
