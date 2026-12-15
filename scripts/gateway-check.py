#!/usr/bin/env python3
"""Run a disposable Signet wallet conformance check with Google ADK."""

import asyncio
import os
import secrets
import ssl
import sys
from contextlib import aclosing
from pathlib import Path
from uuid import uuid4

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python/examples"))

from adk_probe import DiscoveringModel
from gateway_transport import GatewayTransport
from google.adk.agents import LlmAgent
from google.adk.models import LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types
from quickstart import reviewed_approval, local_wallet, pair, parser
from signet_adk import SignetToolset, WalletBinding, result_for_tool
from signet_client import SignetClient
from signet_client.client import RpcError

CHECKS = (
    "Signed extended discovery",
    "Final request bytes",
    "Gateway proof issuance",
    "Approval and task continuation",
    "Revocation",
    "Trace propagation",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


async def exercise(client, history, owner, checks):
    binding = WalletBinding(client, history)
    operation = None
    discovery_error = None

    class ObservedToolset(SignetToolset):
        async def get_tools(self, readonly_context=None):
            nonlocal operation, discovery_error
            try:
                tools = await super().get_tools(readonly_context)
            except (RpcError, ValueError, httpx.HTTPError) as error:
                discovery_error = error
                return []
            if readonly_context is not None:
                (tool,) = tools
                operation = tool.entry
                checks[CHECKS[0]] = "PASS"
                # Verification pins the discovery response to the digest of
                # the bytes authenticated by Signet.
                checks[CHECKS[1]] = "PASS"
                if isinstance(client.transport, GatewayTransport):
                    checks[CHECKS[2]] = "PASS"
            return tools

    class ProbeModel(DiscoveringModel):
        async def generate_content_async(self, llm_request, stream=False):
            if discovery_error is not None:
                yield LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[types.Part(text="Wallet discovery failed")],
                    )
                )
                return
            async for response in super().generate_content_async(llm_request, stream):
                yield response

    runner = InMemoryRunner(
        app_name="gateway_matrix",
        agent=LlmAgent(
            name="gateway_matrix_agent",
            model=ProbeModel(model="offline"),
            tools=[ObservedToolset(lambda _user, _session: binding, jit_limit=2)],
        ),
    )
    await runner.session_service.create_session(
        app_name="gateway_matrix", user_id="test", session_id="matrix"
    )

    async def send(part):
        return [
            event
            async for event in runner.run_async(
                user_id="test",
                session_id="matrix",
                new_message=types.Content(role="user", parts=[part]),
            )
        ]

    events = await send(types.Part(text="7"))
    if discovery_error is not None:
        raise discovery_error
    pending = next(
        response for event in events for response in event.get_function_responses()
    )
    task_id = pending.response.get("task_id")
    require(
        pending.response.get("state") == "TASK_STATE_AUTH_REQUIRED" and task_id,
        "ADK did not receive the approval-required task",
    )
    snapshot = await client.get_task(task_id)
    require(
        snapshot.task_id == task_id and snapshot.state == "TASK_STATE_AUTH_REQUIRED",
        "GetTask did not preserve the approval-required task ID",
    )

    async def approve():
        response = await owner.post(
            f"tasks/{task_id}/approve",
            json=await reviewed_approval(owner, task_id, {"credential_handle": "demo", "limit_calls": 2, "step_up": False}),
        )
        response.raise_for_status()

    approved = False
    continuation = "SSE"
    try:
        async with asyncio.timeout(8), aclosing(client.subscribe(task_id)) as stream:
            first = await anext(stream)
            require(first.get("task", {}).get("id") == task_id, "Invalid SSE snapshot")
            await approve()
            approved = True
            async for event in stream:
                status = event.get("statusUpdate", {}).get("status", {})
                if status.get("state") == "TASK_STATE_COMPLETED":
                    break
            else:
                raise ValueError("SSE ended before completion")
    except (
        TimeoutError,
        StopAsyncIteration,
        RpcError,
        httpx.TransportError,
        ValueError,
    ) as error:
        if not isinstance(client.transport, GatewayTransport):
            raise
        continuation = f"GetTask polling (SSE: {type(error).__name__})"
        if not approved:
            await approve()

    async with asyncio.timeout(8):
        while True:
            complete = await client.get_task(task_id)
            if complete.state == "TASK_STATE_COMPLETED":
                break
            await asyncio.sleep(0.2)

    require(
        complete.task_id == task_id
        and complete.grant_id
        and complete.artifact == {"status": "available", "reads": 1},
        "Unexpected approved result",
    )
    resumed = await send(
        types.Part(
            function_response=types.FunctionResponse(
                id=pending.id,
                name=pending.name,
                response=result_for_tool(complete),
            )
        )
    )
    require(
        any(
            event.content
            and any(
                part.text and '"reads": 1' in part.text
                for part in event.content.parts or []
            )
            for event in resumed
        ),
        "ADK did not resume the original function call",
    )
    checks[CHECKS[3]] = f"PASS ({continuation})"

    require(operation is not None, "ADK did not discover the fixture operation")
    (argument,) = operation["input_schema"]["required"]
    target = {argument: 7}
    active = await client.invoke(
        operation["op"], target, request_id=str(uuid4()), grant_id=complete.grant_id
    )
    require(
        active.artifact == {"status": "available", "reads": 2},
        "The explicit grant failed before revocation",
    )
    (await owner.post(f"grants/{complete.grant_id}/revoke")).raise_for_status()
    try:
        await client.invoke(
            operation["op"], target, request_id=str(uuid4()), grant_id=complete.grant_id
        )
    except RpcError as error:
        require(error.status == 403, f"Expected revocation denial, received {error}")
        checks[CHECKS[4]] = "PASS"
    else:
        raise ValueError("Explicitly revoked grant was accepted")


async def run(args):
    checks = dict.fromkeys(CHECKS, "UNTESTED")
    checks[CHECKS[2]] = "N/A (direct client signs)" if not args.gateway else "UNTESTED"
    checks[CHECKS[5]] = "N/A (no gateway)" if not args.gateway else "UNTESTED"
    status = 0
    transport = None
    try:
        async with local_wallet(args.core, args.fixture) as (
            setup,
            owner,
            http,
            signer,
            client,
        ):
            history = await pair(owner, http, signer, client, setup, assume_yes=True)
            if not args.gateway:
                await exercise(client, history, owner, checks)
            else:
                traceparent = f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"
                print(
                    f"Wallet DID: {client.wallet_did}\nWallet endpoint: {client.endpoint}\n"
                    f"Traceparent: {traceparent}",
                    flush=True,
                )
                if args.configure:
                    await asyncio.to_thread(
                        input,
                        "Configure the disposable gateway route, then press Enter. ",
                    )
                headers = {}
                token = os.environ.get("SIGNET_GATEWAY_TOKEN")
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                tls = ssl.create_default_context(cafile=args.gateway_ca)
                async with httpx.AsyncClient(
                    headers=headers,
                    verify=tls,
                    trust_env=False,
                    timeout=30,
                ) as gateway_http:
                    transport = GatewayTransport(
                        gateway_http,
                        args.gateway,
                        client.endpoint,
                        client.wallet_did,
                        preserves_bytes=args.preserves_bytes,
                        traceparent=traceparent,
                    )
                    routed = SignetClient(
                        endpoint=client.endpoint,
                        wallet_did=client.wallet_did,
                        agent_did=client.agent_did,
                        verifier=client.verifier,
                        transport=transport,
                    )
                    await routed.verify_local_peer(http)
                    await exercise(routed, history, owner, checks)
                    if args.trace_check:
                        # A collector query helper receives only the non-secret
                        # trace ID and exits zero after observing the wallet hop.
                        query = await asyncio.create_subprocess_exec(
                            args.trace_check,
                            traceparent.split("-")[1],
                        )
                        if await query.wait():
                            raise ValueError("Wallet hop not found in the trace")
                        checks[CHECKS[5]] = "PASS"
                    else:
                        checks[CHECKS[5]] = "UNTESTED (needs upstream trace evidence)"
                        status = 1
    except (ValueError, RpcError, RuntimeError, OSError, httpx.HTTPError) as error:
        detail = (
            str(error)
            if isinstance(error, (RpcError, ValueError))
            else type(error).__name__
        )
        if isinstance(error, (UnicodeError, httpx.InvalidURL)):
            detail = type(error).__name__
        print(f"Stopped at first failed dependency: {detail}", file=sys.stderr)
        if transport is not None and transport.last_status is not None:
            print(f"Last gateway HTTP status: {transport.last_status}", file=sys.stderr)
        first = next(
            (check for check, result in checks.items() if result == "UNTESTED"), None
        )
        if first:
            checks[first] = "FAIL"
        status = 1
    print("| Check | Outcome |\n| --- | --- |")
    for check, result in checks.items():
        print(f"| {check} | {result} |")
    return status


if __name__ == "__main__":
    cli = parser()
    cli.description = __doc__
    cli.add_argument("--gateway", help="A2A gateway access point or transit URL")
    cli.add_argument("--gateway-ca", help="PEM CA for the disposable gateway")
    cli.add_argument(
        "--configure",
        action="store_true",
        help="Pause to bind the new wallet to the gateway",
    )
    cli.add_argument(
        "--preserves-bytes",
        action="store_true",
        help="Assert exact request-byte forwarding",
    )
    cli.add_argument(
        "--trace-check",
        help="Executable that checks the given trace ID at the wallet hop",
    )
    sys.exit(asyncio.run(run(cli.parse_args())))
