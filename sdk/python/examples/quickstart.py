"""Pair, discover a read, approve two uses, and retrieve two real results."""

import argparse
import hashlib
import time
import asyncio
import json
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signet_client import (
    ConnectAttempt,
    DirectA2aTransport,
    LocalKeySigner,
    RustCliVerifier,
    SignetClient,
)
from signet_client._core import invoke_core
from signet_client.signer import b64, json_bytes


@asynccontextmanager
async def local_wallet(core, fixture):
    with tempfile.TemporaryDirectory(prefix="signet-sdk-") as tmp:
        root = Path(tmp)
        passfile = root / "pass"
        passfile.write_text("disposable SDK agent passphrase")
        passfile.chmod(0o600)
        key = Ed25519PrivateKey.generate()
        jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": b64(key.public_key().public_bytes_raw()),
            "d": b64(
                key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ),
        }
        agent = root / "agent"
        did = (
            (
                await invoke_core(
                    core,
                    agent,
                    "wallet", "create",
                    "--passphrase-file",
                    str(passfile),
                    "--address",
                    "https://sdk-agent.example",
                    "--agent-jwk-stdin",
                    data=json_bytes(jwk),
                )
            )
            .decode()
            .strip()
        )
        signer = LocalKeySigner(did, key)
        process = await asyncio.create_subprocess_exec(
            fixture,
            did,
            str(agent / "did.jsonl"),
            str(root),
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            line = await asyncio.wait_for(process.stdout.readline(), 30)
            if not line:
                raise RuntimeError("The local wallet fixture exited before startup")
            setup = json.loads(line)
            # Cross-language fixture callers use the same enrolled agent custody.
            setup.update(agent_dir=str(agent), passphrase_file=str(passfile))
            # Owner commands and agent calls deliberately use independent HTTP clients.
            async with (
                httpx.AsyncClient(trust_env=False) as http,
                httpx.AsyncClient(
                    base_url=setup["owner"],
                    trust_env=False,
                    headers={
                        "Authorization": f"Bearer {setup['owner_token']}",
                    },
                ) as owner,
            ):
                client = SignetClient(
                    endpoint=setup["endpoint"],
                    wallet_did=setup["wallet_did"],
                    agent_did=did,
                    verifier=RustCliVerifier(core),
                    transport=DirectA2aTransport(http, signer),
                )
                yield setup, owner, http, signer, client
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()


async def reviewed_approval(owner, task_id, choices):
    """Consent for these finite, unmetered examples only."""
    tasks = (await owner.get("tasks?state=TASK_STATE_AUTH_REQUIRED")).raise_for_status().json()["tasks"]
    task = next(t for t in tasks if t["id"] == task_id)
    if task["required_acknowledgements"] or task.get("grant_id"):
        raise ValueError("Expected a finite, new grant")
    now = int(time.time())
    material = [task_id, task["canonical_request_digest"], task["decision"]["decision_id"], now, [], choices]
    raw = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {**choices, "consent": {"reviewed_at": now, "acknowledgements": [],
                                   "review_digest": hashlib.sha256(raw.encode()).hexdigest()}}


async def pair(owner, http, signer, client, setup, *, assume_yes):
    history = await client.verify_local_peer(http)
    response = await http.get(
        setup["endpoint"].removesuffix("/a2a") + "/.well-known/agent-card.json"
    )
    card = response.raise_for_status().json()
    connect = ConnectAttempt(
        client.wallet_did,
        "https://sdk-app.example",
        "demo",
        "https://sdk-app.example/return",
        signer.agent_did,
    )
    request = await connect.signed_request(signer)
    (await owner.post("connect/inspect", json=request)).raise_for_status()
    if not assume_yes:
        await asyncio.to_thread(
            input,
            "Pair this local test agent with the wallet? Press Enter to confirm. ",
        )
    approved = (
        (await owner.post("connect/confirm", json=request)).raise_for_status().json()
    )
    await connect.verify_callback(
        client.verifier, history, card, approved["connect_proof"]
    )
    listing = "agents/" + quote(signer.agent_did, safe="") + "/operation-listings"
    (
        await owner.put(listing, json={"operations": [setup["op_for_owner"]]})
    ).raise_for_status()
    if (await owner.get(listing)).raise_for_status().json()["operations"] != [
        setup["op_for_owner"]
    ]:
        raise RuntimeError("The wallet did not retain the owner's listing")
    return history


async def run(args):
    async with local_wallet(args.core, args.fixture) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        history = await pair(owner, http, signer, client, setup, assume_yes=args.yes)
        (operation,) = await client.discover(history)
        print("Discovered", operation["op"], operation["input_schema"], flush=True)
        (argument,) = operation["input_schema"]["required"]
        target = {argument: 7}
        first_id = str(uuid4())
        jit = {
            "reason": "Check resource 7 twice",
            "requested_budget_max": None, "requested_limit": 2,
            "requested_ttl_secs": 300,
        }
        pending = await client.invoke(
            operation["op"], target, request_id=first_id, jit_grant=jit
        )
        assert pending.state == "TASK_STATE_AUTH_REQUIRED", pending
        if not args.yes:
            await asyncio.to_thread(
                input,
                "Allow two reads of resource 7 within five minutes? Press Enter to approve. ",
            )
        (
            await owner.post(
                f"tasks/{pending.task_id}/approve",
                json=await reviewed_approval(owner, pending.task_id, {
                    "credential_handle": "demo",
                    "limit_calls": 2,
                    "step_up": False,
                    "expires_in": 300,
                }),
            )
        ).raise_for_status()
        first = await client.get_task(pending.task_id)
        second = await client.invoke(operation["op"], target, request_id=str(uuid4()))
        assert first.state == second.state == "TASK_STATE_COMPLETED", (first, second)
        assert first.task_id != second.task_id and first.grant_id == second.grant_id
        assert first.artifact == {"status": "available", "reads": 1}, first
        assert second.artifact == {"status": "available", "reads": 2}, second
        print("Approved read:", first.artifact)
        print("Unattended read:", second.artifact)


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--core", default="target/debug/signet")
    cli.add_argument("--fixture", default="target/debug/examples/sdk_fixture")
    cli.add_argument(
        "--yes",
        action="store_true",
        help="Approve prompts in the disposable local fixture",
    )
    return cli


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
