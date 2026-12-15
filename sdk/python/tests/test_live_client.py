"""Exercise the Python package over real HTTP against the local Rust wallet."""

import asyncio
import json
import os
import time
from contextlib import aclosing
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

import pytest
from quickstart import reviewed_approval, local_wallet, pair
from signet_client import RpcError


@pytest.mark.asyncio
async def test_approval_idempotency_stream_and_strict_integers():
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
    async with local_wallet(
        str(target / "signet"), str(target / "examples/sdk_fixture")
    ) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        history = await pair(owner, http, signer, client, setup, assume_yes=True)
        # Simulate the final hop of a governed gateway reserializing the JSON-RPC
        # before it signs and returns the actual on-wire digest.
        direct = client.transport

        class Gateway:
            def exchange(self, endpoint, did, raw, *, streaming=False):
                reserialized = json.dumps(json.loads(raw), indent=2).encode()
                return direct.exchange(endpoint, did, reserialized, streaming=streaming)

        client.transport = Gateway()
        (operation,) = await client.discover(history)
        op = operation["op"]
        (key,) = operation["input_schema"]["required"]
        jit = {
            "reason": "Bounded read",
            "requested_budget_max": None, "requested_limit": 2,
            "requested_ttl_secs": 300,
        }
        rid = str(uuid4())
        pending = await client.invoke(op, {key: 7.0}, request_id=rid, jit_grant=jit)
        assert pending.state == "TASK_STATE_AUTH_REQUIRED"
        for value in (7.5, 9007199254740992.0):
            with pytest.raises(RpcError) as exc:
                await client.invoke(
                    op, {key: value}, request_id=str(uuid4()), jit_grant=jit
                )
            assert exc.value.code == -32602
        async with aclosing(client.subscribe(pending.task_id)) as events:
            first = await asyncio.wait_for(anext(events), 5)
            assert first["task"]["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"
            (
                await owner.post(
                    f"tasks/{pending.task_id}/approve",
                    json=await reviewed_approval(owner, pending.task_id, {
                        "credential_handle": "demo",
                        "limit_calls": 2,
                        "step_up": False,
                    }),
                )
            ).raise_for_status()
            updates = await asyncio.wait_for(_collect(events), 5)
            assert (
                updates[-1]["statusUpdate"]["status"]["state"] == "TASK_STATE_COMPLETED"
            )

        replay = await client.invoke(
            op,
            {key: 7},
            request_id=rid,
            jit_grant={
                "reason": "Bounded read",
                "requested_budget_max": None, "requested_limit": 2,
                "requested_ttl_secs": 300,
            },
        )
        assert replay.task_id == pending.task_id and replay.artifact["reads"] == 1

        with pytest.raises(RpcError) as conflict:
            await client.invoke(op, {key: 8}, request_id=rid)
        assert conflict.value.status == 409

        second = await client.invoke(op, {key: 7}, request_id=str(uuid4()))
        assert second.artifact == {"reads": 2, "status": "available"}

        grant_id = str(uuid4())
        request = {"reason":"Watch a separate resource", "requested_limit":None,
                   "requested_ttl_secs":None, "requested_budget_max":None}
        pending_grant = await client.request_grant(op, {key: 9}, request_id=grant_id, jit_grant=request)
        assert pending_grant.state == "TASK_STATE_AUTH_REQUIRED"
        tasks = (await owner.get("tasks")).raise_for_status().json()["tasks"]
        review = next(t for t in tasks if t["id"] == pending_grant.task_id)
        assert review["required_acknowledgements"] == ["no_call_limit", "no_expiry"]
        (await owner.post(f"tasks/{pending_grant.task_id}/deny")).raise_for_status()
        replay_grant = await client.request_grant(op, {key: 9}, request_id=grant_id, jit_grant=request)
        assert replay_grant.task_id == pending_grant.task_id
        assert replay_grant.state == "TASK_STATE_REJECTED"

        disconnect = "agents/" + quote(signer.agent_did, safe="") + "/disconnect"
        (await owner.post(disconnect)).raise_for_status()
        with pytest.raises(RpcError) as denied:
            await client.discover(history)
        assert (denied.value.status, denied.value.code) == (403, -32001)


@pytest.mark.asyncio
async def test_provider_outcome_and_expired_artifact():
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
    async with local_wallet(
        str(target / "signet"), str(target / "examples/sdk_fixture")
    ) as (
        setup,
        owner,
        http,
        signer,
        client,
    ):
        history = await pair(owner, http, signer, client, setup, assume_yes=True)
        (operation,) = await client.discover(history)
        (key,) = operation["input_schema"]["required"]
        op, rid = operation["op"], str(uuid4())
        jit = {"reason": "Read resource 8","requested_limit":1,"requested_ttl_secs":300,"requested_budget_max":None}
        pending = await client.invoke(op, {key: 8}, request_id=rid, jit_grant=jit)
        (
            await owner.post(
                f"tasks/{pending.task_id}/approve",
                json=await reviewed_approval(owner, pending.task_id, {
                    "credential_handle": "demo",
                    "limit_calls": 1,
                }),
            )
        ).raise_for_status()
        failed = await client.get_task(pending.task_id)
        assert failed.outcome_unknown and failed.artifact is None
        retry = await client.invoke(op, {key: 8}, request_id=rid, jit_grant=jit)
        assert retry == failed

        op = "s3.presign.get.v1"
        args = {"bucket": "demo-bucket", "key": "fixture.txt"}
        expires_at = int(time.time()) + 4
        change = {"grant": {
            "agent_did": signer.agent_did,
            "credential_handle": "fixture-s3",
            "op": op,
            "target": args,
            "limit_calls": 1, "budget_max": None,
            "step_up": False,
            "expires_at": expires_at,
        }}
        review = (await owner.post("authorization/prepare", json=change)).raise_for_status().json()
        assert review["issued"]["target"] == args and review["issued"]["limit_calls"] == 1
        grant = (await owner.post("authorization/confirm", json={
            "change": change, "review_digest": review["review_digest"]
        })).raise_for_status().json()["issued"]
        issued = await client.invoke(
            op, args, request_id=str(uuid4()), grant_id=grant["id"]
        )
        assert issued.artifact["presigned_url"]
        await asyncio.sleep(max(0, expires_at - time.time() + 0.2))
        expired = await client.get_task(issued.task_id)
        assert (
            expired.artifact["expired"] is True
            and "presigned_url" not in expired.artifact
        )


async def _collect(events):
    return [event async for event in events]
