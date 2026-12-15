"""Exercise owner approval and revocation with the disposable SDK wallet."""

import asyncio
from uuid import uuid4

from quickstart import reviewed_approval, local_wallet, pair, parser
from signet_client import RpcError


async def run(args):
    async with local_wallet(args.core, args.fixture) as (setup, owner, http, signer, client):
        history = await pair(owner, http, signer, client, setup, assume_yes=args.yes)
        (operation,) = await client.discover(history)
        op = operation["op"]
        args_for_read = {"id": 7}
        pending = await client.invoke(
            op, args_for_read, request_id=str(uuid4()),
            jit_grant={"reason": "Read resource 7 twice", "requested_budget_max": None, "requested_limit": 2, "requested_ttl_secs": 300},
        )
        assert pending.state == "TASK_STATE_AUTH_REQUIRED"
        print(f"Agent: {signer.agent_did}\nOperation: {op}\nResource: 7, up to two reads in five minutes.")
        if not args.yes:
            await asyncio.to_thread(input, "Press Enter to approve this scope. ")
        approval = await owner.post(
            f"tasks/{pending.task_id}/approve",
            json=await reviewed_approval(owner, pending.task_id, {"credential_handle": "demo", "limit_calls": 2, "expires_in": 300, "step_up": False}),
        )
        approval.raise_for_status()
        completed = await client.get_task(pending.task_id)
        assert completed.state == "TASK_STATE_COMPLETED" and completed.grant_id
        assert completed.artifact == {"status": "available", "reads": 1}
        print("Approved read:", completed.artifact)
        if not args.yes:
            await asyncio.to_thread(input, "Press Enter to revoke the remaining read. ")
        (await owner.post(f"grants/{completed.grant_id}/revoke")).raise_for_status()
        try:
            await client.invoke(op, args_for_read, request_id=str(uuid4()), grant_id=completed.grant_id)
        except RpcError as error:
            if error.status != 403:
                raise
        else:
            raise RuntimeError("The wallet accepted a fresh request under the revoked grant")
        grants = (await owner.get("grants")).raise_for_status().json()["grants"]
        grant = next(g for g in grants if g["id"] == completed.grant_id)
        assert grant["revoked"] and grant["used_calls"] == 1
        print("Fresh read denied (HTTP 403). Revoked grant used 1 of 2 calls.")


if __name__ == "__main__":
    asyncio.run(run(parser().parse_args()))
