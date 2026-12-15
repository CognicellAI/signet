"""Disposable owner/fixture host for the TypeScript quickstart."""

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdk/python/examples"))
from quickstart import reviewed_approval, local_wallet, pair
from signet_client.signer import b64
from cryptography.hazmat.primitives import serialization


async def main():
    core = str(ROOT / "target/debug/signet")
    fixture = str(ROOT / "target/debug/examples/sdk_fixture")
    async with local_wallet(core, fixture) as (setup, owner, http, signer, client):
        await pair(owner, http, signer, client, setup, assume_yes=True)
        key = signer.key
        print(
            json.dumps(
                {
                    "endpoint": setup["endpoint"],
                    "walletDid": setup["wallet_did"],
                    "agentDid": signer.agent_did,
                    "core": core,
                    "key": {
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
                    },
                }
            ),
            flush=True,
        )
        while line := await asyncio.to_thread(sys.stdin.readline):
            request = json.loads(line)
            if request["action"] == "approve":
                response = await owner.post(
                    f"tasks/{request['task_id']}/approve",
                    json=await reviewed_approval(owner, request['task_id'], {
                        "credential_handle": "demo",
                        "limit_calls": 2,
                        "step_up": False,
                        "expires_in": 300,
                    }),
                )
                response.raise_for_status()
                print(json.dumps({"approved": True}), flush=True)
            elif request["action"] == "revoke":
                (
                    await owner.post(f"grants/{request['grant_id']}/revoke")
                ).raise_for_status()
                print(json.dumps({"revoked": True}), flush=True)
            elif request["action"] == "close":
                break


if __name__ == "__main__":
    asyncio.run(main())
