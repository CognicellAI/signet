#!/usr/bin/env python3
"""Exercise signed RFC 9421 proofs through a local Caddy edge and check owner isolation.

The wallet and provider are disposable test fixtures; the proxy uses loopback HTTP,
so this checks routing and authorization, not public DNS or TLS provisioning.
"""
import asyncio
from contextlib import aclosing
import os
from pathlib import Path
import socket
import tempfile
from uuid import uuid4

from quickstart import local_wallet, pair, reviewed_approval
from signet_client import DirectA2aTransport
from signet_client.client import RpcError

class ProxyTransport:
    def __init__(self, http, signer, endpoint):
        self.delegate = DirectA2aTransport(http, signer, profile='rfc9421')
        self.endpoint = endpoint

    def exchange(self, endpoint, wallet_did, raw_body, *, streaming=False):
        return self.delegate.exchange(self.endpoint, wallet_did, raw_body, streaming=streaming)

async def main():
    core = str(Path('target/debug/signet').resolve())
    fixture = str(Path('target/debug/examples/sdk_fixture').resolve())
    async with local_wallet(core, fixture) as (setup, owner, http, signer, client):
        history = await pair(owner, http, signer, client, setup, assume_yes=True)
        operation, = await client.discover(history)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        upstream = setup['endpoint'].removeprefix('http://').removesuffix('/a2a')
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'Caddyfile'
            config.write_text(f'''{{\n  admin off\n  auto_https off\n}}\nhttp://127.0.0.1:{port} {{\n  @public path /a2a /.well-known/did.json /.well-known/did.jsonl /.well-known/agent-card.json\n  handle @public {{\n    reverse_proxy {upstream} {{\n      header_up Host {upstream}\n      flush_interval -1\n    }}\n  }}\n  handle {{\n    respond 404\n  }}\n}}\n''')
            proc = await asyncio.create_subprocess_exec(os.environ.get('CADDY', 'caddy'), 'run', '--config', str(config), stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
            try:
                base = f'http://127.0.0.1:{port}'
                for attempt in range(100):
                    if proc.returncode is not None:
                        raise RuntimeError('Caddy exited: ' + (await proc.stderr.read()).decode())
                    try:
                        response = await http.get(base + '/.well-known/agent-card.json')
                        if response.status_code == 200:
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(.1)
                else:
                    raise RuntimeError('Caddy did not start')
                assert (await http.get(base + '/api/v1/wallet')).status_code == 404
                client.transport = ProxyTransport(http, signer, base + '/a2a')
                request_id = str(uuid4())
                pending = await client.invoke(operation['op'], {'id': 7}, request_id=request_id, jit_grant={
                    'reason': 'proxy test', 'requested_limit': 2,
                    'requested_ttl_secs': 300, 'requested_budget_max': None,
                })
                assert pending.state == 'TASK_STATE_AUTH_REQUIRED'
                async with aclosing(client.subscribe(pending.task_id)) as events:
                    first = await asyncio.wait_for(anext(events), 10)
                    assert first['task']['status']['state'] == 'TASK_STATE_AUTH_REQUIRED'
                    approval = await reviewed_approval(owner, pending.task_id, {
                        'credential_handle': 'demo', 'limit_calls': 2,
                        'expires_in': 300, 'step_up': False,
                    })
                    (await owner.post(f'tasks/{pending.task_id}/approve', json=approval)).raise_for_status()
                    async with asyncio.timeout(10):
                        updates = [event async for event in events]
                    assert updates[-1]['statusUpdate']['status']['state'] == 'TASK_STATE_COMPLETED'
                done = await client.get_task(pending.task_id)
                assert done.state == 'TASK_STATE_COMPLETED' and done.artifact == {'status':'available','reads':1}
                grant = done.grant_id
                assert grant
                (await owner.post(f'grants/{grant}/revoke')).raise_for_status()
                try:
                    await client.invoke(operation['op'], {'id': 7}, request_id=str(uuid4()), grant_id=grant)
                except RpcError as error:
                    assert error.status == 403
                else:
                    raise AssertionError('revoked grant accepted')
                print('Caddy routes signed calls, hides owner API and rejects revoked grant')
            finally:
                if proc.returncode is None:
                    proc.terminate()
                    await proc.wait()

if __name__ == '__main__':
    asyncio.run(main())
